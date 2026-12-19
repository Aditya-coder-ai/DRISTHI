import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';

const req = createRequire(import.meta.url);
const esbuild = req(path.resolve('frontend/node_modules/esbuild'));

function bundle(entry) {
  const out = esbuild.buildSync({
    entryPoints: [path.resolve(entry)],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    write: false,
    define: {
      'import.meta.env': JSON.stringify({}),
      __DRISHTI_PROXY_HOST__: JSON.stringify('localhost:8000'),
    },
  });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
}

const { LiveBridge, setStoredSession, getStoredSessionMeta } = await bundle('frontend/src/lib/liveBridge.ts');
const { buildDeployCommand, initModals } = await bundle('frontend/src/components/modals.ts');

function makeEnv({ hostname = 'localhost', protocol = 'http:', host = '127.0.0.1:5173', session = {} } = {}) {
  const timers = [];
  let nextTimerId = 1;
  const store = new Map(Object.entries(session));
  const docListeners = new Map();
  const calls = { fetch: [], ws: [] };
  const createdSockets = [];

  globalThis.window = {
    location: { hostname, protocol, host },
    sessionStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    setTimeout: (fn, ms) => {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, kind: 'timeout', active: true });
      return id;
    },
    clearTimeout: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.active = false;
    },
    setInterval: (fn, ms) => {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, kind: 'interval', active: true });
      return id;
    },
    clearInterval: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.active = false;
    },
  };
  globalThis.document = {
    visibilityState: 'visible',
    addEventListener: (ev, fn) => {
      const list = docListeners.get(ev) || [];
      list.push(fn);
      docListeners.set(ev, list);
    },
    removeEventListener: (ev, fn) => {
      const list = docListeners.get(ev) || [];
      docListeners.set(ev, list.filter((f) => f !== fn));
    },
  };
  globalThis.WebSocket = class FakeWS {
    static OPEN = 1;
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.sent = [];
      calls.ws.push(url);
      createdSockets.push(this);
    }
    send(data) { this.sent.push(data); }
    close() { this.readyState = 3; }
  };
  return { timers, calls, createdSockets, store };
}

const flush = () => new Promise((r) => setTimeout(r, 10));
const jsonRes = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null) },
  json: async () => body,
});

// 1. Static-host guard
{
  const env = makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
  globalThis.fetch = async (url) => { env.calls.fetch.push(url); return jsonRes({}); };
  const states = [];
  const bridge = new LiveBridge({ onStateChange: (s) => states.push(s) });
  bridge.start();
  await flush();
  assert.equal(env.calls.fetch.length, 0);
  assert.equal(env.calls.ws.length, 0);
  assert.equal(states.at(-1).mode, 'demo');
  bridge.stop();
  console.log('PASS 1: Static-host guard skips all network calls');
}

// 2. SPA HTML 200 fallback
{
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    env.calls.fetch.push(url);
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'text/html; charset=utf-8' },
      json: async () => { throw new Error('not json'); },
    };
  };
  const bridge = new LiveBridge();
  bridge.start();
  await flush();
  assert.equal(env.calls.ws.length, 0);
  assert.equal(bridge.getState().mode, 'demo');
  bridge.stop();
  console.log('PASS 2: HTML 200 health fallback stays DEMO');
}

// 3. Offline fetch rejection
{
  const env = makeEnv();
  globalThis.fetch = async (url) => { env.calls.fetch.push(url); throw new Error('ECONNREFUSED'); };
  const bridge = new LiveBridge();
  bridge.start();
  await flush();
  assert.equal(env.calls.ws.length, 0);
  assert.equal(bridge.getState().mode, 'demo');
  bridge.stop();
  console.log('PASS 3: Offline backend falls back to DEMO');
}

// 4. Stats 401 -> DEMO
{
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    env.calls.fetch.push(url);
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    return jsonRes({ detail: 'unauthorized' }, 401);
  };
  const bridge = new LiveBridge();
  bridge.start();
  await flush();
  assert.equal(env.calls.ws.length, 0);
  assert.equal(bridge.getState().mode, 'demo');
  bridge.stop();
  console.log('PASS 4: Stats 401 falls back cleanly to DEMO');
}

// 5 & 6. Full LIVE hydration + WS parsing + redaction + IP masking + 3x backoff
{
  const env = makeEnv({ session: { drishti_api_key: 'session-demo-token' } });
  const receivedHeaders = [];
  globalThis.fetch = async (url, init) => {
    env.calls.fetch.push(url);
    receivedHeaders.push(init?.headers || {});
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    return jsonRes({ total_events: 42, active_sessions: 3, recent_events: [] });
  };
  const eventsSeen = [];
  const bridge = new LiveBridge({
    onLiveEvent: (row, inc) => eventsSeen.push({ row, inc }),
  });
  bridge.start();
  await flush();
  assert.equal(bridge.getState().mode, 'live');
  assert.equal(receivedHeaders[1]['X-Tenant-ID'], 'tenant-apex-001');
  assert.equal(receivedHeaders[1]['X-API-Key'], 'session-demo-token');
  const sock = env.createdSockets[0];
  sock.readyState = 1;
  sock.onopen();
  sock.onmessage({ data: 'pong' });
  sock.onmessage({
    data: JSON.stringify({
      type: 'NEW_EVENT',
      data: {
        event_id: 'evt-1234567890',
        asset_id: 'ssh-001',
        event_type: 'canary_triggered',
        source_ip: '203.0.113.50',
        severity: 'high',
        username: 'should_not_appear',
      },
    }),
  });
  sock.onmessage({
    data: JSON.stringify({
      type: 'NEW_EVENT',
      data: {
        event_id: 'evt-leak',
        asset_id: 'web-001',
        event_type: 'bearer_token_attempt',
        source_ip: '198.51.100.12',
      },
    }),
  });
  assert.equal(eventsSeen.length, 2);
  assert.ok(eventsSeen[0].row.m.includes('203.0.113.x'));
  assert.ok(!eventsSeen[0].row.m.includes('should_not_appear'));
  assert.ok(eventsSeen[1].row.m.includes('[redacted]'));

  const retryDelays = [];
  for (let i = 0; i < 3; i++) {
    env.createdSockets.at(-1).onclose();
    const pending = env.timers.filter((t) => t.kind === 'timeout' && t.active && [1500, 3000, 6000].includes(t.ms));
    assert.equal(pending.length, 1);
    retryDelays.push(pending[0].ms);
    pending[0].active = false;
    pending[0].fn();
  }
  assert.deepEqual(retryDelays, [1500, 3000, 6000]);
  env.createdSockets.at(-1).onclose();
  assert.equal(bridge.getState().mode, 'demo');
  bridge.stop();
  console.log('PASS 5 & 6: LIVE hydration, redaction, IP masking, and 3x backoff fallback');
}

// 7. restart() transitions 401 demo -> live after sessionStorage key is added, and disconnectToDemo clears back to demo
{
  const env = makeEnv();
  globalThis.fetch = async (url, init) => {
    env.calls.fetch.push(url);
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    if (init?.headers?.['X-API-Key'] === 'session-valid-check') {
      return jsonRes({ total_events: 17, active_sessions: 1, recent_events: [] });
    }
    return jsonRes({ detail: 'unauthorized' }, 401);
  };
  const bridge = new LiveBridge();
  const initialRes = await bridge.restart();
  assert.equal(initialRes.status, 'auth_error');
  assert.equal(initialRes.httpStatus, 401);
  assert.equal(bridge.getState().mode, 'demo');

  setStoredSession('acme-lab', 'session-valid-check');
  const liveRes = await bridge.restart();
  assert.equal(liveRes.status, 'connected');
  assert.equal(liveRes.tenantId, 'acme-lab');
  assert.equal(liveRes.totalEvents, 17);
  assert.equal(bridge.getState().mode, 'live');
  assert.equal(getStoredSessionMeta().hasApiKey, true);

  bridge.disconnectToDemo();
  assert.equal(bridge.getState().mode, 'demo');
  assert.equal(getStoredSessionMeta().hasApiKey, false);
  assert.equal(getStoredSessionMeta().hasTenant, false);
  bridge.stop();
  console.log('PASS 7: restart() 401 -> live and disconnectToDemo() clears session to demo');
}

// 8. buildDeployCommand uses real docker-compose.yml service names
{
  const fullCmd = buildDeployCommand('tenant-apex-001', 'fabric', ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot'], true);
  assert.ok(fullCmd.includes('docker compose up -d --build central-backend collector-daemon ssh-honeypot ftp-honeypot web-honeypot db-honeypot'));
  const decoysOnly = buildDeployCommand('lab-alpha', 'canary', ['ssh-honeypot'], false);
  assert.equal(decoysOnly.endsWith('docker compose up -d --build ssh-honeypot'), true);
  assert.ok(!decoysOnly.includes('central-backend'));
  console.log('PASS 8: buildDeployCommand emits exact docker-compose.yml service names');
}

// 9. Modal timer cancellation & focus preservation across modal switches
{
  const modalEnv = makeEnv();
  class FakeEl {
    constructor(tag = 'div') {
      this.tagName = tag;
      this.hidden = false;
      this.innerHTML = '';
      this.textContent = '';
      this.value = '';
      this.checked = true;
      this.disabled = false;
      this.dataset = {};
      this.attrs = {};
      this.listeners = new Map();
      this.classList = { add() {}, remove() {}, toggle() {} };
      this.focused = 0;
    }
    addEventListener(ev, fn) {
      const list = this.listeners.get(ev) || [];
      list.push(fn);
      this.listeners.set(ev, list);
    }
    dispatch(ev, payload = {}) {
      const snapshot = [...(this.listeners.get(ev) || [])];
      for (const fn of snapshot) {
        fn({ preventDefault() {}, target: this, ...payload });
      }
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    removeAttribute(k) { delete this.attrs[k]; }
    focus() { this.focused += 1; globalThis.document.activeElement = this; }
    querySelector(sel) { return this._query?.(sel) ?? null; }
    querySelectorAll(sel) { return this._queryAll?.(sel) ?? []; }
  }

  globalThis.HTMLElement = FakeEl;
  const origTrigger = new FakeEl('button');
  const backdrop = new FakeEl('div'); backdrop.hidden = true;
  const dialog = new FakeEl('div');
  const kicker = new FakeEl('p');
  const title = new FakeEl('h3');
  const body = new FakeEl('div');
  const closeBtn = new FakeEl('button');

  const deployForm = new FakeEl('form');
  const tierEl = new FakeEl('select'); tierEl.value = 'fabric';
  const tenantEl = new FakeEl('input'); tenantEl.value = 'tenant-apex-001';
  const includeCoreEl = new FakeEl('input'); includeCoreEl.checked = true;
  const errEl = new FakeEl('p');
  const submitBtn = new FakeEl('button');
  const resultEl = new FakeEl('div'); resultEl.hidden = true;
  let switchBtn = new FakeEl('button'); switchBtn.dataset.switchModal = 'deploy';
  const svcCheck = new FakeEl('input'); svcCheck.value = 'ssh-honeypot';

  // Mirror real DOM innerHTML replacement: detached child listeners are discarded on re-render
  let bodyHtml = '';
  Object.defineProperty(body, 'innerHTML', {
    get: () => bodyHtml,
    set: (v) => {
      bodyHtml = v;
      switchBtn = new FakeEl('button');
      switchBtn.dataset.switchModal = 'deploy';
    },
  });

  body._query = (sel) => ({
    '[data-deploy-form]': deployForm,
    '#deploy-tier': tierEl,
    '#deploy-tenant': tenantEl,
    'input[name="include-core"]': includeCoreEl,
    '[data-deploy-err]': errEl,
    '[data-deploy-submit]': submitBtn,
    '[data-deploy-result]': resultEl,
  }[sel] ?? null);
  body._queryAll = (sel) => {
    if (sel === '[data-switch-modal]') return [switchBtn];
    if (sel === 'input[name="svc"]:checked') return [svcCheck];
    return [];
  };

  globalThis.window.matchMedia = () => ({ matches: false });
  globalThis.document.body = new FakeEl('body');
  globalThis.document.activeElement = origTrigger;
  const keyListeners = [];
  const origAdd = globalThis.document.addEventListener;
  globalThis.document.addEventListener = (ev, fn) => {
    if (ev === 'keydown') keyListeners.push(fn);
    origAdd(ev, fn);
  };
  const docMap = {
    '[data-modal-backdrop]': backdrop,
    '[data-modal]': dialog,
    '[data-modal-kicker]': kicker,
    '[data-modal-title]': title,
    '[data-modal-body]': body,
    '[data-modal-close]': closeBtn,
  };
  globalThis.document.querySelector = (sel) => docMap[sel] ?? null;

  const open = initModals({
    getState: () => ({ mode: 'demo', hostLabel: 'demo', tenantId: 'tenant-apex-001' }),
    getTargetHostLabel: () => 'localhost:8000',
    restart: async () => ({ status: 'unreachable', hostLabel: 'localhost:8000', tenantId: 'tenant-apex-001', staticHost: false }),
    disconnectToDemo() {},
  });

  // Closed -> open signin (captures origTrigger) -> switch to deploy -> submit -> close via Escape before 420ms timer!
  open('signin');
  assert.equal(backdrop.hidden, false);
  const firstSwitchBtn = switchBtn;
  firstSwitchBtn.focus(); // simulate user clicking inner switcher button
  firstSwitchBtn.dispatch('click'); // internal view switch must NOT overwrite lastFocus
  deployForm.dispatch('submit');
  assert.equal(modalEnv.timers.filter((t) => t.kind === 'timeout' && t.active).length, 1, 'Pending 420ms timer should be scheduled');
  assert.equal(resultEl.hidden, true);

  // Close with Escape before timer fires
  const staleTimers = [...modalEnv.timers];
  keyListeners.forEach((fn) => fn({ key: 'Escape', preventDefault() {} }));
  assert.equal(backdrop.hidden, true);
  assert.equal(modalEnv.timers.filter((t) => t.kind === 'timeout' && t.active).length, 0, 'Pending timer must be cancelled on close');
  assert.equal(origTrigger.focused, 1, 'Escape after modal switch must restore focus to original trigger button');

  // Reopen deploy and invoke stale timer callback directly to verify viewGen guard
  open('deploy');
  for (const t of staleTimers) t.fn();
  assert.equal(resultEl.hidden, true, 'Stale timer callback must never mutate freshly reopened modal');
  closeBtn.dispatch('click');
  console.log('PASS 9: Modal cancels pending timer on close, guards stale callback, and preserves original lastFocus across switch');
}
