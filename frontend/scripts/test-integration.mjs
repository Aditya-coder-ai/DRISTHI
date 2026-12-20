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
const {
  buildDeployCommand,
  extractIngestTokenFromYaml,
  initModals,
  maskIngestToken,
  matchPersonaForServices,
  PERSONA_PRESETS,
} = await bundle('frontend/src/components/modals.ts');
const { SITE } = await bundle('frontend/src/config/content.ts');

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
  const envEl = new FakeEl('input'); envEl.value = 'local-docker';
  const includeCoreEl = new FakeEl('input'); includeCoreEl.checked = true;
  const includeRlEl = new FakeEl('input'); includeRlEl.checked = false;
  const errEl = new FakeEl('p');
  const liveStatusEl = new FakeEl('p');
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
    '#deploy-env': envEl,
    'input[name="include-core"]': includeCoreEl,
    'input[name="include-rl-scopes"]': includeRlEl,
    '[data-deploy-err]': errEl,
    '[data-deploy-live]': liveStatusEl,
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

// 10. Docs reference contains verified Phase 2-3 /api/v1/* routes and zero high-entropy/real secrets
{
  const allEndpoints = SITE.docsReference.categories.flatMap((c) => c.endpoints);
  const paths = new Set(allEndpoints.map((e) => `${e.method} ${e.path}`));
  const requiredRoutes = [
    'GET /api/health',
    'GET /api/dashboard/stats',
    'WS /ws/events?tenant_id=<tenant>',
    'POST /api/v1/events/ingest',
    'GET /api/v1/incidents',
    'GET /api/v1/incidents/{incident_id}',
    'PATCH /api/v1/incidents/{incident_id}',
    'GET /api/v1/breadcrumbs/graph',
    'POST /api/v1/breadcrumbs',
    'DELETE /api/v1/breadcrumbs/{link_id}',
    'GET /api/v1/rl/policy',
    'PATCH /api/v1/rl/policy',
    'GET /api/v1/rl/decisions',
    'POST /api/v1/rl/decide',
    'POST /api/v1/rl/feedback',
    'GET /api/v1/threat-intel/blocklist?format=text|json|stix',
    'GET /api/v1/threat-intel/rules',
    'POST /api/v1/threat-intel/feed-tokens',
    'GET /api/v1/threat-intel/snippets',
    'POST /api/v1/deployments/generate-bundle',
    'POST /api/v1/tokens/ingest',
  ];
  for (const route of requiredRoutes) {
    assert.ok(paths.has(route), `Missing verified route in docsReference: ${route}`);
  }
  assert.equal(SITE.docsReference.authMatrix.length, 3, 'Auth trust-boundary matrix must have 3 rows');
  const serialized = JSON.stringify(SITE.docsReference);
  assert.ok(!/(sk_live_|whsec_|ghp_|AKIA[0-9A-Z]{8,}|BEGIN [A-Z ]*PRIVATE KEY)/.test(serialized));
  assert.ok(!/drishti_(ing|edl)_[A-Za-z0-9]{16,}/.test(serialized), 'Docs reference must never contain real/high-entropy tokens');
  assert.ok(SITE.docsReference.edlSnippet.includes('<DRISHTI_FEED_TOKEN>'));
  assert.ok(SITE.docsReference.edlSnippet.includes('203.0.113.50'));
  console.log('PASS 10: Docs reference lists all verified Phase 2-3 routes and zero real/high-entropy secrets');
}

// 11. Persona presets map accurately to docker-compose.yml service names
{
  const byId = Object.fromEntries(PERSONA_PRESETS.map((p) => [p.id, p]));
  assert.deepEqual(byId['legacy-staging-server'].services, ['ssh-honeypot', 'db-honeypot']);
  assert.deepEqual(byId['corporate-file-drop'].services, ['ftp-honeypot', 'web-honeypot']);
  assert.deepEqual(byId['full-decoy-stack'].services, ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot']);
  assert.equal(matchPersonaForServices(['db-honeypot', 'ssh-honeypot']), 'legacy-staging-server');
  assert.equal(matchPersonaForServices(['web-honeypot', 'ftp-honeypot']), 'corporate-file-drop');
  assert.equal(matchPersonaForServices(['ssh-honeypot', 'web-honeypot']), 'custom');
  assert.equal(matchPersonaForServices(['ssh-honeypot']), 'custom');
  const sampleYaml = '    environment:\n      - DRISHTI_INGEST_TOKEN=drishti_ing_demo123456\n';
  assert.equal(extractIngestTokenFromYaml(sampleYaml), 'drishti_ing_demo123456');
  assert.equal(maskIngestToken('drishti_ing_demo123456'), 'drishti_ing_••••••••');
  console.log('PASS 11: Persona presets, service matching, and token masking match docker-compose.yml');
}

// 12. LiveBridge.generateDeploymentBundle sends X-API-Key + X-Tenant-ID and handles 201/401/network/abort
{
  const env = makeEnv({ session: { drishti_api_key: 'demo-key-placeholder', drishti_tenant_id: 'acme-lab' } });
  const seen = [];
  globalThis.fetch = async (url, init) => {
    seen.push({ url, method: init?.method, headers: init?.headers, body: init?.body });
    if (url.endsWith('/api/v1/deployments/generate-bundle')) {
      return jsonRes({
        persona: 'legacy-staging-server',
        environment: 'local-docker',
        tenant_id: 'acme-lab',
        bundle_id: 'abcd1234',
        services: ['ssh-honeypot', 'db-honeypot', 'event-forwarder'],
        asset_ids: ['ssh-abcd1234', 'db-abcd1234'],
        ingest_token: {
          id: 'tok-1',
          tenant_id: 'acme-lab',
          token_prefix: 'drishti_ing_',
          scopes: ['events:write'],
          status: 'active',
        },
        cli_command: 'docker compose -f docker-compose.legacy-staging-server.abcd1234.yml up -d',
        docker_compose_filename: 'docker-compose.legacy-staging-server.abcd1234.yml',
        docker_compose_yaml: 'services:\n  event-forwarder:\n    environment:\n      - DRISHTI_INGEST_TOKEN=drishti_ing_test001\n',
        security_notes: ['Isolated internal network'],
      }, 201);
    }
    return jsonRes({}, 404);
  };
  const bridge = new LiveBridge();
  const okRes = await bridge.generateDeploymentBundle({
    persona: 'legacy-staging-server',
    environment: 'local-docker',
    include_rl_scopes: false,
  });
  assert.equal(okRes.status, 'ok');
  assert.equal(seen[0].method, 'POST');
  assert.equal(seen[0].headers['X-API-Key'], 'demo-key-placeholder');
  assert.equal(seen[0].headers['X-Tenant-ID'], 'acme-lab');
  assert.deepEqual(JSON.parse(seen[0].body), {
    persona: 'legacy-staging-server',
    environment: 'local-docker',
    include_rl_scopes: false,
  });

  // 401 -> auth_error
  globalThis.fetch = async () => jsonRes({ detail: 'forbidden' }, 401);
  const authRes = await bridge.generateDeploymentBundle({
    persona: 'legacy-staging-server',
    environment: 'local-docker',
  });
  assert.equal(authRes.status, 'auth_error');
  assert.equal(authRes.httpStatus, 401);

  // Network error -> error
  globalThis.fetch = async () => { throw new Error('ECONNREFUSED'); };
  const netRes = await bridge.generateDeploymentBundle({
    persona: 'legacy-staging-server',
    environment: 'local-docker',
  });
  assert.equal(netRes.status, 'error');

  // Pre-aborted signal -> aborted (zero fetch call)
  let calledAfterAbort = false;
  globalThis.fetch = async () => { calledAfterAbort = true; return jsonRes({}); };
  const ac = new AbortController();
  ac.abort();
  const abRes = await bridge.generateDeploymentBundle({
    persona: 'legacy-staging-server',
    environment: 'local-docker',
  }, ac.signal);
  assert.equal(abRes.status, 'aborted');
  assert.equal(calledAfterAbort, false);
  bridge.stop();
  console.log('PASS 12: generateDeploymentBundle sends auth headers and handles 201/401/error/abort cleanly');
}

// 13. Deploy modal live bundle masks token, clears memory on close, handles 401/network fallback, and aborts in-flight requests
{
  makeEnv({ session: { drishti_api_key: 'demo-key-placeholder', drishti_tenant_id: 'acme-lab' } });

  class MiniEl {
    constructor(tag = 'div') {
      this.tagName = tag;
      this.hidden = false;
      this.textContent = '';
      this.value = '';
      this.checked = false;
      this.disabled = false;
      this.dataset = {};
      this.attrs = {};
      this.listeners = new Map();
      this.classList = {
        set: new Set(),
        add: (...c) => c.forEach((x) => this.classList.set.add(x)),
        remove: (...c) => c.forEach((x) => this.classList.set.delete(x)),
        toggle: (c, on) => (on ? this.classList.set.add(c) : this.classList.set.delete(c)),
      };
      this._html = '';
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = v; }
    addEventListener(ev, fn) {
      const list = this.listeners.get(ev) || [];
      list.push(fn);
      this.listeners.set(ev, list);
    }
    dispatch(ev, payload = {}) {
      for (const fn of [...(this.listeners.get(ev) || [])]) {
        fn({ preventDefault() {}, target: this, ...payload });
      }
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    removeAttribute(k) { delete this.attrs[k]; }
    focus() { globalThis.document.activeElement = this; }
    querySelector(sel) { return this._query?.(sel) ?? null; }
    querySelectorAll(sel) { return this._queryAll?.(sel) ?? []; }
  }

  globalThis.HTMLElement = MiniEl;
  const backdrop = new MiniEl('div'); backdrop.hidden = true;
  const dialog = new MiniEl('div');
  const kicker = new MiniEl('p');
  const title = new MiniEl('h3');
  const body = new MiniEl('div');
  const closeBtn = new MiniEl('button');

  const form = new MiniEl('form');
  const tierEl = new MiniEl('select'); tierEl.value = 'fabric';
  const tenantEl = new MiniEl('input'); tenantEl.value = 'acme-lab';
  const envEl = new MiniEl('input'); envEl.value = 'local-docker';
  const includeCoreEl = new MiniEl('input'); includeCoreEl.checked = true;
  const includeRlEl = new MiniEl('input'); includeRlEl.checked = false;
  const errEl = new MiniEl('p');
  const liveStatusEl = new MiniEl('p');
  const submitBtn = new MiniEl('button');
  const resultEl = new MiniEl('div'); resultEl.hidden = true;
  const tokenValEl = new MiniEl('code');
  const toggleTokenBtn = new MiniEl('button');
  const svc1 = new MiniEl('input'); svc1.value = 'ssh-honeypot'; svc1.checked = true;
  const svc2 = new MiniEl('input'); svc2.value = 'db-honeypot'; svc2.checked = true;

  body._query = (sel) => ({
    '[data-deploy-form]': form,
    '#deploy-tier': tierEl,
    '#deploy-tenant': tenantEl,
    '#deploy-env': envEl,
    'input[name="include-core"]': includeCoreEl,
    'input[name="include-rl-scopes"]': includeRlEl,
    '[data-deploy-err]': errEl,
    '[data-deploy-live]': liveStatusEl,
    '[data-deploy-submit]': submitBtn,
    '[data-deploy-result]': resultEl,
    '[data-token-value]': tokenValEl,
  }[sel] ?? null);
  body._queryAll = (sel) => {
    if (sel === 'input[name="svc"]:checked') return [svc1, svc2];
    if (sel === 'input[name="svc"]') return [svc1, svc2];
    return [];
  };
  resultEl._query = (sel) => ({
    '[data-token-value]': tokenValEl,
    '[data-toggle-token]': toggleTokenBtn,
  }[sel] ?? null);

  globalThis.window.matchMedia = () => ({ matches: false });
  globalThis.document.body = new MiniEl('body');
  globalThis.document.activeElement = new MiniEl('button');
  const docMap = {
    '[data-modal-backdrop]': backdrop,
    '[data-modal]': dialog,
    '[data-modal-kicker]': kicker,
    '[data-modal-title]': title,
    '[data-modal-body]': body,
    '[data-modal-close]': closeBtn,
  };
  globalThis.document.querySelector = (sel) => docMap[sel] ?? null;

  const syntheticRaw = 'drishti_ing_fake0001';
  let mode = 'ok';
  let lastSignal = null;
  let resolveDeferred = null;

  const open = initModals({
    getState: () => ({ mode: 'live', hostLabel: 'localhost:8000', tenantId: 'acme-lab' }),
    getTargetHostLabel: () => 'localhost:8000',
    restart: async () => ({ status: 'unreachable', hostLabel: 'localhost:8000', tenantId: 'acme-lab', staticHost: false }),
    disconnectToDemo() {},
    generateDeploymentBundle: async (payload, signal) => {
      lastSignal = signal;
      assert.equal(payload.persona, 'legacy-staging-server');
      assert.equal(payload.environment, 'local-docker');
      if (mode === 'deferred') {
        return new Promise((resolve) => { resolveDeferred = resolve; });
      }
      if (mode === 'auth_error') return { status: 'auth_error', httpStatus: 401 };
      if (mode === 'error') return { status: 'error', httpStatus: 503 };
      return {
        status: 'ok',
        data: {
          persona: 'legacy-staging-server',
          environment: 'local-docker',
          tenant_id: 'acme-lab',
          bundle_id: 'b999',
          services: ['ssh-honeypot', 'db-honeypot', 'event-forwarder'],
          asset_ids: ['ssh-b999', 'db-b999'],
          ingest_token: { id: 't1', tenant_id: 'acme-lab', token_prefix: 'drishti_ing_', scopes: ['events:write'], status: 'active' },
          cli_command: 'docker compose -f docker-compose.legacy-staging-server.b999.yml up -d',
          docker_compose_filename: 'docker-compose.legacy-staging-server.b999.yml',
          docker_compose_yaml: `services:\n  event-forwarder:\n    environment:\n      - DRISHTI_INGEST_TOKEN=${syntheticRaw}\n`,
          security_notes: ['Pre-seeded breadcrumb'],
        },
      };
    },
  });

  // 13a: 201 masks token by default, reveal toggles it, close clears token text
  open('deploy');
  form.dispatch('submit');
  await flush();
  assert.equal(resultEl.hidden, false);
  assert.ok(resultEl.innerHTML.includes('drishti_ing_••••••••'), 'Raw token must be masked by default');
  assert.ok(!resultEl.innerHTML.includes(syntheticRaw), 'Raw token must NOT appear in rendered HTML');
  toggleTokenBtn.dispatch('click');
  assert.equal(tokenValEl.textContent, syntheticRaw, 'Reveal once shows raw token on explicit click');
  closeBtn.dispatch('click');
  assert.equal(tokenValEl.textContent, '', 'Closing modal must clear revealed token from DOM immediately');

  // 13b: 401 shows inline error with signin switch link
  mode = 'auth_error';
  resultEl.hidden = true;
  open('deploy');
  form.dispatch('submit');
  await flush();
  assert.ok(errEl.innerHTML.includes('data-switch-modal="signin"'), '401 must link to Sign in modal');

  // 13c: Network/5xx falls back gracefully to local Compose command
  mode = 'error';
  resultEl.hidden = true;
  open('deploy');
  form.dispatch('submit');
  await flush();
  assert.equal(resultEl.hidden, false);
  assert.ok(resultEl.innerHTML.includes('Backend unreachable — showing local Compose command'));
  assert.ok(resultEl.innerHTML.includes('ssh-honeypot db-honeypot'));
  closeBtn.dispatch('click');

  // 13d: Closing mid-request aborts AbortController and prevents stale response from overwriting reopened modal
  mode = 'deferred';
  resultEl.hidden = true;
  open('deploy');
  form.dispatch('submit');
  await flush();
  assert.equal(lastSignal.aborted, false);
  closeBtn.dispatch('click');
  assert.equal(lastSignal.aborted, true, 'Closing modal mid-request must abort AbortController');
  open('deploy');
  resultEl.hidden = true;
  resolveDeferred({
    status: 'ok',
    data: {
      persona: 'legacy-staging-server',
      environment: 'local-docker',
      tenant_id: 'acme-lab',
      bundle_id: 'stale',
      services: ['ssh-honeypot'],
      asset_ids: ['ssh-stale'],
      ingest_token: { id: 't2', tenant_id: 'acme-lab', token_prefix: 'drishti_ing_', scopes: ['events:write'], status: 'active' },
      cli_command: 'stale-cmd',
      docker_compose_filename: 'stale.yml',
      docker_compose_yaml: 'DRISHTI_INGEST_TOKEN=stale',
      security_notes: [],
    },
  });
  await flush();
  assert.equal(resultEl.hidden, true, 'Stale resolved fetch must not overwrite freshly reopened modal');
  closeBtn.dispatch('click');
  console.log('PASS 13: Deploy modal masks/clears live token, falls back on 401/error, and aborts in-flight requests on close');
}

// 14. LiveBridge.boot()/restart() rejects invalid X-API-Key via admin route even when /api/dashboard/stats returns 200
{
  makeEnv({ session: { drishti_api_key: 'bad-demo-key', drishti_tenant_id: 'tenant-apex-001' } });
  globalThis.fetch = async (url, init) => {
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    if (url.endsWith('/api/dashboard/stats')) return jsonRes({ total_events: 5, recent_events: [] });
    if (url.endsWith('/api/v1/threat-intel/snippets')) {
      return init?.headers?.['X-API-Key'] === 'good-demo-key'
        ? jsonRes({ tenant_id: 'tenant-apex-001', snippets: {} })
        : jsonRes({ detail: 'Invalid API key' }, 401);
    }
    return jsonRes({}, 404);
  };
  const bridge = new LiveBridge();
  const badRes = await bridge.restart();
  assert.equal(badRes.status, 'auth_error');
  assert.equal(badRes.httpStatus, 401);
  assert.equal(bridge.getState().mode, 'demo');

  setStoredSession('tenant-apex-001', 'good-demo-key');
  const goodRes = await bridge.restart();
  assert.equal(goodRes.status, 'connected');
  assert.equal(bridge.getState().mode, 'live');
  bridge.stop();
  console.log('PASS 14: restart() rejects invalid X-API-Key via /api/v1/threat-intel/snippets when /api/dashboard/stats is 200');
}

// ---- Phase 4 Dashboard Unit & Integration Tests ----
const { DashboardStore } = await bundle('frontend/src/dashboard/store.ts');
const { secretVault } = await bundle('frontend/src/dashboard/secretVault.ts');
const { parseRoute } = await bundle('frontend/src/dashboard/router.ts');
const { badge, classifyBadgeState, isValidIpv4OrCidr, validateBreadcrumbInput } = await bundle('frontend/src/dashboard/ui.ts');
const { parseDashboardWsFrame } = await bundle('frontend/src/dashboard/wsClient.ts');
const { createOverviewView } = await bundle('frontend/src/dashboard/views/overview.ts');
const { createBreadcrumbsView } = await bundle('frontend/src/dashboard/views/breadcrumbs.ts');
const { createRLView } = await bundle('frontend/src/dashboard/views/rl.ts');
const { createContainmentView } = await bundle('frontend/src/dashboard/views/containment.ts');
const { createAssetsView } = await bundle('frontend/src/dashboard/views/assets.ts');

// 15. DEMO mode mounts & unmounts all 5 views with zero errors and mutations persist across switches
{
  makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
  class StubEl {
    constructor() {
      this.innerHTML = '';
      this.textContent = '';
      this.hidden = false;
      this.disabled = false;
      this.value = '';
      this.dataset = {};
      this.classList = { toggle() {}, add() {}, remove() {}, contains: () => false };
    }
    querySelector() { return null; }
    querySelectorAll() { return []; }
    addEventListener() {}
    removeEventListener() {}
    setAttribute() {}
    removeAttribute() {}
    focus() {}
  }
  const store = new DashboardStore();
  await store.boot();
  assert.equal(store.getState().mode, 'demo');

  const overlay = { open() {}, close() {}, isOpen: () => false, getBody: () => new StubEl() };
  const announce = () => {};
  const views = [
    createOverviewView({ store, drawer: overlay, announce }),
    createBreadcrumbsView({ store, modal: overlay, announce }),
    createRLView({ store, announce }),
    createContainmentView({ store, modal: overlay, announce }),
    createAssetsView({ store, modal: overlay, announce }),
  ];

  // Mount and unmount every view cleanly
  for (const v of views) {
    const container = new StubEl();
    v.mount(container);
    await flush();
    assert.ok(container.innerHTML.length > 0, 'View must render markup on mount');
    v.unmount();
  }

  // Verify in-memory mutations persist across view switches in DEMO mode
  const incPatch = await store.api.updateIncidentStatus('inc-8fK2-001', 'resolved');
  assert.equal(incPatch.ok, true);
  assert.equal(incPatch.data.status, 'resolved');

  const ruleAdd = await store.api.createBlocklistRule({ rule_type: 'block', cidr_or_ip: '203.0.113.99', reason: 'test' });
  assert.equal(ruleAdd.ok, true);

  const bcRevoke = await store.api.revokeBreadcrumb('bc-link-02');
  assert.equal(bcRevoke.ok, true);

  const rlPatch = await store.api.patchRLPolicy({ execution_mode: 'active', exploration_alpha: 0.5 });
  assert.equal(rlPatch.ok, true);

  const minted = await store.api.mintFeedToken('Test Poller');
  assert.equal(minted.ok, true);

  // Confirm mutations persisted after querying again
  const incList = await store.api.listIncidents({});
  assert.equal(incList.data.find((i) => i.id === 'inc-8fK2-001').status, 'resolved');
  const rules = await store.api.listBlocklistRules();
  assert.ok(rules.data.some((r) => r.cidr_or_ip === '203.0.113.99'));
  const graph = await store.api.getBreadcrumbGraph();
  assert.equal(graph.data.edges.find((e) => e.id === 'bc-link-02').status, 'revoked');
  const pol = await store.api.getRLPolicy();
  assert.equal(pol.data.execution_mode, 'active');
  assert.equal(pol.data.exploration_alpha, 0.5);
  const fToks = await store.api.listFeedTokens();
  assert.ok(fToks.data.some((t) => t.name === 'Test Poller'));

  store.destroy();
  console.log('PASS 15: DEMO mode mounts/unmounts all 5 views cleanly and persists mutations across switches');
}

// 16. Live API client sends X-API-Key/X-Tenant-ID, rejects 401 without storing key, and isolates tenant switch
{
  const env = makeEnv();
  const seenHeaders = [];
  const slowResolvers = [];
  globalThis.fetch = async (url, init) => {
    seenHeaders.push({ url, headers: init?.headers || {}, signal: init?.signal });
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    if (url.endsWith('/api/v1/rl/policy')) {
      if (init?.headers?.['X-API-Key'] === 'bad-key-test') return jsonRes({ detail: 'bad key' }, 401);
      return jsonRes({
        tenant_id: init?.headers?.['X-Tenant-ID'],
        execution_mode: 'shadow',
        policy_type: 'linucb_v2',
        policy_version: 'linucb-v2',
        max_lures_per_session: 2,
        max_depth_increases_per_session: 2,
        max_cross_service_baits_per_session: 1,
        tarpit_min_ms: 300,
        tarpit_max_ms: 800,
        exploration_alpha: 0.35,
        online_learning_enabled: false,
        has_custom_model_state: false,
        artifact_loaded: true,
        evaluation_metrics: {},
      });
    }
    if (url.includes('/api/v1/incidents')) {
      return new Promise((resolve) => {
        slowResolvers.push(() => resolve(jsonRes({ items: [{ id: 'stale-old-tenant' }] })));
      });
    }
    return jsonRes({ items: [] });
  };

  const store = new DashboardStore();

  // Rejected key must NOT be persisted
  const authRes = await store.connectWorkspace('tenant-alpha', 'bad-key-test');
  assert.equal(authRes.status, 'auth_error');
  assert.equal(store.getState().mode, 'demo');
  assert.equal(env.store.get('drishti_api_key'), undefined, 'Rejected API key must NEVER be stored in sessionStorage');

  // Valid key connects LIVE and sends exact headers
  const okRes = await store.connectWorkspace('tenant-alpha', 'valid-key-test');
  assert.equal(okRes.status, 'connected');
  assert.equal(store.getState().mode, 'live');
  assert.equal(env.store.get('drishti_api_key'), 'valid-key-test');
  const policyCall = seenHeaders.find((c) => c.url.endsWith('/api/v1/rl/policy') && c.headers['X-API-Key'] === 'valid-key-test');
  assert.ok(policyCall);
  assert.equal(policyCall.headers['X-Tenant-ID'], 'tenant-alpha');

  // Start slow old-tenant request, push a toast, switch tenant -> abort + drop toast + discard late response
  store.pushToast({ severity: 'HIGH', title: 'Old Tenant', message: 'should drop' });
  const toastsSeen = [];
  store.subscribeToasts((list) => toastsSeen.push(list.length));
  const oldSignal = store.getSessionSignal();
  const slowPromise = store.api.listIncidents({});
  await flush();
  assert.equal(oldSignal.aborted, false);

  await store.connectWorkspace('tenant-beta', 'valid-key-test');
  assert.equal(oldSignal.aborted, true, 'Tenant switch must abort in-flight session AbortController');
  assert.equal(toastsSeen.at(-1), 0, 'Tenant switch must clear pending toasts');
  while (slowResolvers.length) slowResolvers.shift()();
  const lateResult = await slowPromise;
  assert.equal(lateResult.ok, false);
  assert.equal(lateResult.kind, 'stale', 'Late response from previous tenant must be discarded');

  store.destroy();
  console.log('PASS 16: Live client sends auth headers, blocks 401 key storage, aborts & discards stale tenant responses');
}

// 17. Breadcrumb validation rejects source === target and invalid placement paths
{
  const sameErrs = validateBreadcrumbInput({
    sourceAssetId: 'ssh-decoy-01',
    targetAssetId: 'ssh-decoy-01',
    honeytokenId: 'ht-db-001',
    placementPath: '/home/admin/.env',
  });
  assert.ok(sameErrs.target_asset_id, 'Must reject source === target');

  const relErrs = validateBreadcrumbInput({
    sourceAssetId: 'ssh-decoy-01',
    targetAssetId: 'pg-decoy-02',
    honeytokenId: 'ht-db-001',
    placementPath: 'relative/.env',
  });
  assert.ok(relErrs.placement_path, 'Must reject relative placement paths');

  const validErrs = validateBreadcrumbInput({
    sourceAssetId: 'ssh-decoy-01',
    targetAssetId: 'pg-decoy-02',
    honeytokenId: 'ht-db-001',
    placementPath: '/home/admin/.env',
  });
  assert.equal(Object.keys(validErrs).length, 0, 'Valid breadcrumb input must pass');
  console.log('PASS 17: Breadcrumb validation rejects source === target and relative paths');
}

// 18. secretVault masks by default, reveals once, and clears DOM & references on clear/clearAll
{
  const node = { textContent: '' };
  const handle = secretVault.store('drishti_edl_demo_unit', 'drishti_edl_••••••••');
  secretVault.bindElement(handle.id, node);
  assert.equal(node.textContent, 'drishti_edl_••••••••', 'Vault must render masked by default');

  const firstReveal = secretVault.revealOnce(handle.id, node);
  assert.equal(firstReveal, 'drishti_edl_demo_unit');
  assert.equal(node.textContent, 'drishti_edl_demo_unit');

  const secondReveal = secretVault.revealOnce(handle.id, node);
  assert.equal(secondReveal, '', 'Second revealOnce() must return empty string');

  let copied = '';
  const didCopy = await secretVault.copySecret(handle.id, async (txt) => { copied = txt; return true; });
  assert.equal(didCopy, true);
  assert.equal(copied, 'drishti_edl_demo_unit');

  secretVault.clear(handle.id);
  assert.equal(node.textContent, '', 'clear() must wipe DOM node text');
  assert.equal(secretVault.has(handle.id), false, 'clear() must drop vault entry');

  const h2 = secretVault.store('drishti_ing_demo_unit', 'drishti_ing_••••••••');
  secretVault.clearAll();
  assert.equal(secretVault.has(h2.id), false, 'clearAll() must wipe all active vault entries');
  console.log('PASS 18: secretVault masks by default, reveals once, copies, and clears on close/view change');
}

// 19. Strict IPv4/CIDR validation
{
  for (const good of ['203.0.113.50', '198.51.100.0/24', '192.0.2.15/32', '0.0.0.0/0']) {
    assert.equal(isValidIpv4OrCidr(good), true, `Expected valid: ${good}`);
  }
  for (const bad of ['', '256.0.0.1', '203.0.113.50/33', '203.0.113', '203.0.113.01', '203.0.113.50/08', 'example.com', '2001:db8::1']) {
    assert.equal(isValidIpv4OrCidr(bad), false, `Expected invalid: ${bad}`);
  }
  console.log('PASS 19: IPv4/CIDR validator accepts valid RFC 5737 rules and rejects malformed inputs');
}

// 20. Canonical badge() mapping, router fallback, and WS tenant frame filtering
{
  assert.equal(classifyBadgeState('CRITICAL'), 'critical');
  assert.equal(classifyBadgeState('triggered'), 'critical');
  assert.equal(classifyBadgeState('HIGH'), 'high');
  assert.equal(classifyBadgeState('investigating'), 'high');
  assert.equal(classifyBadgeState('active'), 'high');
  assert.equal(classifyBadgeState('SUSPICIOUS'), 'suspicious');
  assert.equal(classifyBadgeState('shadow'), 'suspicious');
  for (const muted of ['NOISE', 'resolved', 'revoked', 'disabled', 'false_positive', 'expired', 'rotated']) {
    assert.equal(classifyBadgeState(muted), 'muted', `Expected muted for ${muted}`);
  }
  const rendered = badge('CRITICAL');
  assert.ok(rendered.includes('CRITICAL') && rendered.includes('soc-badge-critical'));
  assert.equal(parseRoute('#unknown-route'), 'overview');
  assert.equal(parseRoute('#containment'), 'containment');

  const wrongTenantFrame = parseDashboardWsFrame(
    JSON.stringify({ type: 'NEW_EVENT', data: { tenant_id: 'other-tenant', source_ip: '203.0.113.50', event_type: 'probe' } }),
    'tenant-apex-001',
  );
  assert.equal(wrongTenantFrame, null, 'WS parser must drop frames belonging to another tenant');
  console.log('PASS 20: Canonical badge(), unknown-hash fallback, and WS tenant frame guard verified');
}
