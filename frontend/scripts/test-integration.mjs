import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const req = createRequire(import.meta.url);
const esbuild = req(path.join(frontendRoot, 'node_modules/esbuild'));

function resolveFromFrontend(entry) {
  return path.join(frontendRoot, entry.replace(/^frontend[\\/]/, ''));
}

function bundle(entry) {
  const out = esbuild.buildSync({
    entryPoints: [resolveFromFrontend(entry)],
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
    if (url.includes('/api/v1/auth/verify')) {
      return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'] || 'tenant-apex-001', key_prefix: 'drishti_live_test' });
    }
    return jsonRes({ total_events: 42, active_sessions: 3, recent_events: [] });
  };
  const eventsSeen = [];
  const statsSeen = [];
  const bridge = new LiveBridge({
    onStats: (s) => statsSeen.push(s),
    onLiveEvent: (row, inc) => eventsSeen.push({ row, inc }),
  });
  bridge.start();
  await flush();
  assert.equal(bridge.getState().mode, 'demo', 'Must remain in DEMO until WS auth_ok is received');
  assert.equal(statsSeen.length, 0, 'Must defer live stats hydration until WS auth_ok');
  assert.equal(receivedHeaders[1]['X-Tenant-ID'], 'tenant-apex-001');
  assert.equal(receivedHeaders[1]['X-API-Key'], 'session-demo-token');
  assert.equal(receivedHeaders[2]['X-Tenant-ID'], 'tenant-apex-001');
  assert.equal(receivedHeaders[2]['X-API-Key'], 'session-demo-token');
  const sock = env.createdSockets[0];
  assert.ok(!sock.url.includes('session-demo-token') && !sock.url.includes('api_key='), 'API key must never appear in WS URL');
  sock.readyState = 1;
  sock.onopen();
  assert.equal(bridge.getState().mode, 'demo', 'Must remain in DEMO after ws.onopen before auth_ok');
  assert.deepEqual(JSON.parse(sock.sent[0]), {
    type: 'auth',
    api_key: 'session-demo-token',
    tenant_id: 'tenant-apex-001',
  });
  // Telemetry frames before auth_ok must be ignored
  sock.onmessage({
    data: JSON.stringify({
      type: 'NEW_EVENT',
      data: { event_id: 'evt-pre-auth', asset_id: 'ssh-001', event_type: 'probe', source_ip: '203.0.113.1' },
    }),
  });
  assert.equal(eventsSeen.length, 0);
  sock.onmessage({ data: JSON.stringify({ type: 'auth_ok', tenant_id: 'tenant-apex-001' }) });
  assert.equal(bridge.getState().mode, 'live', 'Must transition to LIVE only after auth_ok');
  assert.equal(statsSeen.length, 1);
  assert.equal(statsSeen[0].total_events, 42);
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
    env.createdSockets.at(-1).onclose({ code: 1006 });
    const pending = env.timers.filter((t) => t.kind === 'timeout' && t.active && [1500, 3000, 6000].includes(t.ms));
    assert.equal(pending.length, 1);
    retryDelays.push(pending[0].ms);
    pending[0].active = false;
    pending[0].fn();
  }
  assert.deepEqual(retryDelays, [1500, 3000, 6000]);
  env.createdSockets.at(-1).onclose({ code: 1006 });
  assert.equal(bridge.getState().mode, 'demo');
  bridge.stop();
  console.log('PASS 5 & 6: LIVE hydration, WS first-message auth, redaction, IP masking, and 3x backoff fallback');
}

// 7. restart() transitions 401 demo -> live via /api/v1/auth/verify before persisting key, and disconnectToDemo clears session
{
  const env = makeEnv();
  globalThis.fetch = async (url, init) => {
    env.calls.fetch.push(url);
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    if (url.includes('/api/v1/auth/verify')) {
      if (init?.headers?.['X-API-Key'] === 'session-valid-check') {
        return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'], key_prefix: 'drishti_live_test' });
      }
      return jsonRes({ detail: 'unauthorized' }, 401);
    }
    if (init?.headers?.['X-API-Key'] === 'session-valid-check') {
      return jsonRes({ total_events: 17, active_sessions: 1, recent_events: [] });
    }
    return jsonRes({ detail: 'unauthorized' }, 401);
  };
  const bridge = new LiveBridge();
  const initialRes = await bridge.restart({ tenantId: 'acme-lab', apiKey: 'bad-candidate' });
  assert.equal(initialRes.status, 'auth_error');
  assert.equal(initialRes.httpStatus, 401);
  assert.equal(bridge.getState().mode, 'demo');
  assert.equal(getStoredSessionMeta().hasApiKey, false);

  const liveRes = await bridge.restart({ tenantId: 'acme-lab', apiKey: 'session-valid-check' });
  assert.equal(liveRes.status, 'connected');
  assert.equal(liveRes.tenantId, 'acme-lab');
  assert.equal(liveRes.totalEvents, 17);
  assert.equal(bridge.getState().mode, 'demo', 'Must wait for WS auth_ok before reporting live mode');
  const sock7 = env.createdSockets[0];
  sock7.readyState = 1;
  sock7.onopen();
  sock7.onmessage({ data: JSON.stringify({ type: 'auth_ok', tenant_id: 'acme-lab' }) });
  assert.equal(bridge.getState().mode, 'live');
  assert.equal(getStoredSessionMeta().hasApiKey, true);

  bridge.disconnectToDemo();
  assert.equal(bridge.getState().mode, 'demo');
  assert.equal(getStoredSessionMeta().hasApiKey, false);
  assert.equal(getStoredSessionMeta().hasTenant, false);
  bridge.stop();
  console.log('PASS 7: restart() verifies via /api/v1/auth/verify before persisting key and disconnectToDemo() clears session');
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

// 14. LiveBridge.restart() rejects invalid X-API-Key via /api/v1/auth/verify (no redundant /snippets probe)
{
  const env = makeEnv({ session: { drishti_api_key: 'bad-demo-key', drishti_tenant_id: 'tenant-apex-001' } });
  const calledUrls = [];
  globalThis.fetch = async (url, init) => {
    calledUrls.push(url);
    if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
    if (url.includes('/api/v1/auth/verify')) {
      return init?.headers?.['X-API-Key'] === 'good-demo-key'
        ? jsonRes({ valid: true, tenant_id: 'tenant-apex-001', key_prefix: 'drishti_live_good' })
        : jsonRes({ detail: 'Invalid API key' }, 401);
    }
    if (url.endsWith('/api/dashboard/stats')) {
      return init?.headers?.['X-API-Key'] === 'good-demo-key'
        ? jsonRes({ total_events: 5, recent_events: [] })
        : jsonRes({ detail: 'Invalid API key' }, 401);
    }
    return jsonRes({}, 404);
  };
  const bridge = new LiveBridge();
  const badRes = await bridge.restart();
  assert.equal(badRes.status, 'auth_error');
  assert.equal(badRes.httpStatus, 401);
  assert.equal(bridge.getState().mode, 'demo');
  assert.equal(getStoredSessionMeta().hasApiKey, false);
  assert.ok(
    !calledUrls.some((u) => u.includes('/api/v1/threat-intel/snippets')),
    'restart() must not call redundant /api/v1/threat-intel/snippets probe',
  );

  setStoredSession('tenant-apex-001', 'good-demo-key');
  const goodRes = await bridge.restart();
  assert.equal(goodRes.status, 'connected');
  assert.equal(goodRes.mode, undefined);
  assert.equal(bridge.getState().mode, 'demo', 'Must remain in DEMO until WS auth_ok');
  const sock14 = env.createdSockets[0];
  sock14.readyState = 1;
  sock14.onopen();
  sock14.onmessage({ data: JSON.stringify({ type: 'auth_ok', tenant_id: 'tenant-apex-001' }) });
  assert.equal(bridge.getState().mode, 'live');
  assert.ok(
    !calledUrls.some((u) => u.includes('/api/v1/threat-intel/snippets')),
    'connected boot must not call /api/v1/threat-intel/snippets',
  );
  bridge.stop();
  console.log('PASS 14: restart() rejects invalid X-API-Key via /api/v1/auth/verify with no /snippets round-trip');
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
    if (url.includes('/api/v1/auth/verify')) {
      if (init?.headers?.['X-API-Key'] === 'bad-key-test') return jsonRes({ detail: 'bad key' }, 401);
      return jsonRes({
        valid: true,
        tenant_id: init?.headers?.['X-Tenant-ID'],
        key_prefix: 'drishti_live_test',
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
  const verifyCall = seenHeaders.find((c) => c.url.includes('/api/v1/auth/verify') && c.headers['X-API-Key'] === 'valid-key-test');
  assert.ok(verifyCall);
  assert.equal(verifyCall.headers['X-Tenant-ID'], 'tenant-alpha');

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

// ---- Person 3 Threat Intelligence & Alerts Integration Suite ----
const { createIntelligenceView, KILL_CHAIN_STAGE_ORDER } = await bundle('frontend/src/dashboard/views/intelligence.ts');
const { openAttackerDossier } = await bundle('frontend/src/dashboard/attackerDossier.ts');
const { createOverlayController, bindWaiAriaTabs } = await bundle('frontend/src/dashboard/ui.ts');
const { ToastCoalescer, COALESCE_HOLD_MS, COALESCE_WINDOW_MS } = await bundle('frontend/src/dashboard/toastCoalescer.ts');
const { redactIntelText, redactIntelValue } = await bundle('frontend/src/dashboard/redaction.ts');

function createConsoleErrorGuard() {
  const errs = [];
  const orig = console.error;
  console.error = (...args) => {
    errs.push(args.map(String).join(' '));
  };
  return {
    errs,
    assertClean(label) {
      console.error = orig;
      assert.equal(errs.length, 0, `${label}: unexpected console.error output: ${errs.join(' | ')}`);
    },
    restore() {
      console.error = orig;
    },
  };
}

function makeFakeClock(startMs = 1_700_000_000_000) {
  let nowMs = startMs;
  let seq = 1;
  const scheduled = [];
  return {
    now: () => nowMs,
    setTimeout: (fn, ms) => {
      const id = seq++;
      scheduled.push({ id, fn, at: nowMs + ms, active: true });
      return id;
    },
    clearTimeout: (id) => {
      const entry = scheduled.find((s) => s.id === id);
      if (entry) entry.active = false;
    },
    advance(ms) {
      nowMs += ms;
      let fired = true;
      while (fired) {
        fired = false;
        scheduled.sort((a, b) => a.at - b.at);
        const idx = scheduled.findIndex((s) => s.active && s.at <= nowMs);
        if (idx >= 0) {
          const item = scheduled[idx];
          item.active = false;
          fired = true;
          item.fn();
        }
      }
    },
    pendingCount: () => scheduled.filter((s) => s.active).length,
  };
}

class MiniEl {
  constructor(tag = 'div') {
    this.tagName = tag.toUpperCase();
    this.innerHTML = '';
    this.textContent = '';
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.title = '';
    this.dataset = {};
    this.attrs = new Map();
    this.listeners = new Map();
    this.childrenBySelector = new Map();
    this.classSet = new Set();
    this.focused = false;
    this.classList = {
      add: (...c) => c.forEach((x) => this.classSet.add(x)),
      remove: (...c) => c.forEach((x) => this.classSet.delete(x)),
      toggle: (c, force) => {
        if (force === true) this.classSet.add(c);
        else if (force === false) this.classSet.delete(c);
        else if (this.classSet.has(c)) this.classSet.delete(c);
        else this.classSet.add(c);
      },
      contains: (c) => this.classSet.has(c),
    };
  }
  register(sel, el) { this.childrenBySelector.set(sel, el); return el; }
  querySelector(sel) { return this.childrenBySelector.get(sel) ?? null; }
  querySelectorAll(sel) {
    const val = this.childrenBySelector.get(sel);
    if (!val) return [];
    return Array.isArray(val) ? val : [val];
  }
  addEventListener(ev, fn) {
    const list = this.listeners.get(ev) || [];
    list.push(fn);
    this.listeners.set(ev, list);
  }
  removeEventListener(ev, fn) {
    const list = this.listeners.get(ev) || [];
    this.listeners.set(ev, list.filter((f) => f !== fn));
  }
  dispatch(ev, extra = {}) {
    const event = {
      type: ev,
      target: this,
      preventDefault() { this.defaultPrevented = true; },
      defaultPrevented: false,
      ...extra,
    };
    for (const fn of [...(this.listeners.get(ev) || [])]) fn(event);
    return event;
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  removeAttribute(k) { this.attrs.delete(k); }
  focus() {
    this.focused = true;
    if (globalThis.document) globalThis.document.activeElement = this;
  }
}

function makeRichOverlay() {
  const body = new MiniEl('div');
  let openState = false;
  let closeHook = null;
  const openCalls = [];
  return {
    body,
    openCalls,
    open(opts) {
      if (openState && closeHook) {
        const prev = closeHook;
        closeHook = null;
        prev();
      }
      openState = true;
      openCalls.push({ kicker: opts.kicker, title: opts.title });
      body.innerHTML = opts.bodyHtml;
      closeHook = opts.onClose ?? null;
      opts.onMount?.(body);
    },
    close() {
      if (!openState) return;
      openState = false;
      const hook = closeHook;
      closeHook = null;
      hook?.();
      body.innerHTML = '';
    },
    isOpen: () => openState,
    getBody: () => body,
  };
}

// 21. #overview renders incidents + intelligence KPI strip (NO alerts table) + dossier pivot & graceful fallback
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
    globalThis.fetch = async () => { throw new Error('Should not hit network in DEMO mode'); };

    const store = new DashboardStore();
    await store.boot();
    assert.equal(store.getState().mode, 'demo');

    const root = new MiniEl('div');
    const kpiSlot = root.register('[data-ov-kpis]', new MiniEl());
    const intelSlot = root.register('[data-ov-intel-strip]', new MiniEl());
    const barsSlot = root.register('[data-ov-bars]', new MiniEl());
    const feedSlot = root.register('[data-ov-feed]', new MiniEl());
    root.register('[data-ov-stream-list]', new MiniEl('ul'));

    const incBtnA = new MiniEl('button');
    incBtnA.dataset.incidentId = 'inc-8fK2-001';
    const incBtnNoProfile = new MiniEl('button');
    incBtnNoProfile.dataset.incidentId = 'inc-2pX9-004';
    feedSlot.register('[data-incident-id]', [incBtnA, incBtnNoProfile]);

    const overlay = makeRichOverlay();
    const dossierBtnA = new MiniEl('button');
    const dossierNoteA = new MiniEl('span');
    overlay.body.register('[data-drawer-dossier]', dossierBtnA);
    overlay.body.register('[data-drawer-dossier-note]', dossierNoteA);

    const view = createOverviewView({ store, drawer: overlay, announce: () => {} });
    view.mount(root);
    await flush();

    // Must render intelligence KPI strip separately and contain ZERO alerts table
    assert.ok(intelSlot.innerHTML.includes('INTELLIGENCE TELEMETRY'), 'Intel KPI strip must be labeled');
    assert.ok(intelSlot.innerHTML.includes('Separate from incident queue counts'), 'Intel strip must distinguish from incident totals');
    assert.ok(intelSlot.innerHTML.includes('Active Threats (Alerts)'), 'Intel strip must show real backend metric');
    assert.ok(kpiSlot.innerHTML.includes('Open Crit / High'), 'Incident KPIs remain present');
    assert.ok(!root.innerHTML.includes('data-intel-alerts-table'), 'Overview must NOT contain alerts table');
    assert.ok(!feedSlot.innerHTML.includes('alt-demo-001'), 'Overview feed must NOT embed rule alerts');
    assert.ok(barsSlot.innerHTML.includes('Decoy Surface'), 'Telemetry bars render');

    // Incident with resolvable alert -> dossier pivot succeeds
    incBtnA.dispatch('click');
    await flush();
    assert.equal(dossierBtnA.disabled, false, 'Dossier button must enable when alert resolves attacker_id');
    assert.equal(dossierBtnA.textContent, 'View Attacker Dossier');
    dossierBtnA.dispatch('click');
    await flush();
    assert.ok(overlay.openCalls.at(-1).kicker.includes('Attacker Dossier'), 'Clicking dossier pivot opens Attacker Dossier');
    assert.ok(overlay.body.innerHTML.includes('Advanced Persistent Threat (APT)'), 'Dossier renders exact backend sophistication tier');

    // Incident with NO matching alert/profile -> degrades gracefully without throwing
    overlay.close();
    const dossierBtnB = new MiniEl('button');
    const dossierNoteB = new MiniEl('span');
    overlay.body.register('[data-drawer-dossier]', dossierBtnB);
    overlay.body.register('[data-drawer-dossier-note]', dossierNoteB);
    incBtnNoProfile.dispatch('click');
    await flush();
    assert.equal(dossierBtnB.disabled, true, 'Unresolvable incident must leave dossier button disabled');
    assert.ok(dossierNoteB.textContent.includes('No attacker profile yet'), 'Must explain unresolvable profile');

    view.unmount();
    store.destroy();
    guard.assertClean('Test 21');
    console.log('PASS 21: #overview renders incidents + intel strip (no alerts table), dossier pivot resolves and degrades cleanly');
  } finally {
    guard.restore();
  }
}

// 22. #intelligence: WAI-ARIA tabs + keyboard nav, filters/pagination reset to page 1, PATCH changed fields + 403/404 keeps edits, MITRE + kill-chain empty state
{
  const guard = createConsoleErrorGuard();
  try {
    assert.equal(parseRoute('#intelligence'), 'intelligence', 'Router must recognize #intelligence');
    makeEnv({ session: { drishti_api_key: 'valid-key-test', drishti_tenant_id: 'tenant-apex-001' } });

    const seenAlertUrls = [];
    const seenPatchBodies = [];
    let patchMode = 'ok';
    let chainMode = 'populated';

    const sampleAlert = {
      alert_id: 'alt-live-001',
      tenant_id: 'tenant-apex-001',
      title: 'SSH Canary Harvest',
      threat_category: 'SSH',
      severity: 'high',
      risk_score: 82,
      confidence: 0.91,
      description: 'Read /home/admin/.env decoy file.',
      summary: 'Initial summary',
      source_ip: '203.0.113.50',
      asset_id: 'ssh-decoy-01',
      session_id: 'sess-1',
      attacker_id: 'atk-tenant-apex-001-203-0-113-50',
      related_event_ids: ['evt-1'],
      mitre_techniques: [{ technique_id: 'T1552.001', name: 'Credentials in Files', tactic: 'Credential Access', confidence: 0.91 }],
      evidence: { rule_id: 'RULE-SSH-011', path: '/home/admin/.env' },
      recommended_actions: ['Block source IP'],
      status: 'new',
      created_at: '2026-12-20T00:00:00Z',
      updated_at: '2026-12-20T00:00:00Z',
    };

    globalThis.fetch = async (url, init) => {
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) return jsonRes({ valid: true, tenant_id: 'tenant-apex-001', key_prefix: 'drishti_live_test' });
      if (url.includes('/api/v1/incidents')) return jsonRes({ items: [] });
      if (url.includes('/api/alerts?') || url.endsWith('/api/alerts')) {
        seenAlertUrls.push(url);
        return jsonRes({ total: 12, page: 1, page_size: 5, total_pages: 3, limit: 5, items: [sampleAlert] });
      }
      if (url.endsWith('/api/alerts/alt-live-001') && (init?.method || 'GET') === 'GET') {
        return jsonRes(sampleAlert);
      }
      if (url.endsWith('/api/alerts/alt-live-001') && init?.method === 'PATCH') {
        seenPatchBodies.push(JSON.parse(init.body));
        if (patchMode === 'forbidden') return jsonRes({ detail: 'Cross-tenant denied' }, 403);
        if (patchMode === 'not_found') return jsonRes({ detail: 'Not found' }, 404);
        const body = JSON.parse(init.body);
        return jsonRes({ ...sampleAlert, ...body, updated_at: '2026-12-20T00:05:00Z' });
      }
      if (url.endsWith('/api/intelligence/mitre-matrix')) {
        return jsonRes({
          total_techniques_detected: 1,
          tactics: {
            'Credential Access': [{ technique_id: 'T1552.001', technique_name: 'Credentials in Files', tactic: 'Credential Access', count: 3, confidence_avg: 0.92 }],
          },
        });
      }
      if (url.endsWith('/api/intelligence/correlation/sequences')) {
        if (chainMode === 'empty') return jsonRes({ total_sequences: 0, sequences: [] });
        return jsonRes({
          total_sequences: 1,
          sequences: [{
            sequence_id: 'seq-live-1',
            tenant_id: 'tenant-apex-001',
            attacker_id: 'atk-tenant-apex-001-203-0-113-50',
            source_ip: '203.0.113.50',
            started_at: '2026-12-20T00:00:00Z',
            last_updated: '2026-12-20T00:10:00Z',
            stages: ['INITIAL_ACCESS', 'CREDENTIAL_ACCESS', 'LATERAL_MOVEMENT'],
            assets_involved: ['ssh-decoy-01', 'pg-decoy-02'],
            event_count: 4,
            narrative_summary: 'Pivot across ssh-decoy-01 and pg-decoy-02.',
            risk_score: 91,
          }],
        });
      }
      return jsonRes({}, 404);
    };

    const store = new DashboardStore();
    await store.connectWorkspace('tenant-apex-001', 'valid-key-test');
    store.setActiveRoute('intelligence');

    // Verify WAI-ARIA tab keyboard navigation helper directly (ArrowRight, ArrowLeft, Home, End)
    const tabContainer = new MiniEl('div');
    const tDet = new MiniEl('button'); tDet.setAttribute('data-intel-tab', 'detections');
    const tMit = new MiniEl('button'); tMit.setAttribute('data-intel-tab', 'mitre');
    const tChn = new MiniEl('button'); tChn.setAttribute('data-intel-tab', 'chains');
    const pDet = new MiniEl('section'); pDet.setAttribute('data-intel-panel', 'detections');
    const pMit = new MiniEl('section'); pMit.setAttribute('data-intel-panel', 'mitre');
    const pChn = new MiniEl('section'); pChn.setAttribute('data-intel-panel', 'chains');
    tabContainer.register('[data-intel-tab]', [tDet, tMit, tChn]);
    tabContainer.register('[data-intel-panel]', [pDet, pMit, pChn]);
    const selectedTabs = [];
    const cleanupAria = bindWaiAriaTabs(tabContainer, 'data-intel-tab', 'data-intel-panel', (id) => selectedTabs.push(id));
    tDet.dispatch('keydown', { key: 'ArrowRight' });
    assert.equal(tMit.getAttribute('aria-selected'), 'true');
    assert.equal(tMit.getAttribute('tabindex'), '0');
    assert.equal(tDet.getAttribute('tabindex'), '-1');
    tMit.dispatch('keydown', { key: 'End' });
    assert.equal(tChn.getAttribute('aria-selected'), 'true');
    tChn.dispatch('keydown', { key: 'Home' });
    assert.equal(tDet.getAttribute('aria-selected'), 'true');
    tDet.dispatch('keydown', { key: 'ArrowLeft' });
    assert.equal(tChn.getAttribute('aria-selected'), 'true');
    assert.deepEqual(selectedTabs, ['mitre', 'chains', 'detections', 'chains']);
    cleanupAria();

    // Mount real intelligence view and wire filter + pagination + drawer controls
    const root = new MiniEl('div');
    const detectionsBody = root.register('[data-intel-detections-body]', new MiniEl());
    const pagEl = root.register('[data-intel-pagination]', new MiniEl());
    const mitreBody = root.register('[data-intel-mitre-body]', new MiniEl());
    const mitreDetail = root.register('[data-intel-technique-detail]', new MiniEl());
    const chainsBody = root.register('[data-intel-chains-body]', new MiniEl());
    const sevSel = root.register('[data-intel-severity]', new MiniEl('select'));
    const catSel = root.register('[data-intel-category]', new MiniEl('select'));
    const stSel = root.register('[data-intel-status]', new MiniEl('select'));
    const psSel = root.register('[data-intel-pagesize]', new MiniEl('select'));
    const nextBtn = new MiniEl('button');
    pagEl.register('[data-intel-next]', nextBtn);
    const openAlertBtn = new MiniEl('button');
    openAlertBtn.dataset.openAlert = 'alt-live-001';
    detectionsBody.register('[data-open-alert]', openAlertBtn);

    const overlay = makeRichOverlay();
    const view = createIntelligenceView({ store, drawer: overlay, announce: () => {}, navigate: () => {} });
    view.mount(root);
    await flush();

    // Sub-tab assertions & exact subtitle
    assert.ok(root.innerHTML.includes('5-minute deduplicated rule triggers across SSH, FTP, HTTP, DB &amp; Honeytokens'));
    assert.ok(root.innerHTML.includes('href="#overview"'));
    assert.ok(mitreBody.innerHTML.includes('T1552.001') && mitreBody.innerHTML.includes('3 hits'), 'MITRE matrix renders count text');
    assert.ok(chainsBody.innerHTML.includes('Reached') && chainsBody.innerHTML.includes('Unreached'), 'Kill-chain rail labels reached/unreached explicitly');
    assert.equal(KILL_CHAIN_STAGE_ORDER.length, 7, 'All 7 backend kill-chain stages present');

    // Pagination then filter change resets page to 1
    nextBtn.dispatch('click');
    await flush();
    assert.ok(seenAlertUrls.at(-1).includes('page=2'), 'Next button requests page=2');
    sevSel.value = 'high';
    sevSel.dispatch('change');
    await flush();
    assert.ok(seenAlertUrls.at(-1).includes('page=1') && seenAlertUrls.at(-1).includes('severity=high'), 'Filter resets to page=1 with severity=high');
    catSel.value = 'SSH';
    catSel.dispatch('change');
    await flush();
    assert.ok(seenAlertUrls.at(-1).includes('threat_category=SSH'), 'Category filter passes exact case-sensitive param');
    stSel.value = 'new';
    stSel.dispatch('change');
    await flush();
    assert.ok(seenAlertUrls.at(-1).includes('status=new'));
    psSel.value = '5';
    psSel.dispatch('change');
    await flush();
    assert.ok(seenAlertUrls.at(-1).includes('page_size=5'));

    // Alert Inspection Drawer + PATCH sends changed fields only
    const patchForm = new MiniEl('form');
    const patchStatus = new MiniEl('select'); patchStatus.value = 'investigating';
    const patchSummary = new MiniEl('textarea'); patchSummary.value = 'Initial summary';
    const patchActions = new MiniEl('textarea'); patchActions.value = 'Block source IP';
    const patchSubmit = new MiniEl('button');
    const patchFeedback = new MiniEl('span');
    const patchErr = new MiniEl('p');
    overlay.body.register('[data-alert-patch-form]', patchForm);
    overlay.body.register('[data-patch-status]', patchStatus);
    overlay.body.register('[data-patch-summary]', patchSummary);
    overlay.body.register('[data-patch-actions]', patchActions);
    overlay.body.register('[data-patch-submit]', patchSubmit);
    overlay.body.register('[data-patch-feedback]', patchFeedback);
    overlay.body.register('[data-patch-error]', patchErr);

    openAlertBtn.dispatch('click');
    await flush();
    assert.ok(overlay.body.innerHTML.includes('RULE-SSH-011'), 'Alert drawer renders extracted rule_id from evidence');
    patchForm.dispatch('submit');
    await flush();
    assert.deepEqual(seenPatchBodies[0], { status: 'investigating' }, 'PATCH must send ONLY changed fields');
    assert.equal(patchFeedback.textContent, 'Saved.');

    // PATCH 403 keeps edits, shows inline error, and does NOT drop workspace out of live mode
    patchMode = 'forbidden';
    patchSummary.value = 'Operator draft note';
    patchForm.dispatch('submit');
    await flush();
    assert.equal(patchSummary.value, 'Operator draft note', '403 failure must keep user edits');
    assert.ok(patchErr.textContent.includes('403'), '403 error must appear inline');
    assert.equal(store.getState().mode, 'live', 'Single-alert 403 must NOT destroy valid live workspace session');

    // PATCH 404 keeps edits and shows inline error
    patchMode = 'not_found';
    patchSummary.value = 'Second draft note';
    patchForm.dispatch('submit');
    await flush();
    assert.equal(patchSummary.value, 'Second draft note', '404 failure must keep user edits');
    assert.ok(patchErr.textContent.includes('404'), '404 error must appear inline');

    // Empty correlated sequences renders non-error in-memory notice
    chainMode = 'empty';
    const refreshBtn = root.register('[data-intel-refresh]', new MiniEl('button'));
    assert.ok(refreshBtn);
    const resEmpty = await store.api.getCorrelationSequences();
    assert.equal(resEmpty.ok, true);
    assert.equal(resEmpty.data.sequences.length, 0);
    // Remount to confirm empty state renders verbatim
    view.unmount();
    view.mount(root);
    await flush();
    assert.ok(chainsBody.innerHTML.includes('data-intel-chains-empty'), 'Empty sequences must show neutral empty state');
    assert.ok(chainsBody.innerHTML.includes('held in memory'), 'Empty state must note in-memory persistence');
    assert.ok(!chainsBody.innerHTML.includes('role="alert"'), 'Empty sequences must NOT look like an error');

    // Technique click populates detail card without calling /api/alerts with unsupported technique param
    assert.ok(mitreDetail);
    assert.ok(!seenAlertUrls.some((u) => u.includes('mitre') || u.includes('technique')), 'Must never send unsupported technique query param');

    view.unmount();
    store.destroy();
    guard.assertClean('Test 22');
    console.log('PASS 22: #intelligence tabs/keys, filters+pagination reset, PATCH diff + 403/404 edit preservation, MITRE & empty kill-chain state verified');
  } finally {
    guard.restore();
  }
}

// 23. Attacker Dossier: Escape/backdrop/focus-trap/focus-restore + replaces drawer + Promise.allSettled partial resilience
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ session: { drishti_api_key: 'valid-key-test', drishti_tenant_id: 'tenant-apex-001' } });
    const docListeners = new Map();
    const triggerBtn = new MiniEl('button');
    globalThis.HTMLElement = MiniEl;
    const backdrop = new MiniEl('div'); backdrop.hidden = true;
    const dialog = new MiniEl('div');
    const kicker = new MiniEl('p');
    const title = new MiniEl('h2');
    const body = new MiniEl('div');
    const closeBtn = new MiniEl('button');
    const docBody = new MiniEl('body');

    globalThis.document = {
      visibilityState: 'visible',
      activeElement: triggerBtn,
      body: docBody,
      querySelector: (sel) => ({
        '[data-soc-drawer-backdrop]': backdrop,
        '[data-soc-drawer]': dialog,
        '[data-soc-drawer-kicker]': kicker,
        '[data-soc-drawer-title]': title,
        '[data-soc-drawer-body]': body,
        '[data-soc-drawer-close]': closeBtn,
      })[sel] || null,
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
    const emitKey = (key, shiftKey = false) => {
      const ev = { key, shiftKey, preventDefault() { this.defaultPrevented = true; } };
      for (const fn of docListeners.get('keydown') || []) fn(ev);
      return ev;
    };

    const drawer = createOverlayController({
      backdrop: '[data-soc-drawer-backdrop]',
      dialog: '[data-soc-drawer]',
      kicker: '[data-soc-drawer-kicker]',
      title: '[data-soc-drawer-title]',
      body: '[data-soc-drawer-body]',
      closeBtn: '[data-soc-drawer-close]',
    });

    // Focus trap setup (createOverlayController uses handleFocusTrapTab -> dialog.querySelectorAll)
    const firstFocusable = new MiniEl('button'); firstFocusable.offsetParent = {};
    const lastFocusable = new MiniEl('button'); lastFocusable.offsetParent = {};
    dialog.querySelectorAll = () => [firstFocusable, lastFocusable];

    globalThis.fetch = async (url) => {
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) return jsonRes({ valid: true, tenant_id: 'tenant-apex-001', key_prefix: 'drishti_live_test' });
      if (url.includes('/api/v1/incidents')) return jsonRes({ items: [] });
      if (url.endsWith('/narrative')) return jsonRes({ detail: 'boom' }, 500);
      if (url.endsWith('/timeline')) {
        return jsonRes({
          attacker_id: 'atk-partial',
          tenant_id: 'tenant-apex-001',
          source_ip: '203.0.113.50',
          first_seen: '2026-12-20T00:00:00Z',
          last_seen: '2026-12-20T00:10:00Z',
          milestones: [{
            timestamp: '2026-12-20T00:05:00Z',
            event_id: 'evt-p-1',
            asset_id: 'ssh-decoy-01',
            source_service: 'ssh',
            event_type: 'canary_triggered',
            stage: 'CREDENTIAL_ACCESS',
            summary: 'Timeline still renders when narrative fails',
            severity: 'high',
          }],
        });
      }
      return jsonRes({}, 404);
    };

    const store = new DashboardStore();
    await store.connectWorkspace('tenant-apex-001', 'valid-key-test');

    // Start from triggerBtn -> open Alert drawer first -> replace with Attacker Dossier
    triggerBtn.focus();
    drawer.open({ kicker: 'Alert', title: 'First Drawer', bodyHtml: '<p>first</p>' });
    await openAttackerDossier({ store, drawer, announce: () => {}, attackerId: 'atk-partial', sourceIpHint: '203.0.113.50' });
    assert.ok(kicker.textContent.includes('Attacker Dossier'), 'Second drawer replaces first without stacking');
    assert.ok(body.innerHTML.includes('Timeline still renders when narrative fails'), 'Timeline must render even when narrative fails');
    assert.ok(body.innerHTML.includes('data-dossier-retry'), 'Failed narrative section shows retryable error');

    // Focus trap forward wrap & backward wrap
    lastFocusable.focus();
    emitKey('Tab', false);
    assert.equal(globalThis.document.activeElement, firstFocusable, 'Tab wraps from last to first inside drawer');
    firstFocusable.focus();
    emitKey('Tab', true);
    assert.equal(globalThis.document.activeElement, lastFocusable, 'Shift+Tab wraps from first to last inside drawer');

    // Escape closes and restores focus to ORIGINAL triggerBtn (before first drawer)
    emitKey('Escape');
    assert.equal(backdrop.hidden, true, 'Escape closes drawer');
    assert.equal(globalThis.document.activeElement, triggerBtn, 'Escape restores focus to original invoking button');

    // Backdrop click also closes cleanly
    await openAttackerDossier({ store, drawer, announce: () => {}, attackerId: 'atk-partial', sourceIpHint: '203.0.113.50' });
    assert.equal(backdrop.hidden, false);
    backdrop.dispatch('click', { target: backdrop });
    assert.equal(backdrop.hidden, true, 'Backdrop click closes drawer');

    store.destroy();
    guard.assertClean('Test 23');
    console.log('PASS 23: Attacker Dossier replaces drawer, traps/restores focus, closes on Esc/backdrop, and survives partial API failure');
  } finally {
    guard.restore();
  }
}

// 24. WS NEW_ALERT badge, toast coalescing (fake clock), different IPs, window expiry, lone rules & malformed frames
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
    const clock = makeFakeClock();
    const store = new DashboardStore({ clock });
    store.setActiveRoute('overview');

    const toastsHistory = [];
    store.subscribeToasts((list) => toastsHistory.push(list.map((t) => ({ title: t.title, message: t.message }))));

    // Malformed frames ignored cleanly
    assert.equal(store.ingestWsFrame('not-json'), false);
    assert.equal(store.ingestWsFrame(JSON.stringify({ type: 'NEW_ALERT' })), false);
    assert.equal(store.ingestWsFrame(JSON.stringify({ type: 'NEW_ALERT', data: { alert_id: 'x', tenant_id: 'other-tenant', title: 'bad' } })), false);
    assert.equal(store.getState().unreadAlertCount, 0);

    // Lone HIGH NEW_ALERT outside #intelligence -> badge only, NO toast
    const mkAlert = (id, ip, severity = 'high') => JSON.stringify({
      type: 'NEW_ALERT',
      data: { alert_id: id, tenant_id: 'tenant-apex-001', title: `Rule ${id}`, threat_category: 'SSH', severity, source_ip: ip },
    });
    const mkIncident = (id, ip, severity = 'CRITICAL') => JSON.stringify({
      type: 'incident.updated',
      data: { id, tenant_id: 'tenant-apex-001', attacker_ip: ip, severity, summary: `Incident ${id}` },
    });

    assert.equal(store.ingestWsFrame(mkAlert('a1', '203.0.113.10', 'high')), true);
    assert.equal(store.getState().unreadAlertCount, 1);
    clock.advance(COALESCE_HOLD_MS);
    assert.equal(toastsHistory.at(-1).length, 0, 'Lone non-CRITICAL NEW_ALERT outside #intelligence must not toast');

    // Paired NEW_ALERT + incident.updated outside #intelligence -> 1 Incident toast; further suppressed inside 3s window
    store.ingestWsFrame(mkAlert('a2', '203.0.113.50', 'critical'));
    store.ingestWsFrame(mkIncident('i2', '203.0.113.50', 'CRITICAL'));
    assert.equal(toastsHistory.at(-1).length, 1, 'Paired arrival emits exactly 1 toast');
    assert.ok(toastsHistory.at(-1)[0].title.includes('Incident'), 'Outside #intelligence, paired toast must be Incident');
    store.ingestWsFrame(mkAlert('a3', '203.0.113.50', 'critical'));
    clock.advance(COALESCE_HOLD_MS);
    assert.equal(toastsHistory.at(-1).length, 1, 'Additional event for same IP inside 3s window is suppressed');
    assert.equal(store.getState().unreadAlertCount, 3, 'Badge still increments when toast is suppressed');

    // Different IP emits a separate toast
    store.ingestWsFrame(mkIncident('i3', '198.51.100.24', 'HIGH'));
    clock.advance(COALESCE_HOLD_MS);
    assert.equal(toastsHistory.at(-1).length, 2, 'Different IP must emit a separate toast');

    // Entering #intelligence clears unread badge; paired arrival inside #intelligence emits Rule Alert toast
    store.setActiveRoute('intelligence');
    assert.equal(store.getState().unreadAlertCount, 0, 'Opening #intelligence clears unread alert badge');
    clock.advance(COALESCE_WINDOW_MS + 10);
    store.ingestWsFrame(mkIncident('i4', '203.0.113.50', 'CRITICAL'));
    store.ingestWsFrame(mkAlert('a4', '203.0.113.50', 'critical'));
    assert.equal(toastsHistory.at(-1).length, 3, 'After window expires, new pair emits toast again');
    assert.ok(toastsHistory.at(-1)[0].title.includes('Rule Alert'), 'Inside #intelligence, paired toast must be Rule Alert');

    // Lone CRITICAL NEW_ALERT outside #intelligence DOES toast
    store.setActiveRoute('overview');
    store.clearToasts();
    store.ingestWsFrame(mkAlert('a5', '192.0.2.99', 'critical'));
    clock.advance(COALESCE_HOLD_MS);
    assert.equal(toastsHistory.at(-1).length, 1, 'Lone CRITICAL alert outside #intelligence emits toast');

    // Events without source_ip are never coalesced
    const emitted = [];
    const standalone = new ToastCoalescer({
      clock,
      getActiveRoute: () => 'intelligence',
      onEmit: (t) => emitted.push(t),
    });
    standalone.submit({ kind: 'alert', tenantId: 't1', sourceIp: null, severity: 'HIGH', shouldToastAlone: true, toast: { severity: 'HIGH', title: 'NoIP 1', message: 'm' } });
    standalone.submit({ kind: 'alert', tenantId: 't1', sourceIp: '', severity: 'HIGH', shouldToastAlone: true, toast: { severity: 'HIGH', title: 'NoIP 2', message: 'm' } });
    assert.equal(emitted.length, 2, 'Events without source_ip must never be coalesced');
    standalone.reset();

    store.destroy();
    guard.assertClean('Test 24');
    console.log('PASS 24: WS NEW_ALERT badge, toast coalescing timings/suppression/routes, lone policy & malformed frame guard verified');
  } finally {
    guard.restore();
  }
}

// 25. Tenant switch clears intelligence/alert/dossier state, resets sub-tab & badge, aborts & discards late old-tenant response
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ session: { drishti_api_key: 'valid-key-test', drishti_tenant_id: 'tenant-alpha' } });
    let resolveLateAlerts = null;
    globalThis.fetch = async (url, init) => {
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) {
        return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'], key_prefix: 'drishti_live_test' });
      }
      if (url.includes('/api/v1/incidents')) return jsonRes({ items: [] });
      if (url.includes('/api/alerts') && init?.headers?.['X-Tenant-ID'] === 'tenant-alpha') {
        return new Promise((resolve) => {
          resolveLateAlerts = () => resolve(jsonRes({
            total: 1,
            page: 1,
            page_size: 10,
            total_pages: 1,
            items: [{ alert_id: 'alt-alpha-secret', tenant_id: 'tenant-alpha', title: 'Alpha Only', threat_category: 'SSH', severity: 'critical', risk_score: 99, confidence: 1, description: 'alpha', related_event_ids: [], mitre_techniques: [], evidence: {}, recommended_actions: [], status: 'new' }],
          }));
        });
      }
      return jsonRes({ total: 0, page: 1, page_size: 10, total_pages: 1, items: [] });
    };

    const store = new DashboardStore();
    await store.connectWorkspace('tenant-alpha', 'valid-key-test');
    store.setIntelligenceSubTab('mitre');
    store.ingestWsFrame(JSON.stringify({
      type: 'NEW_ALERT',
      data: { alert_id: 'a-old', tenant_id: 'tenant-alpha', title: 'Old', threat_category: 'SSH', severity: 'high', source_ip: '203.0.113.50' },
    }));
    assert.equal(store.getState().unreadAlertCount, 1);
    assert.equal(store.getIntelligenceSubTab(), 'mitre');

    const oldSignal = store.getSessionSignal();
    const latePromise = store.api.listAlerts({ page: 1, page_size: 10 });
    await flush();

    // Switch tenant while request is still pending
    await store.connectWorkspace('tenant-beta', 'valid-key-test');
    assert.equal(oldSignal.aborted, true, 'Tenant switch aborts prior session AbortController');
    assert.equal(store.getState().unreadAlertCount, 0, 'Tenant switch resets unread alert badge');
    assert.equal(store.getIntelligenceSubTab(), 'detections', 'Tenant switch resets intelligence sub-tab');

    // Resolve old tenant response AFTER switch
    resolveLateAlerts();
    const lateOutcome = await latePromise;
    assert.equal(lateOutcome.ok, false);
    assert.equal(lateOutcome.kind, 'stale', 'Late tenant-alpha alert response must be discarded');

    store.destroy();
    guard.assertClean('Test 25');
    console.log('PASS 25: Tenant switch resets intel/badge/sub-tab, aborts in-flight requests, and discards late responses');
  } finally {
    guard.restore();
  }
}

// 26. Security: XSS payloads render as inert escaped text & fake token patterns are redacted across all surfaces
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
    const xssPayload = '<img src=x onerror=alert(1)>';
    const fakeToken = 'drishti_ing_test_0000000000';
    const fakePw = 'password=fakevalue01';
    const fakeBearer = 'Bearer faketoken01';

    assert.ok(!redactIntelText(fakeToken).includes(fakeToken), 'drishti_ing token must be redacted');
    assert.ok(!redactIntelText(fakePw).includes('fakevalue01'), 'password= assignment must be redacted');
    assert.ok(!redactIntelText(fakeBearer).includes('faketoken01'), 'Bearer value must be redacted');
    assert.equal(redactIntelText('Password Guessing'), 'Password Guessing', 'Benign MITRE prose stays readable');

    const redVal = redactIntelValue({ note: `leaked ${fakeToken}`, password: 'abc' });
    assert.ok(!JSON.stringify(redVal).includes(fakeToken));
    assert.ok(!JSON.stringify(redVal).includes('"abc"'));

    const store = new DashboardStore();
    await store.boot();
    const demoList = await store.api.listAlerts({ page: 1, page_size: 1 });
    assert.equal(demoList.ok, true);
    const id = demoList.data.items[0].alert_id;
    const patched = await store.api.updateAlert(id, {
      summary: `${xssPayload} ${fakeToken} ${fakePw}`,
    });
    assert.equal(patched.ok, true);

    const root = new MiniEl('div');
    const detBody = root.register('[data-intel-detections-body]', new MiniEl());
    root.register('[data-intel-mitre-body]', new MiniEl());
    root.register('[data-intel-chains-body]', new MiniEl());
    const overlay = makeRichOverlay();
    const view = createIntelligenceView({ store, drawer: overlay, announce: () => {}, navigate: () => {} });
    view.mount(root);
    await flush();

    assert.ok(!detBody.innerHTML.includes('<img'), 'XSS payload must NOT render as raw HTML element');
    assert.ok(detBody.innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'), 'XSS payload must be HTML-escaped');
    assert.ok(!detBody.innerHTML.includes(fakeToken), 'Fake token pattern must be redacted in alert table');
    assert.ok(!detBody.innerHTML.includes('fakevalue01'), 'Fake password assignment must be redacted in alert table');

    // WS parser redacts tokens inside NEW_ALERT
    const wsEvent = parseDashboardWsFrame(
      JSON.stringify({
        type: 'NEW_ALERT',
        data: {
          alert_id: 'alt-xss-1',
          tenant_id: 'tenant-apex-001',
          title: `${xssPayload} ${fakeToken}`,
          threat_category: 'SSH',
          severity: 'high',
          source_ip: '203.0.113.50',
          evidence: { note: `${fakePw}` },
        },
      }),
      'tenant-apex-001',
    );
    assert.ok(wsEvent && wsEvent.type === 'NEW_ALERT');
    assert.ok(!wsEvent.data.title.includes(fakeToken));
    assert.ok(!wsEvent.item.message.includes(fakeToken));
    assert.ok(!JSON.stringify(wsEvent.data.evidence).includes('fakevalue01'));

    view.unmount();
    store.destroy();
    guard.assertClean('Test 26');
    console.log('PASS 26: XSS escaped inertly and fake token/credential patterns redacted across alerts & WS');
  } finally {
    guard.restore();
  }
}

// 27. Offline Demo mode executes full intelligence flow with zero network calls and zero console errors
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ hostname: 'drishti.github.io', protocol: 'https:', host: 'drishti.github.io' });
    let fetchCalls = 0;
    globalThis.fetch = async () => { fetchCalls += 1; throw new Error('Network disabled in offline demo test'); };

    const store = new DashboardStore();
    await store.boot();
    assert.equal(store.getState().mode, 'demo');

    const root = new MiniEl('div');
    root.register('[data-intel-detections-body]', new MiniEl());
    root.register('[data-intel-mitre-body]', new MiniEl());
    root.register('[data-intel-chains-body]', new MiniEl());
    const overlay = makeRichOverlay();

    const view = createIntelligenceView({ store, drawer: overlay, announce: () => {}, navigate: () => {} });
    view.mount(root);
    await flush();
    assert.equal(store.simulateDemoCoalescedPair('203.0.113.50'), true);
    await openAttackerDossier({
      store,
      drawer: overlay,
      announce: () => {},
      attackerId: 'atk-tenant-apex-001-203-0-113-50',
      sourceIpHint: '203.0.113.50',
    });
    assert.ok(overlay.body.innerHTML.includes('Behavioral Profile'));
    assert.equal(fetchCalls, 0, 'Demo mode must make zero network requests');

    view.unmount();
    store.destroy();
    guard.assertClean('Test 27');
    console.log('PASS 27: Offline Demo mode completes full intelligence & dossier flow with 0 network calls and 0 console errors');
  } finally {
    guard.restore();
  }
}

// 28. proxy_offline: true stays in DEMO mode & restart() sends X-Drishti-Probe-Fresh: 1 on same-origin proxy
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ session: { drishti_tenant_id: 'tenant-apex-001' } });
    const healthHeaders = [];
    globalThis.fetch = async (url, init) => {
      if (url.endsWith('/api/health')) {
        healthHeaders.push(init?.headers || {});
        return jsonRes({ status: 'offline', database: 'disconnected', proxy_offline: true }, 200);
      }
      return jsonRes({}, 404);
    };
    const bridge = new LiveBridge();
    const res = await bridge.restart();
    assert.equal(res.status, 'unreachable');
    assert.equal(bridge.getState().mode, 'demo');
    assert.equal(healthHeaders[0]['X-Drishti-Probe-Fresh'], '1', 'Explicit restart() must bypass Vite negative cache');
    bridge.stop();

    const store = new DashboardStore();
    await store.boot();
    assert.equal(store.getState().mode, 'demo');
    assert.equal(healthHeaders[1]['X-Drishti-Probe-Fresh'], undefined, 'Passive boot must NOT bypass negative cache');
    store.destroy();

    guard.assertClean('Test 28');
    console.log('PASS 28: proxy_offline keeps DEMO mode and restart() bypasses negative cache via X-Drishti-Probe-Fresh');
  } finally {
    guard.restore();
  }
}

// 29. DashboardApiClient deduplicates concurrent identical GETs and isolates caller abort signals
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ session: { drishti_api_key: 'valid-key-test', drishti_tenant_id: 'tenant-apex-001' } });
    let statsFetches = 0;
    let resolveStats = null;
    globalThis.fetch = async (url) => {
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) return jsonRes({ valid: true, tenant_id: 'tenant-apex-001', key_prefix: 'drishti_live_test' });
      if (url.includes('/api/v1/incidents')) return jsonRes({ items: [] });
      if (url.endsWith('/api/dashboard/stats')) {
        statsFetches += 1;
        return new Promise((resolve) => {
          resolveStats = () => resolve(jsonRes({ total_events: 42, severity_breakdown: { low: 2 }, top_targeted_services: [] }));
        });
      }
      return jsonRes({}, 404);
    };

    const store = new DashboardStore();
    await store.connectWorkspace('tenant-apex-001', 'valid-key-test');

    const ctrlA = new AbortController();
    const ctrlB = new AbortController();
    const pA = store.api.getStats(ctrlA.signal);
    const pB = store.api.getStats(ctrlB.signal);
    assert.equal(statsFetches, 1, 'Identical concurrent GETs must share one network fetch');

    ctrlA.abort();
    const resA = await pA;
    assert.equal(resA.ok, false);
    assert.equal(resA.kind, 'aborted');

    resolveStats();
    const resB = await pB;
    assert.equal(resB.ok, true);
    assert.equal(resB.data.total_events, 42, 'Aborting caller A must not cancel caller B');

    store.destroy();
    guard.assertClean('Test 29');
    console.log('PASS 29: In-flight GET deduplication shares one fetch and isolates caller AbortSignals');
  } finally {
    guard.restore();
  }
}

// 30. #overview boot fetches ONLY stats, incidents, and intelligence/overview (no breadcrumbs or EDL)
{
  const guard = createConsoleErrorGuard();
  try {
    makeEnv({ session: { drishti_api_key: 'valid-key-test', drishti_tenant_id: 'tenant-apex-001' } });
    const overviewUrls = [];
    globalThis.fetch = async (url) => {
      overviewUrls.push(url);
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) return jsonRes({ valid: true, tenant_id: 'tenant-apex-001', key_prefix: 'drishti_live_test' });
      if (url.includes('/api/v1/incidents')) return jsonRes({ items: [] });
      if (url.endsWith('/api/dashboard/stats')) return jsonRes({ total_events: 10, severity_breakdown: {}, top_targeted_services: [] });
      if (url.endsWith('/api/intelligence/overview')) {
        return jsonRes({
          total_alerts: 2,
          active_threats: 1,
          average_risk_score: 65,
          active_attackers: 1,
          top_techniques: [],
          kill_chain_breakdown: {},
        });
      }
      return jsonRes({}, 404);
    };

    const store = new DashboardStore();
    await store.connectWorkspace('tenant-apex-001', 'valid-key-test');
    await flush();
    overviewUrls.length = 0;

    const root = new MiniEl('div');
    root.register('[data-ov-kpis]', new MiniEl());
    root.register('[data-ov-intel-strip]', new MiniEl());
    root.register('[data-ov-bars]', new MiniEl());
    root.register('[data-ov-feed]', new MiniEl());
    root.register('[data-ov-stream-list]', new MiniEl('ul'));

    const view = createOverviewView({ store, drawer: makeRichOverlay(), announce: () => {} });
    view.mount(root);
    await flush();

    assert.ok(overviewUrls.some((u) => u.endsWith('/api/dashboard/stats')), '#overview must fetch stats');
    assert.ok(overviewUrls.some((u) => u.includes('/api/v1/incidents')), '#overview must fetch incidents');
    assert.ok(overviewUrls.some((u) => u.endsWith('/api/intelligence/overview')), '#overview must fetch intelligence overview');
    assert.ok(!overviewUrls.some((u) => u.includes('/api/v1/breadcrumbs/graph')), '#overview must NOT eagerly fetch breadcrumbs/graph');
    assert.ok(!overviewUrls.some((u) => u.includes('/api/v1/threat-intel/blocklist')), '#overview must NOT eagerly fetch EDL blocklist');

    // Also verify mounting #overview right after connectWorkspace deduplicates /api/v1/incidents
    const dedupUrls = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      dedupUrls.push(url);
      if (url.includes('/api/v1/incidents')) {
        await new Promise((r) => setTimeout(r, 15));
      }
      return origFetch(url, init);
    };
    const store2 = new DashboardStore();
    await store2.connectWorkspace('tenant-apex-001', 'valid-key-test');
    const view2 = createOverviewView({ store: store2, drawer: makeRichOverlay(), announce: () => {} });
    view2.mount(root);
    await new Promise((r) => setTimeout(r, 40));
    const incCount = dedupUrls.filter((u) => u.includes('/api/v1/incidents')).length;
    assert.equal(incCount, 1, 'connectWorkspace() + #overview mount must share 1 /api/v1/incidents fetch');

    view.unmount();
    view2.unmount();
    store.destroy();
    store2.destroy();
    guard.assertClean('Test 30');
    console.log('PASS 30: #overview boot fetches only active-route endpoints and deduplicates /incidents with boot refresh');
  } finally {
    guard.restore();
  }
}

// 31. WS 4401/4403 clears sessionStorage key, prevents reconnect loops, drops to DEMO, and unreachable restart never stores key
{
  const guard = createConsoleErrorGuard();
  try {
    // 31a. LiveBridge unreachable restart must NOT store candidate key
    const envUnreach = makeEnv();
    globalThis.fetch = async () => { throw new Error('ECONNREFUSED'); };
    const bUnreach = new LiveBridge();
    const unreachRes = await bUnreach.restart({ tenantId: 'acme-lab', apiKey: 'unverified-candidate' });
    assert.equal(unreachRes.status, 'unreachable');
    assert.equal(envUnreach.store.get('drishti_api_key'), undefined, 'Unverified key must not be persisted when backend is unreachable');
    bUnreach.stop();

    // 31b. LiveBridge WS 4401 and 4403 clear key, drop to DEMO, and schedule NO reconnect timer
    for (const closeCode of [4401, 4403]) {
      const env = makeEnv({ session: { drishti_api_key: 'live-session-key', drishti_tenant_id: 'tenant-apex-001' } });
      globalThis.fetch = async (url, init) => {
        if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
        if (url.includes('/api/v1/auth/verify')) {
          return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'], key_prefix: 'drishti_live_test' });
        }
        return jsonRes({ total_events: 5, active_sessions: 1, recent_events: [] });
      };
      const bridge = new LiveBridge();
      const res = await bridge.restart();
      assert.equal(res.status, 'connected');
      const sock = env.createdSockets[0];
      sock.onclose({ code: closeCode });
      assert.equal(bridge.getState().mode, 'demo', `LiveBridge must drop to DEMO on WS ${closeCode}`);
      assert.equal(env.store.get('drishti_api_key'), undefined, `LiveBridge must clear key on WS ${closeCode}`);
      const reconnects = env.timers.filter((t) => t.kind === 'timeout' && t.active && [1500, 3000, 6000].includes(t.ms));
      assert.equal(reconnects.length, 0, `LiveBridge must NOT schedule reconnect on WS ${closeCode}`);
      bridge.stop();
    }

    // 31c. DashboardStore + DashboardWsClient 4401/4403 clears key, drops to DEMO, and schedules NO reconnect timer
    for (const closeCode of [4401, 4403]) {
      const env = makeEnv();
      globalThis.fetch = async (url, init) => {
        if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
        if (url.includes('/api/v1/auth/verify')) {
          return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'], key_prefix: 'drishti_live_test' });
        }
        return jsonRes({ items: [] });
      };
      const store = new DashboardStore();
      const res = await store.connectWorkspace('tenant-apex-001', 'dash-session-key');
      assert.equal(res.status, 'connected');
      assert.equal(env.store.get('drishti_api_key'), 'dash-session-key');
      const sock = env.createdSockets[0];
      sock.readyState = 1;
      sock.onopen();
      assert.deepEqual(JSON.parse(sock.sent[0]), {
        type: 'auth',
        api_key: 'dash-session-key',
        tenant_id: 'tenant-apex-001',
      });
      sock.onclose({ code: closeCode });
      await flush();
      assert.equal(store.getState().mode, 'demo', `DashboardStore must drop to DEMO on WS ${closeCode}`);
      assert.equal(env.store.get('drishti_api_key'), undefined, `DashboardStore must clear key on WS ${closeCode}`);
      const pendingReconnects = env.timers.filter(
        (t) => t.kind === 'timeout' && t.active && t.ms >= 700 && t.ms <= 35000 && t.ms !== 7000,
      );
      assert.equal(pendingReconnects.length, 0, `DashboardWsClient must NOT schedule reconnect on WS ${closeCode}`);
      assert.equal(env.createdSockets.length, 1, `DashboardWsClient must NOT open a second socket on WS ${closeCode}`);
      store.destroy();
    }

    guard.assertClean('Test 31');
    console.log('PASS 31: WS 4401/4403 clears key, halts reconnect loops, falls back to DEMO, and unreachable restart never stores key');
  } finally {
    guard.restore();
  }
}

// 32. LiveBridge skips /ws/events without API key, rejects blank candidate key, and preserves tenant switching
{
  const guard = createConsoleErrorGuard();
  try {
    // 32a. Missing API key on start() with healthy backend skips auth/verify, stats, and /ws/events
    const envNoKey = makeEnv();
    globalThis.fetch = async (url) => {
      envNoKey.calls.fetch.push(url);
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      return jsonRes({ detail: 'should not be called' }, 401);
    };
    const bridgeNoKey = new LiveBridge();
    bridgeNoKey.start();
    await flush();
    assert.equal(bridgeNoKey.getState().mode, 'demo');
    assert.equal(envNoKey.calls.ws.length, 0, 'Must NOT open /ws/events when no API key is in sessionStorage');
    assert.equal(
      envNoKey.calls.fetch.some((u) => u.includes('/api/v1/auth/verify') || u.includes('/api/dashboard/stats')),
      false,
      'Must NOT send auth/verify or stats requests when no API key is stored',
    );
    const activeTimers = envNoKey.timers.filter((t) => t.active);
    assert.equal(activeTimers.length, 0, 'Must NOT schedule retry/heartbeat/stats timers without API key');

    // 32b. Blank candidate key via restart() returns 401 auth_error without opening /ws/events
    const blankRes = await bridgeNoKey.restart({ tenantId: 'tenant-apex-001', apiKey: '' });
    assert.equal(blankRes.status, 'auth_error');
    assert.equal(blankRes.httpStatus, 401);
    assert.equal(envNoKey.calls.ws.length, 0);
    bridgeNoKey.stop();

    // 32c. Tenant switching closes old socket, resets pending stats, and re-authenticates new tenant
    const envSwitch = makeEnv();
    globalThis.fetch = async (url, init) => {
      if (url.endsWith('/api/health')) return jsonRes({ status: 'healthy', database: 'connected' });
      if (url.includes('/api/v1/auth/verify')) {
        return jsonRes({ valid: true, tenant_id: init?.headers?.['X-Tenant-ID'], key_prefix: 'drishti_live_sw' });
      }
      return jsonRes({ total_events: 9, active_sessions: 1, recent_events: [] });
    };
    const bridgeSw = new LiveBridge();
    await bridgeSw.restart({ tenantId: 'tenant-alpha', apiKey: 'alpha-key' });
    const sockAlpha = envSwitch.createdSockets[0];
    let alphaClosed = false;
    sockAlpha.close = () => { alphaClosed = true; sockAlpha.readyState = 3; };
    sockAlpha.readyState = 1;
    sockAlpha.onopen();
    assert.deepEqual(JSON.parse(sockAlpha.sent[0]), {
      type: 'auth',
      api_key: 'alpha-key',
      tenant_id: 'tenant-alpha',
    });

    await bridgeSw.restart({ tenantId: 'tenant-beta', apiKey: 'beta-key' });
    assert.equal(alphaClosed, true, 'Switching tenant must close prior WebSocket');
    assert.equal(bridgeSw.getState().mode, 'demo', 'Must wait for new tenant auth_ok before LIVE');
    const sockBeta = envSwitch.createdSockets[1];
    assert.ok(sockBeta.url.includes('tenant_id=tenant-beta'));
    assert.ok(!sockBeta.url.includes('beta-key'), 'API key must never appear in WS URL');
    sockBeta.readyState = 1;
    sockBeta.onopen();
    assert.deepEqual(JSON.parse(sockBeta.sent[0]), {
      type: 'auth',
      api_key: 'beta-key',
      tenant_id: 'tenant-beta',
    });
    sockBeta.onmessage({ data: JSON.stringify({ type: 'auth_ok', tenant_id: 'tenant-beta' }) });
    assert.equal(bridgeSw.getState().mode, 'live');
    assert.equal(bridgeSw.getState().tenantId, 'tenant-beta');
    bridgeSw.stop();

    guard.assertClean('Test 32');
    console.log('PASS 32: Missing key skips /ws/events in DEMO, blank candidate returns 401, and tenant switch re-auths cleanly');
  } finally {
    guard.restore();
  }
}

// 33. Render bare hostname in VITE_API_BASE_URL prepends https:// and derives wss:// without breaking localhost/static guard
{
  const bundleWithEnv = (envObj) => {
    const out = esbuild.buildSync({
      entryPoints: [resolveFromFrontend('frontend/src/lib/bridgeCore.ts')],
      bundle: true,
      format: 'esm',
      platform: 'neutral',
      write: false,
      define: {
        'import.meta.env': JSON.stringify(envObj),
        __DRISHTI_PROXY_HOST__: JSON.stringify('localhost:8000'),
      },
    });
    return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  };

  makeEnv({ hostname: 'drishti-web.onrender.com', protocol: 'https:', host: 'drishti-web.onrender.com' });
  const renderMod = await bundleWithEnv({ VITE_API_BASE_URL: 'drishti-api.onrender.com/' });
  const cfg = renderMod.resolveBackendConfig('tenant-apex-001');
  assert.equal(cfg.shouldProbe, true);
  assert.equal(cfg.apiBase, 'https://drishti-api.onrender.com');
  assert.equal(cfg.wsBase, 'wss://drishti-api.onrender.com');
  assert.equal(cfg.hostLabel, 'drishti-api.onrender.com');

  const httpMod = await bundleWithEnv({ VITE_API_BASE_URL: 'http://localhost:8000' });
  const httpCfg = httpMod.resolveBackendConfig('tenant-apex-001');
  assert.equal(httpCfg.apiBase, 'http://localhost:8000');
  assert.equal(httpCfg.wsBase, 'ws://localhost:8000');

  assert.equal(renderMod.normalizeApiBaseUrl(''), '');
  assert.equal(renderMod.normalizeApiBaseUrl('drishti-api.onrender.com'), 'https://drishti-api.onrender.com');
  assert.equal(renderMod.normalizeApiBaseUrl('drishti-api.onrender.com:8443/'), 'https://drishti-api.onrender.com:8443');
  const badMod = await bundleWithEnv({ VITE_API_BASE_URL: 'javascript:alert(1)' });
  assert.equal(badMod.resolveBackendConfig('tenant-apex-001').shouldProbe, false);

  const emptyMod = await bundleWithEnv({});
  assert.equal(emptyMod.resolveBackendConfig('tenant-apex-001').shouldProbe, false, 'Empty VITE_API_BASE_URL off localhost must stay in static-host DEMO guard');
  makeEnv({ hostname: 'localhost', protocol: 'http:', host: '127.0.0.1:5173' });
  const localEmptyCfg = emptyMod.resolveBackendConfig('tenant-apex-001');
  assert.equal(localEmptyCfg.shouldProbe, true);
  assert.equal(localEmptyCfg.apiBase, '');
  assert.equal(localEmptyCfg.wsBase, 'ws://127.0.0.1:5173');
  console.log('PASS 33: Bare Render host normalizes to https:// and wss:// while preserving localhost & static-host guard');
}

