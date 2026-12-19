import { SITE } from '../config/content';
import {
  clearStoredApiKey,
  getStoredSessionMeta,
  setStoredSession,
  type ConnectResult,
  type LiveBridge,
} from '../lib/liveBridge';
import { copyToClipboard, escHtml, prefersReducedMotion, qs } from '../utils/dom';
import { getSelectedTier } from './plans';

export type ModalKind = 'signin' | 'deploy' | 'docs';

export const COMPOSE_DECOY_SERVICES = [
  { value: 'ssh-honeypot', label: 'SSH (:2222)' },
  { value: 'ftp-honeypot', label: 'FTP (:2121)' },
  { value: 'web-honeypot', label: 'Web Admin (:8080)' },
  { value: 'db-honeypot', label: 'PG / MySQL (:5432 / :3306)' },
] as const;

export const COMPOSE_CORE_SERVICES = ['central-backend', 'collector-daemon'] as const;

const TENANT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

export function buildDeployCommand(
  tenant: string,
  tierId: string,
  decoyServices: string[],
  includeCore = true,
): string {
  const ordered = includeCore ? [...COMPOSE_CORE_SERVICES, ...decoyServices] : [...decoyServices];
  return [
    `export DRISHTI_TENANT_ID="${tenant}"`,
    `export DRISHTI_PLAN="${tierId}"`,
    `# Set BACKEND_API_KEY in .env (copy from .env.example)`,
    `docker compose up -d --build ${ordered.join(' ')}`,
  ].join('\n');
}

export interface ModalBridgeAdapter {
  getState: LiveBridge['getState'];
  getTargetHostLabel: LiveBridge['getTargetHostLabel'];
  restart: () => Promise<ConnectResult>;
  disconnectToDemo: () => void;
}

export function initModals(bridge?: ModalBridgeAdapter): (kind: ModalKind) => void {
  const backdrop = qs<HTMLElement>('[data-modal-backdrop]');
  const dialog = qs<HTMLElement>('[data-modal]');
  const kickerEl = qs<HTMLElement>('[data-modal-kicker]');
  const titleEl = qs<HTMLElement>('[data-modal-title]');
  const bodyEl = qs<HTMLElement>('[data-modal-body]');
  const closeBtn = qs<HTMLButtonElement>('[data-modal-close]');

  if (!backdrop || !dialog || !kickerEl || !titleEl || !bodyEl || !closeBtn) {
    return () => {};
  }

  let lastFocus: HTMLElement | null = null;
  let pendingTimers: number[] = [];
  let viewGen = 0;

  const clearPendingTimers = () => {
    pendingTimers.forEach((id) => window.clearTimeout(id));
    pendingTimers = [];
  };

  const schedule = (fn: () => void, ms: number, gen: number) => {
    const id = window.setTimeout(() => {
      pendingTimers = pendingTimers.filter((t) => t !== id);
      if (gen !== viewGen || backdrop.hidden) return;
      fn();
    }, ms);
    pendingTimers.push(id);
  };

  const bindSwitchers = () => {
    bodyEl.querySelectorAll<HTMLButtonElement>('[data-switch-modal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset.switchModal as ModalKind | undefined;
        if (next) open(next);
      });
    });
  };

  const close = () => {
    viewGen += 1;
    clearPendingTimers();
    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    const restore = lastFocus;
    lastFocus = null;
    restore?.focus();
  };

  const renderSignin = (gen: number) => {
    const session = getStoredSessionMeta();
    const state = bridge?.getState() ?? {
      mode: 'demo' as const,
      hostLabel: 'demo',
      tenantId: session.tenantId,
    };
    const isLive = state.mode === 'live';
    const showDisconnect = isLive || session.hasTenant || session.hasApiKey;

    kickerEl.textContent = 'Workspace Access';
    titleEl.textContent = 'Connect DRISHTI Workspace';
    bodyEl.innerHTML = `
      <div class="m-status ${isLive ? 'm-status-live' : 'm-status-demo'}" role="status">
        <i class="m-status-dot" aria-hidden="true"></i>
        <span>${
          isLive
            ? `LIVE · ${escHtml(state.hostLabel)} (tenant: <code>${escHtml(state.tenantId)}</code>)`
            : 'DEMO MODE · Simulated telemetry active'
        }</span>
      </div>
      <p class="modal-note">
        Connect directly to your local or remote DRISHTI backend. Credentials stay in
        <code>sessionStorage</code> for this tab only and are never logged or saved to
        <code>localStorage</code>.
      </p>
      <form class="m-form" novalidate data-signin-form>
        <div class="m-field">
          <label for="signin-tenant">Tenant ID</label>
          <input
            class="m-input"
            id="signin-tenant"
            type="text"
            autocomplete="off"
            value="${escHtml(session.tenantId)}"
            placeholder="tenant-apex-001"
            required
          />
          <p class="m-err" role="alert" data-signin-tenant-err></p>
        </div>
        <div class="m-field">
          <label for="signin-api-key">Workspace API key (optional for open local dev)</label>
          <input
            class="m-input"
            id="signin-api-key"
            type="password"
            autocomplete="off"
            placeholder="${session.hasApiKey ? 'Stored in session — leave blank to clear' : 'Paste X-API-Key if required'}"
          />
          <p class="m-err" role="alert" data-signin-err></p>
        </div>
        <div class="m-actions">
          <button class="pill solid" type="submit" data-signin-submit>
            <span>${isLive ? 'Reconnect workspace' : 'Connect workspace'}</span>
            <span class="arrow" aria-hidden="true">&rarr;</span>
          </button>
          ${
            showDisconnect
              ? '<button class="pill ghost-dark small" type="button" data-signin-disconnect>Disconnect / Switch to Demo</button>'
              : ''
          }
          <button class="pill ghost-dark small" type="button" data-switch-modal="deploy">Deploy a decoy</button>
        </div>
      </form>
      <div data-signin-result hidden></div>
    `;

    const form = qs<HTMLFormElement>('[data-signin-form]', bodyEl);
    const tenantInput = qs<HTMLInputElement>('#signin-tenant', bodyEl);
    const keyInput = qs<HTMLInputElement>('#signin-api-key', bodyEl);
    const tenantErrEl = qs<HTMLElement>('[data-signin-tenant-err]', bodyEl);
    const errEl = qs<HTMLElement>('[data-signin-err]', bodyEl);
    const submitBtn = qs<HTMLButtonElement>('[data-signin-submit]', bodyEl);
    const disconnectBtn = qs<HTMLButtonElement>('[data-signin-disconnect]', bodyEl);
    const resultEl = qs<HTMLElement>('[data-signin-result]', bodyEl);
    const defaultSubmitHtml = submitBtn?.innerHTML ?? '';

    const handleDisconnect = () => {
      bridge?.disconnectToDemo();
      if (gen === viewGen && !backdrop.hidden) {
        renderSignin(gen);
        bindSwitchers();
      }
    };

    disconnectBtn?.addEventListener('click', handleDisconnect);

    form?.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearPendingTimers();
      if (errEl) errEl.textContent = '';
      if (tenantErrEl) tenantErrEl.textContent = '';
      tenantInput?.removeAttribute('aria-invalid');
      keyInput?.removeAttribute('aria-invalid');

      const tenant = (tenantInput?.value.trim() || '').toLowerCase();
      const apiKey = keyInput?.value.trim() || '';

      if (!TENANT_RE.test(tenant)) {
        if (tenantErrEl) {
          tenantErrEl.textContent = 'Use 3–32 lowercase letters, digits, or hyphens (e.g. tenant-apex-001).';
        }
        tenantInput?.setAttribute('aria-invalid', 'true');
        tenantInput?.focus();
        return;
      }

      setStoredSession(tenant, apiKey || undefined);

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Connecting&hellip;</span>';
      }

      const result: ConnectResult = bridge
        ? await bridge.restart()
        : { status: 'unreachable', hostLabel: 'localhost:8000', tenantId: tenant, staticHost: true };

      if (gen !== viewGen || backdrop.hidden) return;

      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.innerHTML = defaultSubmitHtml;
      }

      if (result.status === 'connected') {
        if (form) form.hidden = true;
        if (resultEl) {
          resultEl.hidden = false;
          resultEl.innerHTML = `
            <div class="m-success">
              <p class="m-success-title">Connected to ${escHtml(result.hostLabel)} as ${escHtml(result.tenantId)}</p>
              <p class="modal-note m-note-light">
                Live Hero event counter (${result.totalEvents.toLocaleString('en-US')} total) and
                Pillar 03 WebSocket kill-chain stream are now active.
              </p>
              <div class="m-actions">
                <button class="pill solid small" type="button" data-modal-done>Done</button>
                <button class="pill ghost small" type="button" data-result-disconnect>Disconnect</button>
              </div>
            </div>
          `;
          qs('[data-modal-done]', resultEl)?.addEventListener('click', close);
          qs('[data-result-disconnect]', resultEl)?.addEventListener('click', handleDisconnect);
        }
        const statusEl = qs('.m-status', bodyEl);
        if (statusEl) {
          statusEl.className = 'm-status m-status-live';
          statusEl.innerHTML = `<i class="m-status-dot" aria-hidden="true"></i><span>LIVE · ${escHtml(result.hostLabel)} (tenant: <code>${escHtml(result.tenantId)}</code>)</span>`;
        }
        return;
      }

      if (result.status === 'auth_error') {
        clearStoredApiKey();
        if (keyInput) {
          keyInput.value = '';
          keyInput.setAttribute('aria-invalid', 'true');
          keyInput.focus();
        }
        if (errEl) {
          errEl.textContent = 'Invalid API key or tenant permissions. Check X-API-Key and try again.';
        }
        return;
      }

      const targetHost =
        result.staticHost || result.hostLabel === 'demo'
          ? 'localhost:8000'
          : result.hostLabel;
      if (errEl) {
        errEl.textContent = `DRISHTI backend (${targetHost}) is offline or unreachable from this origin. DEMO MODE telemetry remains active.`;
      }
    });
  };

  const renderDeploy = (gen: number) => {
    const selected = getSelectedTier();
    const session = getStoredSessionMeta();
    const defaultTenant = TENANT_RE.test(session.tenantId) ? session.tenantId : 'lab-alpha';

    kickerEl.textContent = '60-Second Provisioning';
    titleEl.textContent = 'Deploy a decoy';
    bodyEl.innerHTML = `
      <p class="modal-note">
        Configure an isolated tenant profile and generate a ready-to-run Docker Compose command
        matching <code>docker-compose.yml</code>. Signing secrets are loaded strictly from your
        <code>.env</code> — never hardcoded.
      </p>
      <form class="m-form" novalidate data-deploy-form>
        <div class="m-field">
          <label for="deploy-tier">Deployment tier</label>
          <select class="m-select" id="deploy-tier">
            ${SITE.plans.tiers
              .map(
                (t) =>
                  `<option value="${escHtml(t.id)}" ${t.id === selected.id ? 'selected' : ''}>${escHtml(t.name)} (${escHtml(t.rangeLabel)})</option>`,
              )
              .join('')}
          </select>
        </div>
        <div class="m-field">
          <label for="deploy-tenant">Tenant identifier</label>
          <input class="m-input" id="deploy-tenant" type="text" value="${escHtml(defaultTenant)}" placeholder="tenant-apex-001" required />
          <p class="m-err" role="alert" data-deploy-err></p>
        </div>
        <div class="m-field">
          <label>Decoy services</label>
          <div class="m-checks">
            ${COMPOSE_DECOY_SERVICES.map(
              (svc) =>
                `<label class="m-check"><input type="checkbox" name="svc" value="${svc.value}" checked />${escHtml(svc.label)}</label>`,
            ).join('')}
          </div>
          <label class="m-check m-check-core">
            <input type="checkbox" name="include-core" checked />
            Include backend &amp; collector (<code>central-backend</code>, <code>collector-daemon</code>)
          </label>
        </div>
        <div class="m-actions">
          <button class="pill solid" type="submit" data-deploy-submit>
            <span>Generate config</span>
            <span class="arrow" aria-hidden="true">&rarr;</span>
          </button>
          <button class="pill ghost-dark small" type="button" data-switch-modal="docs">API docs</button>
        </div>
      </form>
      <div data-deploy-result hidden></div>
    `;

    const form = qs<HTMLFormElement>('[data-deploy-form]', bodyEl);
    const tierEl = qs<HTMLSelectElement>('#deploy-tier', bodyEl);
    const tenantEl = qs<HTMLInputElement>('#deploy-tenant', bodyEl);
    const includeCoreEl = qs<HTMLInputElement>('input[name="include-core"]', bodyEl);
    const errEl = qs<HTMLElement>('[data-deploy-err]', bodyEl);
    const submitBtn = qs<HTMLButtonElement>('[data-deploy-submit]', bodyEl);
    const resultEl = qs<HTMLElement>('[data-deploy-result]', bodyEl);

    form?.addEventListener('submit', (e) => {
      e.preventDefault();
      clearPendingTimers();
      const tenant = (tenantEl?.value.trim() || '').toLowerCase();
      const services = Array.from(bodyEl.querySelectorAll<HTMLInputElement>('input[name="svc"]:checked')).map(
        (el) => el.value,
      );
      if (!TENANT_RE.test(tenant)) {
        if (errEl) errEl.textContent = 'Use 3–32 lowercase letters, digits, or hyphens (e.g. tenant-apex-001).';
        tenantEl?.setAttribute('aria-invalid', 'true');
        tenantEl?.focus();
        return;
      }
      if (services.length === 0) {
        if (errEl) errEl.textContent = 'Select at least one decoy service.';
        return;
      }
      if (errEl) errEl.textContent = '';
      tenantEl?.removeAttribute('aria-invalid');

      const tierId = tierEl?.value || selected.id;
      const includeCore = includeCoreEl ? includeCoreEl.checked : true;
      const cmd = buildDeployCommand(tenant, tierId, services, includeCore);

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Generating&hellip;</span>';
      }

      schedule(
        () => {
          if (form) form.hidden = true;
          if (resultEl) {
            resultEl.hidden = false;
            resultEl.innerHTML = `
              <div class="m-success">
                <p class="m-success-title">Deployment manifest ready · ${escHtml(tierId)}</p>
                <pre class="m-cmd">${escHtml(cmd)}</pre>
                <div class="m-actions">
                  <button class="pill solid small" type="button" data-copy-cmd>Copy command</button>
                  <button class="pill ghost small" type="button" data-modal-done>Close</button>
                </div>
              </div>
            `;
            const copyBtn = qs<HTMLButtonElement>('[data-copy-cmd]', resultEl);
            copyBtn?.addEventListener('click', async () => {
              const ok = await copyToClipboard(cmd);
              copyBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
            });
            qs('[data-modal-done]', resultEl)?.addEventListener('click', close);
          }
        },
        prefersReducedMotion() ? 0 : 420,
        gen,
      );
    });
  };

  const renderDocs = () => {
    kickerEl.textContent = 'API & Port Reference';
    titleEl.textContent = 'DRISHTI Integration Docs';
    bodyEl.innerHTML = `
      <p class="modal-note">
        Consume normalized deception telemetry via the central FastAPI backend
        (<code>http://localhost:8000</code>) and live WebSocket feed
        (<code>ws://localhost:8000/ws/events</code>). Ingestion endpoints require your
        <code>X-API-Key</code> (or scoped <code>X-Drishti-Ingest-Token</code> on
        <code>POST /api/v1/events/ingest</code>) loaded from environment variables.
      </p>
      <div class="docs-table-wrap">
        <table class="docs-table">
          <thead>
            <tr>
              <th>Method</th>
              <th>Endpoint</th>
              <th>Auth</th>
              <th>Purpose</th>
            </tr>
          </thead>
          <tbody>
            ${SITE.docsReference.endpoints
              .map(
                (ep) => `
                <tr>
                  <td><span class="badge ${ep.method === 'GET' ? 'badge-sky' : ''}">${ep.method}</span></td>
                  <td>${escHtml(ep.path)}</td>
                  <td>${escHtml(ep.auth)}</td>
                  <td>${escHtml(ep.purpose)}</td>
                </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
      <div class="docs-table-wrap">
        <table class="docs-table">
          <thead>
            <tr>
              <th>Decoy / Service</th>
              <th>Default Port</th>
            </tr>
          </thead>
          <tbody>
            ${SITE.docsReference.ports
              .map((row) => `<tr><td>${escHtml(row.service)}</td><td>:${escHtml(row.port)}</td></tr>`)
              .join('')}
          </tbody>
        </table>
      </div>
      <div class="m-actions">
        <button class="pill solid small" type="button" data-switch-modal="deploy">Deploy a decoy</button>
        <button class="pill ghost-dark small" type="button" data-copy-env>Copy CORS .env snippet</button>
      </div>
    `;
    const envBtn = qs<HTMLButtonElement>('[data-copy-env]', bodyEl);
    envBtn?.addEventListener('click', async () => {
      const ok = await copyToClipboard('FRONTEND_ORIGINS=http://localhost:5173\n');
      envBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
    });
  };

  const open = (kind: ModalKind) => {
    const wasClosed = backdrop.hidden;
    viewGen += 1;
    clearPendingTimers();
    const gen = viewGen;

    // Only capture lastFocus when transitioning closed -> open (never overwrite on modal view switch)
    if (wasClosed) {
      lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }

    if (kind === 'signin') renderSignin(gen);
    else if (kind === 'deploy') renderDeploy(gen);
    else renderDocs();

    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    dialog.focus();
    bindSwitchers();
  };

  closeBtn.addEventListener('click', close);
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) close();
  });

  document.addEventListener('keydown', (e) => {
    if (backdrop.hidden) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      return;
    }
    if (e.key === 'Tab') {
      const focusable = Array.from(
        dialog.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((el) => el.offsetParent !== null);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  document.addEventListener('click', (e) => {
    const trigger = (e.target as HTMLElement).closest<HTMLElement>('[data-open-modal]');
    if (!trigger) return;
    const kind = trigger.dataset.openModal as ModalKind | undefined;
    if (!kind) return;
    e.preventDefault();
    open(kind);
  });

  return open;
}
