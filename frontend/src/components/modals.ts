import { SITE } from '../config/content';
import { copyToClipboard, escHtml, prefersReducedMotion, qs } from '../utils/dom';
import { getSelectedTier } from './plans';

export type ModalKind = 'signin' | 'deploy' | 'docs';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const TENANT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

export function initModals(): (kind: ModalKind) => void {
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

  const close = () => {
    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    lastFocus?.focus();
    lastFocus = null;
  };

  const renderSignin = () => {
    kickerEl.textContent = 'Workspace Access';
    titleEl.textContent = 'Sign in to DRISHTI';
    bodyEl.innerHTML = `
      <p class="modal-note">
        Enter your work email and optional tenant slug to request a single-use console sign-in link.
        (Preview mode validates locally without transmitting credentials.)
      </p>
      <form class="m-form" novalidate data-signin-form>
        <div class="m-field">
          <label for="signin-email">Work email</label>
          <input class="m-input" id="signin-email" type="email" autocomplete="email" placeholder="soc@yourcompany.com" required />
          <p class="m-err" role="alert" data-signin-err></p>
        </div>
        <div class="m-field">
          <label for="signin-tenant">Tenant slug (optional)</label>
          <input class="m-input" id="signin-tenant" type="text" placeholder="acme-prod" />
        </div>
        <div class="m-actions">
          <button class="pill solid" type="submit" data-signin-submit>
            <span>Send sign-in link</span>
            <span class="arrow" aria-hidden="true">&rarr;</span>
          </button>
          <button class="pill ghost-dark small" type="button" data-switch-modal="deploy">Deploy a decoy instead</button>
        </div>
      </form>
      <div data-signin-result hidden></div>
    `;

    const form = qs<HTMLFormElement>('[data-signin-form]', bodyEl);
    const emailInput = qs<HTMLInputElement>('#signin-email', bodyEl);
    const tenantInput = qs<HTMLInputElement>('#signin-tenant', bodyEl);
    const errEl = qs<HTMLElement>('[data-signin-err]', bodyEl);
    const submitBtn = qs<HTMLButtonElement>('[data-signin-submit]', bodyEl);
    const resultEl = qs<HTMLElement>('[data-signin-result]', bodyEl);

    form?.addEventListener('submit', (e) => {
      e.preventDefault();
      const email = emailInput?.value.trim() || '';
      const tenant = tenantInput?.value.trim() || 'default';
      if (!EMAIL_RE.test(email)) {
        if (errEl) errEl.textContent = 'Enter a valid work email address.';
        emailInput?.setAttribute('aria-invalid', 'true');
        emailInput?.focus();
        return;
      }
      if (errEl) errEl.textContent = '';
      emailInput?.removeAttribute('aria-invalid');
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Checking&hellip;</span>';
      }
      window.setTimeout(() => {
        if (form) form.hidden = true;
        if (resultEl) {
          resultEl.hidden = false;
          resultEl.innerHTML = `
            <div class="m-success">
              <p class="m-success-title">Magic link queued (simulated)</p>
              <p class="modal-note" style="color: var(--cloud-dim)">
                A preview console session link for <strong>${escHtml(email)}</strong> (tenant
                <code>${escHtml(tenant)}</code>) was prepared locally. To connect a live backend,
                start FastAPI on <code>http://localhost:8000</code>.
              </p>
              <div class="m-actions">
                <button class="pill solid small" type="button" data-modal-done>Done</button>
              </div>
            </div>
          `;
          qs('[data-modal-done]', resultEl)?.addEventListener('click', close);
        }
      }, prefersReducedMotion() ? 0 : 450);
    });
  };

  const renderDeploy = () => {
    const selected = getSelectedTier();
    kickerEl.textContent = '60-Second Provisioning';
    titleEl.textContent = 'Deploy a decoy';
    bodyEl.innerHTML = `
      <p class="modal-note">
        Configure an isolated tenant profile and generate a ready-to-run Docker Compose snippet.
        Signing secrets are loaded strictly from your <code>.env</code> — never hardcoded.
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
          <input class="m-input" id="deploy-tenant" type="text" value="lab-alpha" placeholder="acme-vpc-01" required />
          <p class="m-err" role="alert" data-deploy-err></p>
        </div>
        <div class="m-field">
          <label>Decoy services</label>
          <div class="m-checks">
            <label class="m-check"><input type="checkbox" name="svc" value="ssh" checked />SSH (:2222)</label>
            <label class="m-check"><input type="checkbox" name="svc" value="ftp" checked />FTP (:2121)</label>
            <label class="m-check"><input type="checkbox" name="svc" value="web" checked />Web Admin (:8080)</label>
            <label class="m-check"><input type="checkbox" name="svc" value="database" checked />PG / MySQL (:5432)</label>
          </div>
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
    const errEl = qs<HTMLElement>('[data-deploy-err]', bodyEl);
    const submitBtn = qs<HTMLButtonElement>('[data-deploy-submit]', bodyEl);
    const resultEl = qs<HTMLElement>('[data-deploy-result]', bodyEl);

    form?.addEventListener('submit', (e) => {
      e.preventDefault();
      const tenant = (tenantEl?.value.trim() || '').toLowerCase();
      const services = Array.from(bodyEl.querySelectorAll<HTMLInputElement>('input[name="svc"]:checked')).map(
        (el) => el.value,
      );
      if (!TENANT_RE.test(tenant)) {
        if (errEl) errEl.textContent = 'Use 3–32 lowercase letters, digits, or hyphens (e.g. lab-alpha).';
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
      const cmd = [
        `export DRISHTI_TENANT_ID="${tenant}"`,
        `export DRISHTI_PLAN="${tierId}"`,
        `# Set BACKEND_API_KEY in .env (copy from .env.example)`,
        `docker compose up -d --build ${services.join(' ')}`,
      ].join('\n');

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Generating&hellip;</span>';
      }

      window.setTimeout(() => {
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
      }, prefersReducedMotion() ? 0 : 420);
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
        <code>X-API-Key</code> loaded from environment variables.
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
    lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (kind === 'signin') renderSignin();
    else if (kind === 'deploy') renderDeploy();
    else renderDocs();

    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    dialog.focus();

    bodyEl.querySelectorAll<HTMLButtonElement>('[data-switch-modal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset.switchModal as ModalKind | undefined;
        if (next) open(next);
      });
    });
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
