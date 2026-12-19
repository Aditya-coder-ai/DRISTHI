import { SITE, type DecoyPersonaId } from '../config/content';
import {
  clearStoredApiKey,
  getStoredSessionMeta,
  setStoredSession,
  type BuiltinDecoyPersona,
  type ConnectResult,
  type GenerateBundleOutcome,
  type LiveBridge,
  type ThreatIntelSnippetsOutcome,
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

export const PERSONA_PRESETS = SITE.docsReference.personas;

export const TENANT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
export const ENVIRONMENT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

const MASK_BULLETS = '••••••••';

const SNIPPET_LABELS: Record<string, string> = {
  palo_alto_edl: 'Palo Alto EDL',
  cloudflare_ip_list: 'Cloudflare IP List',
  aws_waf_ip_set: 'AWS WAF IP Set',
  nginx_deny_sync: 'Nginx deny sync',
};

export function isBuiltinPersona(persona: DecoyPersonaId): persona is BuiltinDecoyPersona {
  return (
    persona === 'legacy-staging-server' ||
    persona === 'corporate-file-drop' ||
    persona === 'full-decoy-stack'
  );
}

export function matchPersonaForServices(services: string[]): DecoyPersonaId {
  const sorted = [...new Set(services)].sort().join(',');
  for (const preset of PERSONA_PRESETS) {
    if (preset.id === 'custom') continue;
    const presetSorted = [...preset.services].sort().join(',');
    if (sorted === presetSorted) return preset.id;
  }
  return 'custom';
}

export function extractIngestTokenFromYaml(yaml: string): string {
  const match = /^\s*-\s*DRISHTI_INGEST_TOKEN=([^\s#"']+)/m.exec(yaml);
  return match ? match[1].trim() : '';
}

export function maskIngestToken(tokenOrPrefix: string): string {
  const trimmed = tokenOrPrefix.trim();
  if (!trimmed) return `drishti_ing_${MASK_BULLETS}`;
  if (trimmed.startsWith('drishti_ing_')) {
    return `drishti_ing_${MASK_BULLETS}`;
  }
  const shortPrefix = trimmed.slice(0, Math.min(trimmed.length, 12));
  return `${shortPrefix}${MASK_BULLETS}`;
}

export function buildDeployCommand(
  tenant: string,
  tierId: string,
  decoyServices: string[],
  includeCore = true,
  persona: DecoyPersonaId = 'custom',
  environment = 'local-docker',
  includeRlScopes = false,
): string {
  const ordered = includeCore ? [...COMPOSE_CORE_SERVICES, ...decoyServices] : [...decoyServices];
  const lines = [
    `export DRISHTI_TENANT_ID="${tenant}"`,
    `export DRISHTI_PLAN="${tierId}"`,
    `export DRISHTI_ENVIRONMENT="${environment}"`,
    `export DRISHTI_PERSONA="${persona}"`,
  ];
  if (includeRlScopes) {
    lines.push('export DRISHTI_INCLUDE_RL_SCOPES="true"');
  }
  lines.push('# Set BACKEND_API_KEY in .env (copy from .env.example)');
  lines.push(`docker compose up -d --build ${ordered.join(' ')}`);
  return lines.join('\n');
}

function buildLocalPersonaSnippet(
  tenant: string,
  tierId: string,
  persona: DecoyPersonaId,
  environment: string,
  decoyServices: string[],
  includeCore: boolean,
  includeRlScopes: boolean,
): string {
  const cmd = buildDeployCommand(tenant, tierId, decoyServices, includeCore, persona, environment, includeRlScopes);
  return [
    `# DRISHTI Local Persona Profile: ${persona}`,
    `# Environment: ${environment} | Tenant: ${tenant}`,
    '# Replace <DRISHTI_API_KEY> / <DRISHTI_INGEST_TOKEN> via .env (never commit real secrets).',
    cmd,
    '',
  ].join('\n');
}

function downloadTextFile(filename: string, contents: string, mime = 'text/yaml;charset=utf-8'): boolean {
  if (typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
    return false;
  }
  const blob = new Blob([contents], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return true;
}

export interface ModalBridgeAdapter {
  getState: LiveBridge['getState'];
  getTargetHostLabel: LiveBridge['getTargetHostLabel'];
  restart: () => Promise<ConnectResult>;
  disconnectToDemo: () => void;
  generateDeploymentBundle?: (
    payload: {
      persona: BuiltinDecoyPersona;
      environment: string;
      backend_url?: string;
      include_rl_scopes?: boolean;
    },
    signal?: AbortSignal,
    tenantOverride?: string,
  ) => Promise<GenerateBundleOutcome>;
  fetchThreatIntelSnippets?: (signal?: AbortSignal) => Promise<ThreatIntelSnippetsOutcome>;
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
  let activeAbort: AbortController | null = null;
  let secretCleanup: (() => void) | null = null;
  let viewGen = 0;

  const clearPendingTimers = () => {
    pendingTimers.forEach((id) => window.clearTimeout(id));
    pendingTimers = [];
  };

  const abortActiveRequest = () => {
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
  };

  const clearEphemeralSecrets = () => {
    if (secretCleanup) {
      secretCleanup();
      secretCleanup = null;
    }
  };

  const resetTransientState = () => {
    clearPendingTimers();
    abortActiveRequest();
    clearEphemeralSecrets();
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
    resetTransientState();
    backdrop.hidden = true;
    dialog.classList.remove('modal-wide');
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

    dialog.classList.remove('modal-wide');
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
    const bridgeState = bridge?.getState() ?? {
      mode: 'demo' as const,
      hostLabel: 'demo',
      tenantId: session.tenantId,
    };
    const canOfferLive =
      bridgeState.mode === 'live' && session.hasApiKey && typeof bridge?.generateDeploymentBundle === 'function';
    const defaultTenant = TENANT_RE.test(bridgeState.tenantId)
      ? bridgeState.tenantId
      : TENANT_RE.test(session.tenantId)
        ? session.tenantId
        : 'lab-alpha';

    let selectedPersona: DecoyPersonaId = 'legacy-staging-server';
    const initialPreset = PERSONA_PRESETS.find((p) => p.id === selectedPersona) ?? PERSONA_PRESETS[0];

    dialog.classList.add('modal-wide');
    kickerEl.textContent = '60-Second Provisioning';
    titleEl.textContent = 'Deploy a decoy';
    bodyEl.innerHTML = `
      <div class="m-status ${canOfferLive ? 'm-status-live' : 'm-status-demo'}" role="status">
        <i class="m-status-dot" aria-hidden="true"></i>
        <span>${
          canOfferLive
            ? `LIVE BUNDLE READY · ${escHtml(bridgeState.hostLabel)} (tenant: <code>${escHtml(defaultTenant)}</code>)`
            : 'LOCAL / DEMO MODE · Generates runnable Docker Compose command'
        }</span>
      </div>
      <p class="modal-note">
        Choose a built-in deception persona or customize services matching
        <code>docker-compose.yml</code>. One-time ingest tokens are shown masked and never saved
        to <code>localStorage</code> or logged.
      </p>
      <form class="m-form" novalidate data-deploy-form>
        <div class="m-field">
          <label>Persona preset</label>
          <div class="persona-grid" role="radiogroup" aria-label="Decoy persona presets">
            ${PERSONA_PRESETS.map(
              (p) => `
              <button
                type="button"
                class="persona-card ${p.id === selectedPersona ? 'is-active' : ''}"
                data-persona-card="${escHtml(p.id)}"
                role="radio"
                aria-checked="${p.id === selectedPersona ? 'true' : 'false'}"
              >
                <span class="persona-card-head">
                  <span class="persona-name">${escHtml(p.label)}</span>
                  ${p.badge ? `<span class="persona-badge">${escHtml(p.badge)}</span>` : ''}
                </span>
                <span class="persona-desc">${escHtml(p.shortDesc)}</span>
              </button>`,
            ).join('')}
          </div>
        </div>
        <div class="m-row-2">
          <div class="m-field">
            <label for="deploy-tenant">Tenant identifier</label>
            <input
              class="m-input"
              id="deploy-tenant"
              type="text"
              autocomplete="off"
              value="${escHtml(defaultTenant)}"
              placeholder="tenant-apex-001"
              required
            />
          </div>
          <div class="m-field">
            <label for="deploy-env">Environment</label>
            <input
              class="m-input"
              id="deploy-env"
              type="text"
              list="deploy-env-list"
              autocomplete="off"
              value="local-docker"
              placeholder="local-docker"
              required
            />
            <datalist id="deploy-env-list">
              <option value="local-docker"></option>
              <option value="aws-vpc-prod"></option>
              <option value="on-prem-lan"></option>
            </datalist>
          </div>
        </div>
        <div class="m-field">
          <label for="deploy-tier">Deployment tier</label>
          <select class="m-select" id="deploy-tier">
            ${SITE.plans.tiers
              .map(
                (t) =>
                  `<option value="${escHtml(t.id)}" ${t.id === (initialPreset.recommendedTier || selected.id) ? 'selected' : ''}>${escHtml(t.name)} (${escHtml(t.rangeLabel)})</option>`,
              )
              .join('')}
          </select>
          <p class="m-err" role="alert" data-deploy-err></p>
        </div>
        <div class="m-field">
          <label>Decoy services</label>
          <div class="m-checks">
            ${COMPOSE_DECOY_SERVICES.map(
              (svc) =>
                `<label class="m-check"><input type="checkbox" name="svc" value="${svc.value}" ${(initialPreset.services as readonly string[]).includes(svc.value) ? 'checked' : ''} />${escHtml(svc.label)}</label>`,
            ).join('')}
          </div>
          <label class="m-check m-check-core" data-core-wrap>
            <input type="checkbox" name="include-core" checked />
            Include backend &amp; collector (<code>central-backend</code>, <code>collector-daemon</code>)
          </label>
          <label class="m-check m-check-rl">
            <input type="checkbox" name="include-rl-scopes" />
            Enable shadow RL scopes (<code>rl:decide</code>, <code>rl:feedback</code>)
          </label>
        </div>
        <p class="m-live-status" aria-live="polite" data-deploy-live></p>
        <div class="m-actions">
          <button class="pill solid" type="submit" data-deploy-submit>
            <span data-deploy-submit-label>${canOfferLive && isBuiltinPersona(selectedPersona) ? 'Generate live bundle' : 'Generate config'}</span>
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
    const envEl = qs<HTMLInputElement>('#deploy-env', bodyEl);
    const includeCoreEl = qs<HTMLInputElement>('input[name="include-core"]', bodyEl);
    const includeRlEl = qs<HTMLInputElement>('input[name="include-rl-scopes"]', bodyEl);
    const errEl = qs<HTMLElement>('[data-deploy-err]', bodyEl);
    const liveStatusEl = qs<HTMLElement>('[data-deploy-live]', bodyEl);
    const submitBtn = qs<HTMLButtonElement>('[data-deploy-submit]', bodyEl);
    const resultEl = qs<HTMLElement>('[data-deploy-result]', bodyEl);

    const getPersonaCards = () => Array.from(bodyEl.querySelectorAll<HTMLButtonElement>('[data-persona-card]'));
    const getSvcCheckboxes = () => Array.from(bodyEl.querySelectorAll<HTMLInputElement>('input[name="svc"]'));
    const getCheckedServices = () =>
      Array.from(bodyEl.querySelectorAll<HTMLInputElement>('input[name="svc"]:checked')).map((el) => el.value);

    const updateSubmitLabel = () => {
      const wantLive = canOfferLive && isBuiltinPersona(selectedPersona);
      const labelEl = qs<HTMLElement>('[data-deploy-submit-label]', bodyEl);
      if (labelEl) {
        labelEl.textContent = wantLive ? 'Generate live bundle' : 'Generate config';
      }
    };

    const syncPersonaCardsUI = () => {
      getPersonaCards().forEach((card) => {
        const active = card.dataset.personaCard === selectedPersona;
        card.classList.toggle('is-active', active);
        card.setAttribute('aria-checked', active ? 'true' : 'false');
      });
      updateSubmitLabel();
    };

    const applyPersonaPreset = (personaId: DecoyPersonaId) => {
      selectedPersona = personaId;
      const preset = PERSONA_PRESETS.find((p) => p.id === personaId);
      if (preset && preset.id !== 'custom') {
        const wanted = new Set<string>(preset.services);
        getSvcCheckboxes().forEach((cb) => {
          cb.checked = wanted.has(cb.value);
        });
        if (tierEl) tierEl.value = preset.recommendedTier;
      }
      syncPersonaCardsUI();
    };

    getPersonaCards().forEach((card) => {
      card.addEventListener('click', () => {
        const id = card.dataset.personaCard as DecoyPersonaId | undefined;
        if (id) applyPersonaPreset(id);
      });
    });

    getSvcCheckboxes().forEach((cb) => {
      cb.addEventListener('change', () => {
        const checked = getCheckedServices();
        selectedPersona = matchPersonaForServices(checked);
        syncPersonaCardsUI();
      });
    });

    const renderLocalResult = (
      tenant: string,
      tierId: string,
      environment: string,
      services: string[],
      includeCore: boolean,
      includeRlScopes: boolean,
      note?: string,
    ) => {
      const cmd = buildDeployCommand(tenant, tierId, services, includeCore, selectedPersona, environment, includeRlScopes);
      const snippetFilename = `drishti-${selectedPersona}-${environment}.sh`;
      if (form) form.hidden = true;
      if (resultEl) {
        resultEl.hidden = false;
        resultEl.innerHTML = `
          <div class="m-success">
            <p class="m-success-title">Deployment manifest ready · ${escHtml(selectedPersona)} · ${escHtml(tierId)}</p>
            ${note ? `<p class="m-fallback-note" role="status">${escHtml(note)}</p>` : ''}
            <pre class="m-cmd">${escHtml(cmd)}</pre>
            <div class="m-actions">
              <button class="pill solid small" type="button" data-copy-cmd>Copy command</button>
              <button class="pill ghost small" type="button" data-download-local>Download local snippet</button>
              <button class="pill ghost small" type="button" data-deploy-back>Reconfigure</button>
              <button class="pill ghost small" type="button" data-modal-done>Close</button>
            </div>
          </div>
        `;
        const copyBtn = qs<HTMLButtonElement>('[data-copy-cmd]', resultEl);
        copyBtn?.addEventListener('click', async () => {
          const ok = await copyToClipboard(cmd);
          copyBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
        });
        qs<HTMLButtonElement>('[data-download-local]', resultEl)?.addEventListener('click', () => {
          const snippet = buildLocalPersonaSnippet(
            tenant,
            tierId,
            selectedPersona,
            environment,
            services,
            includeCore,
            includeRlScopes,
          );
          downloadTextFile(snippetFilename, snippet, 'text/x-shellscript;charset=utf-8');
        });
        qs<HTMLButtonElement>('[data-deploy-back]', resultEl)?.addEventListener('click', () => {
          resultEl.hidden = true;
          resultEl.innerHTML = '';
          if (form) form.hidden = false;
        });
        qs('[data-modal-done]', resultEl)?.addEventListener('click', close);
      }
      if (liveStatusEl) {
        liveStatusEl.textContent = note || 'Local Docker Compose command generated.';
      }
    };

    form?.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearPendingTimers();
      abortActiveRequest();
      clearEphemeralSecrets();

      const tenant = (tenantEl?.value.trim() || '').toLowerCase();
      const environment = (envEl?.value.trim() || '').toLowerCase();
      const services = getCheckedServices();

      tenantEl?.removeAttribute('aria-invalid');
      envEl?.removeAttribute('aria-invalid');

      if (!TENANT_RE.test(tenant)) {
        if (errEl) errEl.textContent = 'Tenant ID: use 3–32 lowercase letters, digits, or hyphens (e.g. tenant-apex-001).';
        tenantEl?.setAttribute('aria-invalid', 'true');
        tenantEl?.focus();
        return;
      }
      if (!ENVIRONMENT_RE.test(environment)) {
        if (errEl) errEl.textContent = 'Environment: use 3–32 lowercase letters, digits, or hyphens (e.g. local-docker).';
        envEl?.setAttribute('aria-invalid', 'true');
        envEl?.focus();
        return;
      }
      if (services.length === 0) {
        if (errEl) errEl.textContent = 'Select at least one decoy service.';
        return;
      }
      if (errEl) errEl.textContent = '';

      const tierId = tierEl?.value || selected.id;
      const includeCore = includeCoreEl ? includeCoreEl.checked : true;
      const includeRlScopes = includeRlEl ? includeRlEl.checked : false;
      const defaultSubmitHtml = submitBtn?.innerHTML ?? '';

      if (canOfferLive && isBuiltinPersona(selectedPersona) && bridge && bridge.generateDeploymentBundle) {
        const controller = new AbortController();
        activeAbort = controller;

        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Minting bundle&hellip;</span>';
        }
        if (liveStatusEl) liveStatusEl.textContent = 'Generating hardened persona bundle…';

        const outcome = await bridge.generateDeploymentBundle(
          {
            persona: selectedPersona,
            environment,
            include_rl_scopes: includeRlScopes,
          },
          controller.signal,
          tenant,
        );

        if (activeAbort === controller) {
          activeAbort = null;
        }
        if (gen !== viewGen || backdrop.hidden || outcome.status === 'aborted') {
          return;
        }

        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = defaultSubmitHtml;
        }

        if (outcome.status === 'auth_error') {
          if (errEl) {
            errEl.innerHTML =
              'Valid workspace API key required for live bundle minting. ' +
              '<button type="button" class="m-inline-link" data-switch-modal="signin">Connect API key</button>';
            bindSwitchers();
          }
          if (liveStatusEl) liveStatusEl.textContent = 'Authentication required for live bundle generation.';
          return;
        }

        if (outcome.status === 'error') {
          renderLocalResult(
            tenant,
            tierId,
            environment,
            services,
            includeCore,
            includeRlScopes,
            'Backend unreachable — showing local Compose command',
          );
          return;
        }

        // Ephemeral in-memory secrets: cleared immediately on close(), switch, or re-generate
        let rawYaml = outcome.data.docker_compose_yaml;
        let rawToken = extractIngestTokenFromYaml(rawYaml);
        const maskedToken = maskIngestToken(rawToken || outcome.data.ingest_token?.token_prefix || '');
        const cliCmd = outcome.data.cli_command;
        const composeFilename = outcome.data.docker_compose_filename || `docker-compose.${outcome.data.persona}.yml`;
        let revealed = false;

        secretCleanup = () => {
          rawToken = '';
          rawYaml = '';
          const tokenEl = qs<HTMLElement>('[data-token-value]', bodyEl);
          if (tokenEl) tokenEl.textContent = '';
        };

        if (form) form.hidden = true;
        if (resultEl) {
          resultEl.hidden = false;
          resultEl.innerHTML = `
            <div class="m-success">
              <p class="m-success-title">Live bundle ready · ${escHtml(outcome.data.persona)} (${escHtml(outcome.data.bundle_id)})</p>
              <div class="m-token-box">
                <div class="m-token-head">
                  <span class="m-token-label">One-time ingest token</span>
                  <span class="m-token-warn">Shown once — store safely</span>
                </div>
                <div class="m-token-row">
                  <code class="m-token-val" data-token-value>${escHtml(maskedToken)}</code>
                  ${
                    rawToken
                      ? '<button class="pill ghost small m-token-btn" type="button" data-toggle-token aria-pressed="false">Reveal once</button>'
                      : ''
                  }
                </div>
              </div>
              <pre class="m-cmd">${escHtml(cliCmd)}</pre>
              ${
                outcome.data.security_notes?.length
                  ? `<ul class="m-sec-notes">${outcome.data.security_notes.map((n) => `<li>${escHtml(n)}</li>`).join('')}</ul>`
                  : ''
              }
              <div class="m-actions">
                <button class="pill solid small" type="button" data-copy-cmd>Copy command</button>
                <button class="pill ghost small" type="button" data-download-compose>Download docker-compose.yml</button>
                <button class="pill ghost small" type="button" data-modal-done>Close</button>
              </div>
            </div>
          `;

          const tokenValEl = qs<HTMLElement>('[data-token-value]', resultEl);
          const toggleTokenBtn = qs<HTMLButtonElement>('[data-toggle-token]', resultEl);
          toggleTokenBtn?.addEventListener('click', () => {
            if (!rawToken || !tokenValEl) return;
            revealed = !revealed;
            tokenValEl.textContent = revealed ? rawToken : maskedToken;
            toggleTokenBtn.textContent = revealed ? 'Hide token' : 'Reveal once';
            toggleTokenBtn.setAttribute('aria-pressed', revealed ? 'true' : 'false');
          });

          const copyBtn = qs<HTMLButtonElement>('[data-copy-cmd]', resultEl);
          copyBtn?.addEventListener('click', async () => {
            const ok = await copyToClipboard(cliCmd);
            copyBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
          });

          qs<HTMLButtonElement>('[data-download-compose]', resultEl)?.addEventListener('click', () => {
            if (!rawYaml) return;
            downloadTextFile(composeFilename, rawYaml);
          });

          qs('[data-modal-done]', resultEl)?.addEventListener('click', close);
        }
        if (liveStatusEl) {
          liveStatusEl.textContent = `Live bundle ${outcome.data.bundle_id} ready. One-time ingest token masked by default.`;
        }
        return;
      }

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Generating&hellip;</span>';
      }

      schedule(
        () => {
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.innerHTML = defaultSubmitHtml;
          }
          renderLocalResult(tenant, tierId, environment, services, includeCore, includeRlScopes);
        },
        prefersReducedMotion() ? 0 : 420,
        gen,
      );
    });
  };

  const methodBadgeClass = (method: string): string => {
    if (method === 'GET' || method === 'WS') return 'badge badge-sky';
    if (method === 'PATCH') return 'badge badge-outline';
    if (method === 'DELETE') return 'badge badge-ink';
    return 'badge';
  };

  const renderDocs = (gen: number) => {
    const categories = SITE.docsReference.categories;
    const session = getStoredSessionMeta();
    const bridgeState = bridge?.getState() ?? {
      mode: 'demo' as const,
      hostLabel: 'demo',
      tenantId: session.tenantId,
    };
    const canLoadLiveSnippets =
      bridgeState.mode === 'live' && session.hasApiKey && typeof bridge?.fetchThreatIntelSnippets === 'function';

    dialog.classList.add('modal-wide');
    kickerEl.textContent = 'Phase 2–3 API & Port Reference';
    titleEl.textContent = 'DRISHTI Integration Docs';
    bodyEl.innerHTML = `
      <p class="modal-note">
        Consume normalized deception telemetry via the central FastAPI backend
        (<code>http://localhost:8000</code>) and live WebSocket feed
        (<code>ws://localhost:8000/ws/events?tenant_id=&lt;tenant&gt;</code>). Examples use safe
        placeholders (<code>&lt;DRISHTI_API_KEY&gt;</code>, <code>&lt;DRISHTI_INGEST_TOKEN&gt;</code>,
        <code>&lt;DRISHTI_FEED_TOKEN&gt;</code>) and RFC 5737 test IPs.
      </p>

      <div class="docs-tabs" role="tablist" aria-label="API endpoint categories">
        ${categories
          .map(
            (cat, idx) => `
          <button
            type="button"
            class="docs-tab"
            role="tab"
            id="docs-tab-${cat.id}"
            aria-selected="${idx === 0 ? 'true' : 'false'}"
            aria-controls="docs-panel-${cat.id}"
            tabindex="${idx === 0 ? '0' : '-1'}"
            data-docs-tab="${cat.id}"
          >${escHtml(cat.label)}</button>`,
          )
          .join('')}
      </div>

      ${categories
        .map(
          (cat, idx) => `
        <div
          class="docs-panel"
          role="tabpanel"
          id="docs-panel-${cat.id}"
          aria-labelledby="docs-tab-${cat.id}"
          data-docs-panel="${cat.id}"
          ${idx === 0 ? '' : 'hidden'}
        >
          <p class="docs-panel-summary">${escHtml(cat.summary)}</p>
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
                ${cat.endpoints
                  .map(
                    (ep) => `
                  <tr>
                    <td><span class="${methodBadgeClass(ep.method)}">${ep.method}</span></td>
                    <td>${escHtml(ep.path)}</td>
                    <td>${escHtml(ep.auth)}</td>
                    <td>${escHtml(ep.purpose)}</td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>`,
        )
        .join('')}

      <div class="docs-section">
        <p class="docs-subhead">Auth &amp; Trust-Boundary Matrix</p>
        <div class="docs-table-wrap">
          <table class="docs-table docs-auth-table">
            <thead>
              <tr>
                <th>Credential</th>
                <th>Header</th>
                <th>Allowed Scope</th>
              </tr>
            </thead>
            <tbody>
              ${SITE.docsReference.authMatrix
                .map(
                  (row) => `
                <tr>
                  <td><strong>${escHtml(row.role)}</strong></td>
                  <td><code>${escHtml(row.header)}</code></td>
                  <td class="docs-wrap-cell">${escHtml(row.scope)}</td>
                </tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="docs-section">
        <p class="docs-subhead">Default Service Ports (<code>docker-compose.yml</code>)</p>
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
      </div>

      <div class="docs-live-snippets" data-live-snippets hidden></div>
      <p class="m-live-status" aria-live="polite" data-docs-live></p>

      <div class="m-actions">
        <button class="pill solid small" type="button" data-switch-modal="deploy">Deploy a decoy</button>
        <button class="pill ghost-dark small" type="button" data-copy-env>Copy CORS .env snippet</button>
        <button class="pill ghost-dark small" type="button" data-copy-edl>Copy EDL / Proxy snippet</button>
        ${
          canLoadLiveSnippets
            ? '<button class="pill ghost-dark small" type="button" data-load-snippets>Load live EDL snippets</button>'
            : ''
        }
      </div>
    `;

    // WAI-ARIA tab switching with ArrowLeft / ArrowRight / Home / End
    const tabs = Array.from(bodyEl.querySelectorAll<HTMLButtonElement>('[data-docs-tab]'));
    const panels = Array.from(bodyEl.querySelectorAll<HTMLElement>('[data-docs-panel]'));

    const activateTab = (tabId: string, focusTab = false) => {
      tabs.forEach((tab) => {
        const active = tab.dataset.docsTab === tabId;
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.setAttribute('tabindex', active ? '0' : '-1');
        if (active && focusTab) tab.focus();
      });
      panels.forEach((panel) => {
        panel.hidden = panel.dataset.docsPanel !== tabId;
      });
    };

    tabs.forEach((tab, idx) => {
      tab.addEventListener('click', () => {
        const id = tab.dataset.docsTab;
        if (id) activateTab(id);
      });
      tab.addEventListener('keydown', (e) => {
        let nextIdx = -1;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          const nextId = tabs[nextIdx].dataset.docsTab;
          if (nextId) activateTab(nextId, true);
        }
      });
    });

    const liveStatusEl = qs<HTMLElement>('[data-docs-live]', bodyEl);
    const envBtn = qs<HTMLButtonElement>('[data-copy-env]', bodyEl);
    envBtn?.addEventListener('click', async () => {
      const ok = await copyToClipboard('FRONTEND_ORIGINS=http://localhost:5173\n');
      envBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
      if (liveStatusEl) liveStatusEl.textContent = ok ? 'CORS .env snippet copied.' : 'Copy unavailable.';
    });

    const edlBtn = qs<HTMLButtonElement>('[data-copy-edl]', bodyEl);
    edlBtn?.addEventListener('click', async () => {
      const ok = await copyToClipboard(SITE.docsReference.edlSnippet);
      edlBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
      if (liveStatusEl) liveStatusEl.textContent = ok ? 'EDL / Proxy snippet copied.' : 'Copy unavailable.';
    });

    const loadBtn = qs<HTMLButtonElement>('[data-load-snippets]', bodyEl);
    const snippetsBox = qs<HTMLElement>('[data-live-snippets]', bodyEl);
    loadBtn?.addEventListener('click', async () => {
      if (!bridge?.fetchThreatIntelSnippets || !snippetsBox) return;
      abortActiveRequest();
      const controller = new AbortController();
      activeAbort = controller;
      loadBtn.disabled = true;
      loadBtn.textContent = 'Loading…';
      if (liveStatusEl) liveStatusEl.textContent = 'Fetching live containment snippets…';

      const outcome = await bridge.fetchThreatIntelSnippets(controller.signal);
      if (activeAbort === controller) activeAbort = null;
      if (gen !== viewGen || backdrop.hidden || outcome.status === 'aborted') return;

      loadBtn.disabled = false;
      loadBtn.textContent = 'Refresh live snippets';

      if (outcome.status === 'auth_error') {
        snippetsBox.hidden = false;
        snippetsBox.innerHTML =
          '<p class="m-err" role="alert">Workspace API key rejected. ' +
          '<button type="button" class="m-inline-link" data-switch-modal="signin">Reconnect API key</button></p>';
        bindSwitchers();
        if (liveStatusEl) liveStatusEl.textContent = 'Authentication error loading snippets.';
        return;
      }

      if (outcome.status === 'error') {
        if (liveStatusEl) liveStatusEl.textContent = 'Backend unreachable — use Copy EDL / Proxy snippet for the static template.';
        return;
      }

      const keys = Object.keys(outcome.data.snippets);
      if (!keys.length) {
        if (liveStatusEl) liveStatusEl.textContent = 'No containment snippets returned.';
        return;
      }
      let currentKey = keys[0];
      snippetsBox.hidden = false;
      snippetsBox.innerHTML = `
        <div class="m-success">
          <div class="docs-snippet-head">
            <p class="m-success-title">Live containment snippets · ${escHtml(outcome.data.tenant_id)}</p>
            <select class="m-select docs-snippet-select" aria-label="Select containment snippet" data-snippet-select>
              ${keys
                .map(
                  (k) => `<option value="${escHtml(k)}">${escHtml(SNIPPET_LABELS[k] || k)}</option>`,
                )
                .join('')}
            </select>
          </div>
          <pre class="m-cmd" data-snippet-code>${escHtml(outcome.data.snippets[currentKey] || '')}</pre>
          <div class="m-actions">
            <button class="pill solid small" type="button" data-copy-live-snippet>Copy snippet</button>
          </div>
        </div>
      `;
      const selectEl = qs<HTMLSelectElement>('[data-snippet-select]', snippetsBox);
      const codeEl = qs<HTMLElement>('[data-snippet-code]', snippetsBox);
      const copyLiveBtn = qs<HTMLButtonElement>('[data-copy-live-snippet]', snippetsBox);
      selectEl?.addEventListener('change', () => {
        currentKey = selectEl.value;
        if (codeEl) codeEl.textContent = outcome.data.snippets[currentKey] || '';
        if (copyLiveBtn) copyLiveBtn.textContent = 'Copy snippet';
      });
      copyLiveBtn?.addEventListener('click', async () => {
        const ok = await copyToClipboard(outcome.data.snippets[currentKey] || '');
        copyLiveBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
      });
      if (liveStatusEl) liveStatusEl.textContent = `Loaded ${keys.length} live containment snippets.`;
    });
  };

  const open = (kind: ModalKind) => {
    const wasClosed = backdrop.hidden;
    viewGen += 1;
    resetTransientState();
    const gen = viewGen;

    // Only capture lastFocus when transitioning closed -> open (never overwrite on modal view switch)
    if (wasClosed) {
      lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }

    if (kind === 'signin') renderSignin(gen);
    else if (kind === 'deploy') renderDeploy(gen);
    else renderDocs(gen);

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
