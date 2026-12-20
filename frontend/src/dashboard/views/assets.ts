/**
 * View 5: #assets — Assets, Honeytokens & HMAC Webhooks
 * Three WAI-ARIA roving-tabindex tabs:
 *  1) Decoy Assets (joined with deployment heartbeat state)
 *  2) Honeytokens (Create / Rotate / Revoke with secretVault one-time reveal)
 *  3) HMAC Webhooks (endpoints, delivery log, read-only redacted payload preview)
 */

import { maskTokenPrefix, redactPayload } from '../../lib/bridgeCore';
import { copyToClipboard, escHtml } from '../../utils/dom';
import type { ViewHandle } from '../router';
import { secretVault } from '../secretVault';
import type { DashboardStore } from '../store';
import type {
  DecoyAssetView,
  Honeytoken,
  HoneytokenType,
  IntegrationEndpoint,
  WebhookDelivery,
} from '../types';
import {
  badge,
  bindWaiAriaTabs,
  emptyState,
  errorState,
  formatRelativeAge,
  formatTimestamp,
  serviceChip,
  skeleton,
  viewHeader,
  type OverlayController,
} from '../ui';

const CATEGORY_LABELS: Record<string, string> = {
  aws_iam: 'AWS',
  ssh_credential: 'SSH',
  database_credential: 'Database',
  api_token: 'API',
  custom: 'Custom',
};

export interface AssetsDeps {
  store: DashboardStore;
  modal: OverlayController;
  announce: (msg: string) => void;
}

export function createAssetsView(deps: AssetsDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let unsubReset: (() => void) | null = null;
  let unbindTabs: (() => void) | null = null;

  let assets: DecoyAssetView[] = [];
  let honeytokens: Honeytoken[] = [];
  let integrations: IntegrationEndpoint[] = [];
  let deliveries: WebhookDelivery[] = [];
  let loading = true;
  let loadError = '';

  const localVaultIds = new Set<string>();
  const clearVault = () => {
    localVaultIds.forEach((id) => secretVault.clear(id));
    localVaultIds.clear();
  };

  const openSecretModal = (title: string, rawSecret: string, maskedPrefix: string) => {
    const handle = secretVault.store(rawSecret, maskTokenPrefix(maskedPrefix, 'ht_'));
    localVaultIds.add(handle.id);
    deps.modal.open({
      kicker: 'One-Time Honeytoken Credential',
      title,
      bodyHtml: `
        <div class="soc-vault-box">
          <div class="soc-vault-head">
            <span>Generated bait credential</span>
            <span class="soc-vault-note">Shown once — masked by default</span>
          </div>
          <div class="soc-vault-row">
            <code class="soc-vault-val" data-as-vault-val>${escHtml(handle.masked)}</code>
            <div class="soc-inline-actions">
              <button class="soc-btn-sm" type="button" data-as-vault-reveal>Reveal once</button>
              <button class="soc-btn-sm" type="button" data-as-vault-copy>Copy</button>
            </div>
          </div>
        </div>
        <p class="soc-result-meta" aria-live="polite" data-as-vault-note></p>
        <div class="m-actions">
          <button class="pill ghost-dark small" type="button" data-as-vault-close>Close &amp; Clear</button>
        </div>
      `,
      onMount(body) {
        const valEl = body.querySelector<HTMLElement>('[data-as-vault-val]');
        const revBtn = body.querySelector<HTMLButtonElement>('[data-as-vault-reveal]');
        const copyBtn = body.querySelector<HTMLButtonElement>('[data-as-vault-copy]');
        const noteEl = body.querySelector<HTMLElement>('[data-as-vault-note]');
        secretVault.bindElement(handle.id, valEl);

        revBtn?.addEventListener('click', () => {
          const val = secretVault.revealOnce(handle.id, valEl);
          if (!val) {
            revBtn.disabled = true;
            return;
          }
          revBtn.disabled = true;
          revBtn.textContent = 'Revealed once';
          if (noteEl) noteEl.textContent = 'Credential revealed. Closing this dialog clears DOM text and references.';
        });
        copyBtn?.addEventListener('click', async () => {
          const ok = await secretVault.copySecret(handle.id, copyToClipboard);
          copyBtn.textContent = ok ? 'Copied!' : 'Unavailable';
        });
        body.querySelector('[data-as-vault-close]')?.addEventListener('click', () => deps.modal.close());
      },
      onClose() {
        secretVault.clear(handle.id);
        localVaultIds.delete(handle.id);
      },
    });
  };

  const renderAssets = () => {
    const panel = root?.querySelector<HTMLElement>('[data-as-panel="assets"]');
    if (!panel) return;
    if (loading) {
      panel.innerHTML = skeleton(3);
      return;
    }
    if (loadError) {
      panel.innerHTML = errorState(loadError, 'data-as-retry');
      panel.querySelector('[data-as-retry]')?.addEventListener('click', () => void loadAll());
      return;
    }
    if (!assets.length) {
      panel.innerHTML = emptyState('No deceptive assets registered for this tenant.');
      return;
    }
    panel.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr><th>Asset</th><th>Service</th><th>Environment</th><th>Heartbeat</th><th>Last Heartbeat</th></tr>
          </thead>
          <tbody>
            ${assets
              .map(
                (a) => `
              <tr>
                <td>
                  <strong>${escHtml(a.name)}</strong>
                  <div class="mono soc-time">${escHtml(a.asset_id)}${a.hostname ? ` · ${escHtml(a.hostname)}` : ''}</div>
                </td>
                <td>${serviceChip(a.service)}</td>
                <td class="mono">${escHtml(a.environment)}</td>
                <td>${badge(a.heartbeat_status)}</td>
                <td class="mono soc-time" title="${escHtml(formatTimestamp(a.last_heartbeat_at))}">${escHtml(formatRelativeAge(a.last_heartbeat_at))}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
  };

  const renderHoneytokens = () => {
    const panel = root?.querySelector<HTMLElement>('[data-as-panel="tokens"]');
    if (!panel) return;
    if (loading) {
      panel.innerHTML = skeleton(3);
      return;
    }
    panel.innerHTML = `
      <div class="soc-card-head" style="margin-bottom:12px">
        <h2 class="soc-card-title">Honeytoken Registry</h2>
        <button class="pill solid small" type="button" data-as-create-ht>+ Create Honeytoken</button>
      </div>
      ${
        honeytokens.length
          ? `<div class="soc-table-wrap">
              <table class="soc-table">
                <thead>
                  <tr><th>Name</th><th>Category</th><th>Masked Prefix</th><th>Status</th><th>Triggers</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  ${honeytokens
                    .map(
                      (t) => `
                    <tr>
                      <td>
                        <strong>${escHtml(t.name)}</strong>
                        <div class="mono soc-time">${escHtml(t.asset_id)}</div>
                      </td>
                      <td><span class="soc-chip">${escHtml(CATEGORY_LABELS[t.token_type] || t.token_type)}</span></td>
                      <td class="mono">${escHtml(t.token_value_masked)}</td>
                      <td>${badge(t.status)}</td>
                      <td class="mono">${t.trigger_count}</td>
                      <td>
                        <div class="soc-inline-actions">
                          ${
                            t.status !== 'revoked' && t.status !== 'rotated'
                              ? `<button class="soc-btn-sm" type="button" data-ht-rotate="${escHtml(t.token_id)}">Rotate</button>
                                 <button class="soc-btn-danger" type="button" data-ht-revoke="${escHtml(t.token_id)}">Revoke</button>`
                              : '<span class="soc-time">—</span>'
                          }
                        </div>
                      </td>
                    </tr>`,
                    )
                    .join('')}
                </tbody>
              </table>
            </div>`
          : emptyState('No honeytokens registered yet.')
      }
    `;

    panel.querySelector('[data-as-create-ht]')?.addEventListener('click', () => {
      deps.modal.open({
        kicker: 'Tripwire Credential',
        title: 'Create Honeytoken',
        bodyHtml: `
          <form class="m-form" novalidate data-ht-form>
            <div class="m-field">
              <label for="ht-name">Name</label>
              <input class="m-input" id="ht-name" type="text" placeholder="Staging S3 Read Bait" required />
            </div>
            <div class="m-row-2">
              <div class="m-field">
                <label for="ht-cat">Category</label>
                <select class="m-select" id="ht-cat">
                  <option value="aws_iam">AWS (aws_iam)</option>
                  <option value="ssh_credential">SSH (ssh_credential)</option>
                  <option value="database_credential">Database (database_credential)</option>
                  <option value="api_token">API (api_token)</option>
                </select>
              </div>
              <div class="m-field">
                <label for="ht-asset">Parent Asset</label>
                <select class="m-select" id="ht-asset">
                  ${assets.map((a) => `<option value="${escHtml(a.asset_id)}">${escHtml(a.asset_id)} — ${escHtml(a.name)}</option>`).join('')}
                </select>
              </div>
            </div>
            <p class="m-err" role="alert" data-ht-err></p>
            <div class="m-actions">
              <button class="pill solid small" type="submit">Generate Honeytoken</button>
            </div>
          </form>
        `,
        onMount(body) {
          body.querySelector<HTMLFormElement>('[data-ht-form]')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const nameEl = body.querySelector<HTMLInputElement>('#ht-name')!;
            const catEl = body.querySelector<HTMLSelectElement>('#ht-cat')!;
            const assetEl = body.querySelector<HTMLSelectElement>('#ht-asset')!;
            const errEl = body.querySelector<HTMLElement>('[data-ht-err]')!;
            if (nameEl.value.trim().length < 2) {
              errEl.textContent = 'Enter a honeytoken name (at least 2 characters).';
              return;
            }
            if (!assetEl.value) {
              errEl.textContent = 'Select a parent decoy asset.';
              return;
            }
            const res = await deps.store.api.createHoneytoken({
              name: nameEl.value.trim(),
              token_type: catEl.value as HoneytokenType,
              asset_id: assetEl.value,
            });
            if (!res.ok) {
              errEl.textContent = res.message;
              return;
            }
            honeytokens.unshift(res.data.meta);
            renderHoneytokens();
            openSecretModal(res.data.meta.name, res.data.rawSecret, res.data.meta.token_value_masked);
            deps.announce(`Created honeytoken ${res.data.meta.name}.`);
          });
        },
      });
    });

    panel.querySelectorAll<HTMLButtonElement>('[data-ht-rotate]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.htRotate || '';
        const res = await deps.store.api.rotateHoneytoken(id);
        if (!res.ok) {
          deps.announce(`Rotation failed: ${res.message}`);
          return;
        }
        await loadAll();
        openSecretModal(res.data.meta.name, res.data.rawSecret, res.data.meta.token_value_masked);
        deps.announce('Honeytoken rotated.');
      });
    });

    panel.querySelectorAll<HTMLButtonElement>('[data-ht-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.htRevoke || '';
        const res = await deps.store.api.revokeHoneytoken(id);
        if (!res.ok) {
          deps.announce(`Revoke failed: ${res.message}`);
          return;
        }
        honeytokens = honeytokens.map((t) => (t.token_id === id ? res.data : t));
        renderHoneytokens();
        deps.announce('Honeytoken revoked.');
      });
    });
  };

  const renderWebhooks = () => {
    const panel = root?.querySelector<HTMLElement>('[data-as-panel="webhooks"]');
    if (!panel) return;
    if (loading) {
      panel.innerHTML = skeleton(3);
      return;
    }
    panel.innerHTML = `
      <div class="soc-field" style="gap:16px">
        <div>
          <h2 class="soc-card-title" style="margin-bottom:10px">Signed Webhook Endpoints</h2>
          ${
            integrations.length
              ? `<div class="soc-table-wrap">
                  <table class="soc-table">
                    <thead>
                      <tr><th>Endpoint</th><th>Signing</th><th>Event Filters</th><th>Status</th><th>Secret</th></tr>
                    </thead>
                    <tbody>
                      ${integrations
                        .map(
                          (it) => `
                        <tr>
                          <td>
                            <strong>${escHtml(it.name)}</strong>
                            <div class="mono soc-time">${escHtml(it.endpoint_url || it.integration_type)}</div>
                          </td>
                          <td><span class="soc-chip">${escHtml(it.hmac_scheme)}</span></td>
                          <td><div class="soc-incident-chips">${it.event_filters.map((f) => `<span class="soc-chip">${escHtml(f)}</span>`).join('')}</div></td>
                          <td>${badge(it.enabled ? it.status : 'disabled')}</td>
                          <td class="mono">${escHtml(it.secret_masked || 'none')}</td>
                        </tr>`,
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>`
              : emptyState('No webhook integrations configured.')
          }
        </div>
        <div>
          <h2 class="soc-card-title" style="margin-bottom:10px">Delivery Log</h2>
          ${
            deliveries.length
              ? `<div class="soc-table-wrap">
                  <table class="soc-table">
                    <thead>
                      <tr><th>Event</th><th>Status</th><th>HTTP</th><th>Latency</th><th>Attempts</th><th>Preview</th></tr>
                    </thead>
                    <tbody>
                      ${deliveries
                        .map(
                          (d) => `
                        <tr>
                          <td>
                            <div class="mono">${escHtml(d.event_type)}</div>
                            <div class="soc-time">${escHtml(formatTimestamp(d.created_at))}</div>
                          </td>
                          <td>${badge(d.status)}</td>
                          <td class="mono">${d.status_code ?? '—'}</td>
                          <td class="mono">${d.latency_ms !== null && d.latency_ms !== undefined ? `${d.latency_ms} ms` : '—'}</td>
                          <td class="mono">${d.attempts}/${d.max_attempts}</td>
                          <td>
                            <button class="soc-btn-sm" type="button" data-wh-preview="${escHtml(d.delivery_id)}">Inspect Payload</button>
                          </td>
                        </tr>`,
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>`
              : emptyState('No webhook deliveries logged yet.')
          }
        </div>
      </div>
    `;

    panel.querySelectorAll<HTMLButtonElement>('[data-wh-preview]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const d = deliveries.find((x) => x.delivery_id === btn.dataset.whPreview);
        if (!d) return;
        const safeJson = JSON.stringify(redactPayload(d.payload || {}), null, 2);
        deps.modal.open({
          kicker: `Read-Only Delivery Preview · ${d.delivery_id}`,
          title: `${d.event_type} (Redacted)`,
          wide: true,
          bodyHtml: `
            <p class="modal-note">Read-only redacted payload snapshot (no outbound webhook request sent).</p>
            <pre class="soc-lure-pre">${escHtml(safeJson)}</pre>
            <div class="m-actions">
              <button class="pill ghost-dark small" type="button" data-wh-close>Close</button>
            </div>
          `,
          onMount(body) {
            body.querySelector('[data-wh-close]')?.addEventListener('click', () => deps.modal.close());
          },
        });
      });
    });
  };

  const loadAll = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;
    loading = true;
    loadError = '';
    renderAssets();
    renderHoneytokens();
    renderWebhooks();

    const [aRes, htRes, intRes, dlvRes] = await Promise.all([
      deps.store.api.listAssets(sig),
      deps.store.api.listHoneytokens(sig),
      deps.store.api.listIntegrations(sig),
      deps.store.api.listWebhookDeliveries(sig),
    ]);
    if (sig.aborted) return;
    loading = false;
    if (!aRes.ok) {
      if (aRes.kind !== 'stale' && aRes.kind !== 'aborted') loadError = aRes.message;
    } else {
      assets = aRes.data;
    }
    if (htRes.ok) honeytokens = htRes.data;
    if (intRes.ok) integrations = intRes.data;
    if (dlvRes.ok) deliveries = dlvRes.data;

    renderAssets();
    renderHoneytokens();
    renderWebhooks();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      root.innerHTML = `
        ${viewHeader(
          'FIG. 05',
          'Registry & Alerting',
          'Assets &amp; <em>tripwires</em>.',
          'Monitor decoy heartbeats, rotate masked honeytokens, and audit HMAC-SHA256 webhook deliveries.',
          '<button class="soc-btn-sm" type="button" data-as-refresh>Refresh</button>',
        )}
        <section class="soc-card">
          <div class="soc-tabs" role="tablist" aria-label="Assets and tripwires sections">
            <button class="soc-tab" type="button" role="tab" id="as-tab-assets" aria-selected="true" aria-controls="as-panel-assets" tabindex="0" data-as-tab="assets">Decoy Assets</button>
            <button class="soc-tab" type="button" role="tab" id="as-tab-tokens" aria-selected="false" aria-controls="as-panel-tokens" tabindex="-1" data-as-tab="tokens">Honeytokens</button>
            <button class="soc-tab" type="button" role="tab" id="as-tab-webhooks" aria-selected="false" aria-controls="as-panel-webhooks" tabindex="-1" data-as-tab="webhooks">HMAC Webhooks</button>
          </div>
          <div role="tabpanel" id="as-panel-assets" aria-labelledby="as-tab-assets" data-as-panel="assets"></div>
          <div role="tabpanel" id="as-panel-tokens" aria-labelledby="as-tab-tokens" data-as-panel="tokens" hidden></div>
          <div role="tabpanel" id="as-panel-webhooks" aria-labelledby="as-tab-webhooks" data-as-panel="webhooks" hidden></div>
        </section>
      `;

      root.querySelector('[data-as-refresh]')?.addEventListener('click', () => void loadAll());
      unbindTabs = bindWaiAriaTabs(root, 'data-as-tab', 'data-as-panel');

      unsubReset = deps.store.subscribeTenantReset(() => {
        clearVault();
        deps.modal.close();
        assets = [];
        honeytokens = [];
        integrations = [];
        deliveries = [];
        void loadAll();
      });

      void loadAll();
    },

    unmount() {
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      unbindTabs?.();
      unbindTabs = null;
      unsubReset?.();
      unsubReset = null;
      clearVault();
      deps.modal.close();
      root = null;
    },
  };
}
