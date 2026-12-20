/**
 * View 4: #containment — Containment & Zero-Hardware Deploy
 * Blocklist EDL/JSON/STIX WAI-ARIA tabs, IPv4/CIDR rules w/ strict validation,
 * read-only feed tokens (secretVault), 5 integration snippets (incl. DNS CNAME),
 * persona bundle launcher (docker-compose download), and write-only ingest tokens.
 */

import { copyToClipboard, escHtml } from '../../utils/dom';
import { maskTokenPrefix } from '../../lib/bridgeCore';
import type { ViewHandle } from '../router';
import { secretVault, type SecretHandle } from '../secretVault';
import type { DashboardStore } from '../store';
import type {
  BlocklistFeedPayload,
  BlocklistFormat,
  BlocklistRule,
  BuiltinPersona,
  ContainmentSnippets,
  FeedToken,
  IngestTokenMeta,
} from '../types';
import {
  badge,
  bindWaiAriaTabs,
  emptyState,
  errorState,
  formatTimestamp,
  isValidIpv4OrCidr,
  skeleton,
  viewHeader,
  type OverlayController,
} from '../ui';

const SNIPPET_LABELS: Record<string, string> = {
  palo_alto_edl: 'Palo Alto EDL',
  cloudflare_ip_list: 'Cloudflare IP List',
  aws_waf_ip_set: 'AWS WAF IP Set',
  nginx_deny_sync: 'Nginx Reverse Proxy',
  dns_cname: 'DNS CNAME',
};

const PERSONAS: Array<{ id: BuiltinPersona; label: string; desc: string }> = [
  { id: 'legacy-staging-server', label: 'legacy-staging-server', desc: 'SSH + PostgreSQL decoy with pre-seeded .env lure' },
  { id: 'corporate-file-drop', label: 'corporate-file-drop', desc: 'FTP drop + Web Admin portal decoys' },
  { id: 'full-decoy-stack', label: 'full-decoy-stack', desc: 'All 4 protocols (SSH, FTP, Web, DB)' },
];

export interface ContainmentDeps {
  store: DashboardStore;
  modal: OverlayController;
  announce: (msg: string) => void;
  shouldFocusDeploy?: () => boolean;
}

export function createContainmentView(deps: ContainmentDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let unsubReset: (() => void) | null = null;
  let unbindFeedTabs: (() => void) | null = null;

  let activeFormat: BlocklistFormat = 'text';
  let feedData: Partial<Record<BlocklistFormat, BlocklistFeedPayload>> = {};
  let rules: BlocklistRule[] = [];
  let confirmRuleId = '';
  let feedTokens: FeedToken[] = [];
  let ingestTokens: IngestTokenMeta[] = [];
  let ingestGapNote = '';
  let snippets: ContainmentSnippets | null = null;
  let activeSnippetKey = 'palo_alto_edl';

  const activeHandles = new Set<string>();
  const clearLocalVault = () => {
    activeHandles.forEach((id) => secretVault.clear(id));
    activeHandles.clear();
  };

  const trackHandle = (raw: string, prefix: string): SecretHandle => {
    const masked = maskTokenPrefix(prefix);
    const handle = secretVault.store(raw, masked);
    activeHandles.add(handle.id);
    return handle;
  };

  const openVaultModal = (opts: {
    kicker: string;
    title: string;
    label: string;
    rawSecret: string;
    prefix: string;
    cliCommand?: string;
    composeFilename?: string;
    composeYaml?: string;
  }) => {
    const handle = trackHandle(opts.rawSecret, opts.prefix);
    deps.modal.open({
      kicker: opts.kicker,
      title: opts.title,
      wide: Boolean(opts.composeYaml),
      bodyHtml: `
        <div class="soc-vault-box">
          <div class="soc-vault-head">
            <span>${escHtml(opts.label)}</span>
            <span class="soc-vault-note">Shown once — masked by default</span>
          </div>
          <div class="soc-vault-row">
            <code class="soc-vault-val" data-vault-display>${escHtml(handle.masked)}</code>
            <div class="soc-inline-actions">
              <button class="soc-btn-sm" type="button" data-vault-reveal>Reveal once</button>
              <button class="soc-btn-sm" type="button" data-vault-copy>Copy</button>
            </div>
          </div>
        </div>
        ${opts.cliCommand ? `<pre class="soc-lure-pre">${escHtml(opts.cliCommand)}</pre>` : ''}
        <p class="soc-result-meta" aria-live="polite" data-vault-status></p>
        <div class="m-actions">
          ${
            opts.composeYaml && opts.composeFilename
              ? '<button class="pill solid small" type="button" data-vault-download>Download docker-compose.yml</button>'
              : ''
          }
          <button class="pill ghost-dark small" type="button" data-vault-close>Close &amp; Clear</button>
        </div>
      `,
      onMount(body) {
        const displayEl = body.querySelector<HTMLElement>('[data-vault-display]');
        const revealBtn = body.querySelector<HTMLButtonElement>('[data-vault-reveal]');
        const copyBtn = body.querySelector<HTMLButtonElement>('[data-vault-copy]');
        const statusEl = body.querySelector<HTMLElement>('[data-vault-status]');
        secretVault.bindElement(handle.id, displayEl);

        revealBtn?.addEventListener('click', () => {
          const val = secretVault.revealOnce(handle.id, displayEl);
          if (!val) {
            revealBtn.disabled = true;
            return;
          }
          revealBtn.disabled = true;
          revealBtn.textContent = 'Revealed once';
          if (statusEl) statusEl.textContent = 'Secret revealed. Closing this dialog clears it from memory and DOM.';
        });
        copyBtn?.addEventListener('click', async () => {
          const ok = await secretVault.copySecret(handle.id, copyToClipboard);
          copyBtn.textContent = ok ? 'Copied!' : 'Unavailable';
        });
        body.querySelector('[data-vault-download]')?.addEventListener('click', () => {
          if (opts.composeFilename && opts.composeYaml) {
            secretVault.downloadText(handle.id, opts.composeFilename, opts.composeYaml);
            if (statusEl) statusEl.textContent = 'Bundle downloaded and Blob URL revoked.';
          }
        });
        body.querySelector('[data-vault-close]')?.addEventListener('click', () => deps.modal.close());
      },
      onClose() {
        secretVault.clear(handle.id);
        activeHandles.delete(handle.id);
      },
    });
  };

  const renderFeedPreview = () => {
    (['text', 'json', 'stix'] as BlocklistFormat[]).forEach((fmt) => {
      const panel = root?.querySelector<HTMLElement>(`[data-edl-panel="${fmt}"]`);
      if (!panel) return;
      const data = feedData[fmt];
      if (!data) {
        panel.innerHTML = skeleton(2);
        return;
      }
      panel.innerHTML = `
        <p class="soc-result-meta">${data.count} indicator${data.count === 1 ? '' : 's'} active</p>
        <pre class="soc-lure-pre" style="max-height:220px;overflow:auto">${escHtml(data.raw || '# Blocklist currently empty')}</pre>
      `;
    });
  };

  const renderRules = () => {
    const el = root?.querySelector<HTMLElement>('[data-ct-rules]');
    if (!el) return;
    if (!rules.length) {
      el.innerHTML = emptyState('No manual allowlist or block rules configured.');
      return;
    }
    el.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr><th>Type</th><th>IPv4 / CIDR</th><th>Reason</th><th>Expires</th><th>Action</th></tr>
          </thead>
          <tbody>
            ${rules
              .map(
                (r) => `
              <tr>
                <td>${badge(r.rule_type === 'block' ? 'HIGH' : 'active', r.rule_type)}</td>
                <td class="mono">${escHtml(r.cidr_or_ip)}</td>
                <td>${escHtml(r.reason || '—')}</td>
                <td class="mono soc-time">${escHtml(formatTimestamp(r.expires_at))}</td>
                <td>
                  ${
                    confirmRuleId === r.rule_id
                      ? `<div class="soc-inline-actions">
                          <button class="soc-btn-danger" type="button" data-rule-confirm="${escHtml(r.rule_id)}">Confirm</button>
                          <button class="soc-btn-sm" type="button" data-rule-cancel>Cancel</button>
                        </div>`
                      : `<button class="soc-btn-danger" type="button" data-rule-del="${escHtml(r.rule_id)}">Remove</button>`
                  }
                </td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
    el.querySelectorAll<HTMLButtonElement>('[data-rule-del]').forEach((btn) => {
      btn.addEventListener('click', () => {
        confirmRuleId = btn.dataset.ruleDel || '';
        renderRules();
      });
    });
    el.querySelector('[data-rule-cancel]')?.addEventListener('click', () => {
      confirmRuleId = '';
      renderRules();
    });
    el.querySelectorAll<HTMLButtonElement>('[data-rule-confirm]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.ruleConfirm || '';
        const res = await deps.store.api.deleteBlocklistRule(id);
        confirmRuleId = '';
        if (!res.ok) {
          deps.announce(`Rule deletion failed: ${res.message}`);
          return;
        }
        rules = rules.filter((r) => r.rule_id !== id);
        renderRules();
        void refreshFeed(activeFormat);
        deps.announce('Blocklist rule removed.');
      });
    });
  };

  const renderFeedTokens = () => {
    const el = root?.querySelector<HTMLElement>('[data-ct-feed-tokens]');
    if (!el) return;
    if (!feedTokens.length) {
      el.innerHTML = emptyState('No read-only feed tokens minted yet.');
      return;
    }
    el.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr><th>Name</th><th>Prefix</th><th>Scope</th><th>Status</th><th>Created</th><th>Last Used</th><th>Action</th></tr>
          </thead>
          <tbody>
            ${feedTokens
              .map(
                (t) => `
              <tr>
                <td>${escHtml(t.name)}</td>
                <td class="mono">${escHtml(t.token_prefix)}</td>
                <td class="mono">${escHtml(t.scopes[0] || 'blocklist:read')}</td>
                <td>${badge(t.status)}</td>
                <td class="mono soc-time">${escHtml(formatTimestamp(t.created_at))}</td>
                <td class="mono soc-time">${escHtml(formatTimestamp(t.last_used_at))}</td>
                <td>${t.status === 'active' ? `<button class="soc-btn-danger" type="button" data-ftok-revoke="${escHtml(t.token_id)}">Revoke</button>` : '—'}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
    el.querySelectorAll<HTMLButtonElement>('[data-ftok-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.ftokRevoke || '';
        const res = await deps.store.api.revokeFeedToken(id);
        if (!res.ok) {
          deps.announce(`Revoke failed: ${res.message}`);
          return;
        }
        feedTokens = feedTokens.map((t) => (t.token_id === id ? res.data : t));
        renderFeedTokens();
        deps.announce('Feed token revoked.');
      });
    });
  };

  const renderSnippets = () => {
    const sel = root?.querySelector<HTMLSelectElement>('[data-ct-snippet-sel]');
    const pre = root?.querySelector<HTMLElement>('[data-ct-snippet-pre]');
    if (!sel || !pre || !snippets) return;
    const keys = Object.keys(snippets.snippets);
    if (!keys.includes(activeSnippetKey)) activeSnippetKey = keys[0] || 'palo_alto_edl';
    sel.innerHTML = keys
      .map((k) => `<option value="${escHtml(k)}" ${k === activeSnippetKey ? 'selected' : ''}>${escHtml(SNIPPET_LABELS[k] || k)}</option>`)
      .join('');
    pre.textContent = snippets.snippets[activeSnippetKey] || '';
  };

  const renderIngestTokens = () => {
    const el = root?.querySelector<HTMLElement>('[data-ct-ingest-tokens]');
    if (!el) return;
    const note = ingestGapNote ? `<p class="soc-result-meta" style="margin-bottom:8px">${escHtml(ingestGapNote)}</p>` : '';
    if (!ingestTokens.length) {
      el.innerHTML = note + emptyState('No write-only ingest tokens recorded in this session.');
      return;
    }
    el.innerHTML = `
      ${note}
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr><th>Name</th><th>Prefix</th><th>Scopes</th><th>Status</th><th>Created</th><th>Action</th></tr>
          </thead>
          <tbody>
            ${ingestTokens
              .map(
                (t) => `
              <tr>
                <td>${escHtml(t.name)}</td>
                <td class="mono">${escHtml(t.token_prefix)}</td>
                <td><div class="soc-incident-chips">${t.scopes.map((s) => `<span class="soc-chip">${escHtml(s)}</span>`).join('')}</div></td>
                <td>${badge(t.status)}</td>
                <td class="mono soc-time">${escHtml(formatTimestamp(t.created_at))}</td>
                <td>${t.status === 'active' ? `<button class="soc-btn-danger" type="button" data-itok-revoke="${escHtml(t.id)}">Revoke</button>` : '—'}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
    el.querySelectorAll<HTMLButtonElement>('[data-itok-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.itokRevoke || '';
        const res = await deps.store.api.revokeIngestToken(id);
        if (!res.ok) {
          deps.announce(`Ingest revoke failed: ${res.message}`);
          return;
        }
        ingestTokens = ingestTokens.map((t) => (t.id === id ? res.data : t));
        renderIngestTokens();
        deps.announce('Ingest token revoked.');
      });
    });
  };

  const refreshFeed = async (fmt: BlocklistFormat) => {
    const res = await deps.store.api.getBlocklist(fmt, abortCtrl?.signal);
    if (res.ok) {
      feedData[fmt] = res.data;
      renderFeedPreview();
    }
  };

  const loadAll = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;

    const [fText, fJson, fStix, rulesRes, fTokRes, snipRes, iTokRes] = await Promise.all([
      deps.store.api.getBlocklist('text', sig),
      deps.store.api.getBlocklist('json', sig),
      deps.store.api.getBlocklist('stix', sig),
      deps.store.api.listBlocklistRules(sig),
      deps.store.api.listFeedTokens(sig),
      deps.store.api.getSnippets(sig),
      deps.store.api.listIngestTokens(),
    ]);
    if (sig.aborted) return;

    feedData = {
      text: fText.ok ? fText.data : undefined,
      json: fJson.ok ? fJson.data : undefined,
      stix: fStix.ok ? fStix.data : undefined,
    };
    if (rulesRes.ok) rules = rulesRes.data;
    else if (rulesRes.kind !== 'stale' && rulesRes.kind !== 'aborted') {
      const el = root?.querySelector<HTMLElement>('[data-ct-rules]');
      if (el) el.innerHTML = errorState(rulesRes.message, 'data-ct-retry');
    }
    if (fTokRes.ok) feedTokens = fTokRes.data;
    if (snipRes.ok) snippets = snipRes.data;
    if (iTokRes.ok) {
      ingestTokens = iTokRes.data.items;
      ingestGapNote = iTokRes.data.gapNote || '';
    }

    renderFeedPreview();
    renderRules();
    renderFeedTokens();
    renderSnippets();
    renderIngestTokens();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      root.innerHTML = `
        ${viewHeader(
          'FIG. 05',
          'EDL, Rules & Persona Bundles',
          'Edge <em>containment</em>.',
          'Stream live attacker indicators to firewalls, manage CIDR rules, mint scoped tokens, and launch Compose decoy stacks.',
        )}

        <section class="soc-card">
          <div class="soc-card-head">
            <h2 class="soc-card-title">Live Blocklist Feed</h2>
            <button class="soc-btn-sm" type="button" data-ct-copy-url>Copy Feed URL (&lt;DRISHTI_FEED_TOKEN&gt;)</button>
          </div>
          <div class="soc-tabs" role="tablist" aria-label="Blocklist feed formats" data-edl-tabs>
            <button class="soc-tab" type="button" role="tab" id="edl-tab-text" aria-selected="true" aria-controls="edl-panel-text" tabindex="0" data-edl-tab="text">Plain-Text EDL</button>
            <button class="soc-tab" type="button" role="tab" id="edl-tab-json" aria-selected="false" aria-controls="edl-panel-json" tabindex="-1" data-edl-tab="json">JSON</button>
            <button class="soc-tab" type="button" role="tab" id="edl-tab-stix" aria-selected="false" aria-controls="edl-panel-stix" tabindex="-1" data-edl-tab="stix">STIX 2.1</button>
          </div>
          <div role="tabpanel" id="edl-panel-text" aria-labelledby="edl-tab-text" data-edl-panel="text"></div>
          <div role="tabpanel" id="edl-panel-json" aria-labelledby="edl-tab-json" data-edl-panel="json" hidden></div>
          <div role="tabpanel" id="edl-panel-stix" aria-labelledby="edl-tab-stix" data-edl-panel="stix" hidden></div>
        </section>

        <section class="soc-card">
          <h2 class="soc-card-title">Manual Block / Allow Rules</h2>
          <form class="soc-form-grid" novalidate data-ct-rule-form>
            <div class="soc-field">
              <label for="rule-type">Action</label>
              <select class="soc-select" id="rule-type">
                <option value="block">block</option>
                <option value="allow">allow</option>
              </select>
            </div>
            <div class="soc-field">
              <label for="rule-cidr">IPv4 or IPv4/CIDR</label>
              <input class="m-input mono" id="rule-cidr" type="text" placeholder="203.0.113.50 or 198.51.100.0/24" />
            </div>
            <div class="soc-field">
              <label for="rule-reason">Reason (optional)</label>
              <input class="m-input" id="rule-reason" type="text" placeholder="SOC manual containment" />
            </div>
            <div class="soc-field">
              <label for="rule-ttl">TTL Hours (optional)</label>
              <input class="m-input mono" id="rule-ttl" type="number" min="1" max="8760" placeholder="24" />
            </div>
            <div class="soc-field">
              <button class="pill solid small" type="submit">Add Rule</button>
            </div>
          </form>
          <p class="soc-field-err" role="alert" data-ct-rule-err></p>
          <div data-ct-rules></div>
        </section>

        <section class="soc-card">
          <div class="soc-card-head">
            <h2 class="soc-card-title">Read-Only Feed Tokens</h2>
            <button class="pill solid small" type="button" data-ct-mint-feed>+ Mint Feed Token</button>
          </div>
          <div data-ct-feed-tokens></div>
        </section>

        <section class="soc-card">
          <div class="soc-card-head">
            <h2 class="soc-card-title">Firewall &amp; Routing Snippets</h2>
            <div class="soc-inline-actions">
              <label class="sr-only" for="ct-snippet-sel">Choose integration template</label>
              <select id="ct-snippet-sel" class="soc-select" data-ct-snippet-sel></select>
              <button class="soc-btn-sm" type="button" data-ct-copy-snippet>Copy Snippet</button>
            </div>
          </div>
          <pre class="soc-lure-pre" data-ct-snippet-pre></pre>
        </section>

        <section class="soc-card soc-card-soft" id="persona-launcher" tabindex="-1" data-ct-launcher>
          <div class="soc-card-head">
            <div>
              <h2 class="soc-card-title">Persona Bundle Launcher</h2>
              <p class="soc-result-meta">Generates a hardened Compose bundle with a fresh write-only ingest token (masked by default).</p>
            </div>
          </div>
          <form class="soc-form-grid" novalidate data-ct-bundle-form>
            <div class="soc-field">
              <label for="bundle-persona">Persona</label>
              <select class="soc-select mono" id="bundle-persona">
                ${PERSONAS.map((p) => `<option value="${p.id}">${escHtml(p.label)} — ${escHtml(p.desc)}</option>`).join('')}
              </select>
            </div>
            <div class="soc-field">
              <label for="bundle-env">Environment</label>
              <input class="m-input mono" id="bundle-env" type="text" value="local-docker" placeholder="aws-vpc-staging" />
            </div>
            <div class="soc-field">
              <label class="m-check" style="min-height:44px">
                <input type="checkbox" id="bundle-rl" />
                <span>Include RL scopes</span>
              </label>
            </div>
            <div class="soc-field">
              <button class="pill solid small" type="submit">Generate Bundle</button>
            </div>
          </form>
          <p class="soc-field-err" role="alert" data-ct-bundle-err></p>
        </section>

        <section class="soc-card">
          <div class="soc-card-head">
            <h2 class="soc-card-title">Write-Only Ingest Tokens</h2>
            <button class="soc-btn-sm is-primary" type="button" data-ct-mint-ingest>+ Mint Ingest Token</button>
          </div>
          <div data-ct-ingest-tokens></div>
        </section>
      `;

      unbindFeedTabs = bindWaiAriaTabs(root, 'data-edl-tab', 'data-edl-panel', (id) => {
        activeFormat = (id as BlocklistFormat) || 'text';
      });

      const copyUrlBtn = root.querySelector<HTMLButtonElement>('[data-ct-copy-url]');
      copyUrlBtn?.addEventListener('click', async () => {
        const baseUrl = snippets?.[`feed_url_${activeFormat}` as keyof ContainmentSnippets] || `/api/v1/threat-intel/blocklist?format=${activeFormat}`;
        const ok = await copyToClipboard(`curl -H 'X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>' '${baseUrl}'`);
        copyUrlBtn.textContent = ok ? 'Copied placeholder URL!' : 'Press Ctrl+C';
      });

      root.querySelector<HTMLFormElement>('[data-ct-rule-form]')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const typeEl = root!.querySelector<HTMLSelectElement>('#rule-type')!;
        const cidrEl = root!.querySelector<HTMLInputElement>('#rule-cidr')!;
        const reasonEl = root!.querySelector<HTMLInputElement>('#rule-reason')!;
        const ttlEl = root!.querySelector<HTMLInputElement>('#rule-ttl')!;
        const errEl = root!.querySelector<HTMLElement>('[data-ct-rule-err]')!;

        const cidr = cidrEl.value.trim();
        if (!isValidIpv4OrCidr(cidr)) {
          errEl.textContent = 'Enter a valid IPv4 address or IPv4/CIDR (octets 0–255, prefix 0–32).';
          cidrEl.setAttribute('aria-invalid', 'true');
          cidrEl.focus();
          return;
        }
        cidrEl.removeAttribute('aria-invalid');
        errEl.textContent = '';

        const ttlHours = ttlEl.value.trim() ? Number.parseInt(ttlEl.value, 10) : undefined;
        const res = await deps.store.api.createBlocklistRule({
          rule_type: typeEl.value as 'block' | 'allow',
          cidr_or_ip: cidr,
          reason: reasonEl.value.trim() || undefined,
          ttl_hours: ttlHours && Number.isFinite(ttlHours) ? ttlHours : undefined,
        });
        if (!res.ok) {
          errEl.textContent = res.message;
          return;
        }
        rules.unshift(res.data);
        cidrEl.value = '';
        reasonEl.value = '';
        ttlEl.value = '';
        renderRules();
        void refreshFeed(activeFormat);
        deps.announce(`Added ${res.data.rule_type} rule for ${res.data.cidr_or_ip}.`);
      });

      root.querySelector('[data-ct-mint-feed]')?.addEventListener('click', () => {
        deps.modal.open({
          kicker: 'Read-Only Feed Token',
          title: 'Mint EDL Feed Token',
          bodyHtml: `
            <form class="m-form" novalidate data-ft-form>
              <div class="m-field">
                <label for="ft-name">Token name</label>
                <input class="m-input" id="ft-name" type="text" placeholder="Edge Firewall Poller" required />
                <p class="m-err" role="alert" data-ft-err></p>
              </div>
              <div class="m-actions">
                <button class="pill solid small" type="submit">Mint Token</button>
              </div>
            </form>
          `,
          onMount(body) {
            body.querySelector<HTMLFormElement>('[data-ft-form]')?.addEventListener('submit', async (e) => {
              e.preventDefault();
              const nameEl = body.querySelector<HTMLInputElement>('#ft-name')!;
              const errEl = body.querySelector<HTMLElement>('[data-ft-err]')!;
              if (nameEl.value.trim().length < 2) {
                errEl.textContent = 'Enter a label (at least 2 characters).';
                return;
              }
              const res = await deps.store.api.mintFeedToken(nameEl.value.trim());
              if (!res.ok) {
                errEl.textContent = res.message;
                return;
              }
              feedTokens.unshift(res.data.meta);
              renderFeedTokens();
              openVaultModal({
                kicker: 'Feed Token Minted',
                title: res.data.meta.name,
                label: 'Read-only EDL token (blocklist:read)',
                rawSecret: res.data.rawSecret,
                prefix: res.data.meta.token_prefix || 'drishti_edl_',
              });
            });
          },
        });
      });

      root.querySelector('[data-ct-mint-ingest]')?.addEventListener('click', () => {
        deps.modal.open({
          kicker: 'Write-Only Ingest Token',
          title: 'Mint Collector Ingest Token',
          bodyHtml: `
            <form class="m-form" novalidate data-it-form>
              <div class="m-field">
                <label for="it-name">Token name</label>
                <input class="m-input" id="it-name" type="text" placeholder="Staging Forwarder" required />
                <p class="m-err" role="alert" data-it-err></p>
              </div>
              <label class="m-check"><input type="checkbox" id="it-rl" /> Include RL scopes (rl:decide, rl:feedback)</label>
              <div class="m-actions">
                <button class="pill solid small" type="submit">Mint Token</button>
              </div>
            </form>
          `,
          onMount(body) {
            body.querySelector<HTMLFormElement>('[data-it-form]')?.addEventListener('submit', async (e) => {
              e.preventDefault();
              const nameEl = body.querySelector<HTMLInputElement>('#it-name')!;
              const rlEl = body.querySelector<HTMLInputElement>('#it-rl')!;
              const errEl = body.querySelector<HTMLElement>('[data-it-err]')!;
              if (nameEl.value.trim().length < 2) {
                errEl.textContent = 'Enter a label (at least 2 characters).';
                return;
              }
              const res = await deps.store.api.mintIngestToken(nameEl.value.trim(), rlEl.checked);
              if (!res.ok) {
                errEl.textContent = res.message;
                return;
              }
              ingestTokens.unshift(res.data.meta);
              renderIngestTokens();
              openVaultModal({
                kicker: 'Ingest Token Minted',
                title: res.data.meta.name,
                label: 'Write-only ingest token',
                rawSecret: res.data.rawSecret,
                prefix: res.data.meta.token_prefix || 'drishti_ing_',
              });
            });
          },
        });
      });

      root.querySelector<HTMLSelectElement>('[data-ct-snippet-sel]')?.addEventListener('change', (e) => {
        activeSnippetKey = (e.target as HTMLSelectElement).value;
        renderSnippets();
      });

      const copySnipBtn = root.querySelector<HTMLButtonElement>('[data-ct-copy-snippet]');
      copySnipBtn?.addEventListener('click', async () => {
        const text = snippets?.snippets[activeSnippetKey] || '';
        const ok = await copyToClipboard(text);
        copySnipBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
      });

      root.querySelector<HTMLFormElement>('[data-ct-bundle-form]')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const persona = root!.querySelector<HTMLSelectElement>('#bundle-persona')!.value as BuiltinPersona;
        const env = root!.querySelector<HTMLInputElement>('#bundle-env')!.value.trim().toLowerCase();
        const includeRl = root!.querySelector<HTMLInputElement>('#bundle-rl')!.checked;
        const errEl = root!.querySelector<HTMLElement>('[data-ct-bundle-err]')!;
        if (!/^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/.test(env)) {
          errEl.textContent = 'Environment must be 3–32 lowercase letters, digits, or hyphens.';
          return;
        }
        errEl.textContent = '';
        const res = await deps.store.api.generatePersonaBundle(persona, env, includeRl);
        if (!res.ok) {
          errEl.textContent = res.message;
          return;
        }
        ingestTokens.unshift(res.data.ingest_token);
        renderIngestTokens();
        openVaultModal({
          kicker: `Bundle ${res.data.bundle_id}`,
          title: `${res.data.persona} ready`,
          label: 'One-time bundle ingest token',
          rawSecret: res.data.raw_ingest_token,
          prefix: res.data.ingest_token.token_prefix || 'drishti_ing_',
          cliCommand: res.data.cli_command,
          composeFilename: res.data.docker_compose_filename,
          composeYaml: res.data.docker_compose_yaml,
        });
      });

      unsubReset = deps.store.subscribeTenantReset(() => {
        clearLocalVault();
        deps.modal.close();
        rules = [];
        feedTokens = [];
        ingestTokens = [];
        feedData = {};
        void loadAll();
      });

      if (deps.shouldFocusDeploy?.()) {
        const launcher = root.querySelector<HTMLElement>('[data-ct-launcher]');
        launcher?.focus();
      }

      void loadAll();
    },

    unmount() {
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      unbindFeedTabs?.();
      unbindFeedTabs = null;
      unsubReset?.();
      unsubReset = null;
      clearLocalVault();
      deps.modal.close();
      root = null;
    },
  };
}
