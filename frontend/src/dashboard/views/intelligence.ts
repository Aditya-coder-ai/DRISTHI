/**
 * View 2: #intelligence — Person 3 Threat Detection & Intelligence Engine.
 * WAI-ARIA tabbed workspace (Rule Detections, MITRE ATT&CK Matrix, Correlated Kill-Chains).
 * Sub-tab state persists in DashboardStore across re-renders and resets on tenant switch.
 */

import { escHtml } from '../../utils/dom';
import { extractRuleIdsFromEvidence, redactIntelText, redactIntelValue } from '../redaction';
import type { RouteId, ViewHandle } from '../router';
import type { DashboardStore } from '../store';
import type {
  AlertCategory,
  AlertSeverity,
  AlertStatus,
  AlertUpdatePatch,
  CorrelatedSequence,
  IntelligenceSubTab,
  KillChainStage,
  MitreMatrix,
  MitreTechniqueCount,
  PaginatedAlerts,
  SecurityAlert,
} from '../types';
import {
  badge,
  bindWaiAriaTabs,
  emptyState,
  errorState,
  formatTimestamp,
  serviceChip,
  skeleton,
  viewHeader,
  type OverlayController,
} from '../ui';

const ALERT_SEVERITIES: readonly AlertSeverity[] = ['critical', 'high', 'medium', 'low'];
const ALERT_CATEGORIES: readonly AlertCategory[] = ['SSH', 'FTP', 'HTTP', 'DATABASE', 'HONEYTOKEN'];
const ALERT_STATUSES: readonly AlertStatus[] = ['new', 'acknowledged', 'investigating', 'resolved'];
const PAGE_SIZES = [5, 10, 25, 50] as const;

export const KILL_CHAIN_STAGE_ORDER: readonly KillChainStage[] = [
  'RECONNAISSANCE',
  'INITIAL_ACCESS',
  'EXECUTION',
  'DISCOVERY',
  'CREDENTIAL_ACCESS',
  'LATERAL_MOVEMENT',
  'EXFILTRATION',
] as const;

const TACTIC_TO_STAGE: Record<string, KillChainStage> = {
  reconnaissance: 'RECONNAISSANCE',
  'initial access': 'INITIAL_ACCESS',
  execution: 'EXECUTION',
  discovery: 'DISCOVERY',
  'credential access': 'CREDENTIAL_ACCESS',
  'lateral movement': 'LATERAL_MOVEMENT',
  exfiltration: 'EXFILTRATION',
};

export interface IntelligenceDeps {
  store: DashboardStore;
  drawer: OverlayController;
  announce: (msg: string) => void;
  navigate: (route: RouteId) => void;
}

function formatDurationWindow(startIso: string, endIso: string): string {
  const s = new Date(startIso).getTime();
  const e = new Date(endIso).getTime();
  if (Number.isNaN(s) || Number.isNaN(e) || e <= s) return '< 1m';
  const sec = Math.round((e - s) / 1000);
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  if (mins < 60) return `${mins}m ${sec % 60}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function formatAuthOrGenericError(status: number | null, message: string): {
  text: string;
  retryable: boolean;
} {
  if (status === 401) return { text: 'Check workspace API key (401 Unauthorized).', retryable: true };
  if (status === 403) return { text: 'API key lacks access to this resource (403 Forbidden).', retryable: false };
  if (status === 404) return { text: 'Not found (404). The record may have been removed or belongs to another tenant.', retryable: false };
  return { text: message || 'Network failure. Check backend connectivity and retry.', retryable: true };
}

function techniqueIntensity(count: number, maxCount: number): 'low' | 'mid' | 'high' {
  if (maxCount <= 1) return count >= 1 ? 'mid' : 'low';
  const ratio = count / maxCount;
  if (ratio >= 0.7) return 'high';
  if (ratio >= 0.35) return 'mid';
  return 'low';
}

function renderEvidenceEntries(evidence: Record<string, unknown>): string {
  const safe = redactIntelValue(evidence) as Record<string, unknown>;
  const entries = Object.entries(safe || {});
  if (!entries.length) {
    return '<p class="soc-time">No structured evidence attached.</p>';
  }
  return `
    <dl class="soc-evidence-list">
      ${entries
        .map(([k, v]) => {
          const valStr = typeof v === 'string' ? v : JSON.stringify(v);
          return `
            <div class="soc-evidence-row">
              <dt class="mono">${escHtml(redactIntelText(k, 'key', 48))}</dt>
              <dd class="mono">${escHtml(redactIntelText(valStr, '—', 240))}</dd>
            </div>`;
        })
        .join('')}
    </dl>
  `;
}

export function createIntelligenceView(deps: IntelligenceDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let searchTimer = 0;
  let unsubWs: (() => void) | null = null;
  let unsubReset: (() => void) | null = null;
  let cleanupTabs: (() => void) | null = null;

  // Filter & pagination state (Tab 1)
  let severityFilter = 'ALL';
  let categoryFilter = 'ALL';
  let statusFilter = 'ALL';
  let sourceIpFilter = '';
  let page = 1;
  let pageSize = 10;

  // Data caches
  let alertsLoading = true;
  let alertsError: { text: string; retryable: boolean } | null = null;
  let alertsPage: PaginatedAlerts | null = null;

  let mitreLoading = true;
  let mitreError: { text: string; retryable: boolean } | null = null;
  let mitreMatrix: MitreMatrix | null = null;
  let selectedTechnique: MitreTechniqueCount | null = null;

  let chainsLoading = true;
  let chainsError: { text: string; retryable: boolean } | null = null;
  let sequences: CorrelatedSequence[] = [];
  let highlightedTechnique: { id: string; tactic: string } | null = null;

  let liveAlertsSinceLoad = 0;

  const sequenceMatchesTechnique = (seq: CorrelatedSequence, tech: { id: string; tactic: string }): boolean => {
    const targetStage = TACTIC_TO_STAGE[tech.tactic.toLowerCase()];
    if (targetStage && seq.stages.includes(targetStage)) return true;
    return seq.narrative_summary.toUpperCase().includes(tech.id.toUpperCase());
  };

  const renderDetectionsPanel = () => {
    const el = root?.querySelector<HTMLElement>('[data-intel-detections-body]');
    const metaEl = root?.querySelector<HTMLElement>('[data-intel-alerts-meta]');
    const pagEl = root?.querySelector<HTMLElement>('[data-intel-pagination]');
    const liveBadge = root?.querySelector<HTMLElement>('[data-intel-live-banner]');
    if (!el) return;

    if (liveBadge) {
      liveBadge.hidden = liveAlertsSinceLoad === 0;
      liveBadge.textContent = `${liveAlertsSinceLoad} new live rule alert${liveAlertsSinceLoad === 1 ? '' : 's'} received`;
    }

    if (alertsLoading) {
      el.innerHTML = skeleton(5);
      if (metaEl) metaEl.textContent = 'Loading rule detections…';
      if (pagEl) pagEl.innerHTML = '';
      return;
    }

    if (alertsError) {
      el.innerHTML = alertsError.retryable
        ? errorState(alertsError.text, 'data-intel-alerts-retry')
        : `<div class="soc-error" role="alert"><p>${escHtml(alertsError.text)}</p></div>`;
      el.querySelector('[data-intel-alerts-retry]')?.addEventListener('click', () => void loadAlerts());
      if (metaEl) metaEl.textContent = 'Error loading alerts.';
      if (pagEl) pagEl.innerHTML = '';
      return;
    }

    const items = alertsPage?.items || [];
    const total = alertsPage?.total ?? 0;
    const totalPages = alertsPage?.total_pages ?? 1;
    if (metaEl) {
      metaEl.textContent = `${total} alert${total === 1 ? '' : 's'} matching filters (page ${page} of ${totalPages})`;
    }

    if (!items.length) {
      el.innerHTML = emptyState('No rule detections match the active filters.');
      if (pagEl) pagEl.innerHTML = '';
      return;
    }

    el.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table soc-alert-table" data-intel-alerts-table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Alert</th>
              <th>Category</th>
              <th>Source IP</th>
              <th>Risk</th>
              <th>Status</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            ${items
              .map(
                (a) => `
              <tr data-alert-row="${escHtml(a.alert_id)}">
                <td>${badge(a.severity)}</td>
                <td>
                  <button class="soc-alert-trigger" type="button" data-open-alert="${escHtml(a.alert_id)}">
                    <span class="soc-alert-title">${escHtml(redactIntelText(a.title, 'Rule Alert', 96))}</span>
                    <span class="soc-alert-sub">${escHtml(redactIntelText(a.summary || a.description, '', 120))}</span>
                  </button>
                </td>
                <td>${serviceChip(a.threat_category)}</td>
                <td class="mono">${escHtml(redactIntelText(a.source_ip || '—', '—', 48))}</td>
                <td class="mono soc-tabular">${Math.round(a.risk_score)}/100</td>
                <td>${badge(a.status)}</td>
                <td class="soc-time">${escHtml(formatTimestamp(a.updated_at || a.created_at))}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;

    el.querySelectorAll<HTMLButtonElement>('[data-open-alert]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const alertId = btn.dataset.openAlert;
        if (alertId) void openAlertDrawer(alertId);
      });
    });

    if (pagEl) {
      pagEl.innerHTML = `
        <span class="soc-result-meta mono">Showing ${items.length} of ${total}</span>
        <div class="soc-inline-actions">
          <button class="soc-btn-sm" type="button" data-intel-prev ${page <= 1 ? 'disabled' : ''}>&larr; Prev</button>
          <span class="soc-chip mono" data-intel-page-label>Page ${page} / ${totalPages}</span>
          <button class="soc-btn-sm" type="button" data-intel-next ${page >= totalPages ? 'disabled' : ''}>Next &rarr;</button>
        </div>
      `;
      pagEl.querySelector('[data-intel-prev]')?.addEventListener('click', () => {
        if (page > 1) {
          page -= 1;
          void loadAlerts();
        }
      });
      pagEl.querySelector('[data-intel-next]')?.addEventListener('click', () => {
        if (page < totalPages) {
          page += 1;
          void loadAlerts();
        }
      });
    }
  };

  const renderMitrePanel = () => {
    const el = root?.querySelector<HTMLElement>('[data-intel-mitre-body]');
    const detailEl = root?.querySelector<HTMLElement>('[data-intel-technique-detail]');
    if (!el) return;

    if (mitreLoading) {
      el.innerHTML = skeleton(4);
      if (detailEl) detailEl.hidden = true;
      return;
    }
    if (mitreError) {
      el.innerHTML = mitreError.retryable
        ? errorState(mitreError.text, 'data-intel-mitre-retry')
        : `<div class="soc-error" role="alert"><p>${escHtml(mitreError.text)}</p></div>`;
      el.querySelector('[data-intel-mitre-retry]')?.addEventListener('click', () => void loadMitre());
      if (detailEl) detailEl.hidden = true;
      return;
    }

    const tactics = Object.entries(mitreMatrix?.tactics || {});
    if (!tactics.length) {
      el.innerHTML = emptyState('No MITRE ATT&CK techniques observed yet for this tenant.');
      if (detailEl) detailEl.hidden = true;
      return;
    }

    let maxCount = 1;
    for (const [, list] of tactics) {
      for (const item of list) {
        if (item.count > maxCount) maxCount = item.count;
      }
    }

    el.innerHTML = `
      <div class="soc-mitre-meta">
        <span class="soc-chip mono">${mitreMatrix?.total_techniques_detected ?? 0} unique techniques detected</span>
        <span class="soc-result-meta">GET /api/alerts does not filter by MITRE ID — click any technique card to inspect evidence and highlight matching kill-chain sequences.</span>
      </div>
      <div class="soc-mitre-grid" data-intel-mitre-grid>
        ${tactics
          .map(
            ([tacticName, list]) => `
          <section class="soc-mitre-col" aria-label="${escHtml(tacticName)}">
            <h3 class="soc-mitre-col-head">${escHtml(redactIntelText(tacticName, 'Tactic', 48))}</h3>
            <div class="soc-mitre-cards">
              ${list
                .map((tech) => {
                  const intensity = techniqueIntensity(tech.count, maxCount);
                  const isSelected = selectedTechnique?.technique_id === tech.technique_id && selectedTechnique?.tactic === tech.tactic;
                  const confPct = Math.round((tech.confidence_avg || 0) * 100);
                  return `
                    <button
                      type="button"
                      class="soc-mitre-card is-${intensity} ${isSelected ? 'is-selected' : ''}"
                      data-mitre-id="${escHtml(tech.technique_id)}"
                      data-mitre-tactic="${escHtml(tech.tactic)}"
                      aria-pressed="${isSelected}"
                    >
                      <span class="soc-mitre-id mono">${escHtml(redactIntelText(tech.technique_id, 'T0000', 24))}</span>
                      <span class="soc-mitre-name">${escHtml(redactIntelText(tech.technique_name, tech.technique_id, 64))}</span>
                      <span class="soc-mitre-stats mono">${tech.count} hit${tech.count === 1 ? '' : 's'} · ${confPct}% conf · ${intensity}</span>
                    </button>`;
                })
                .join('')}
            </div>
          </section>`,
          )
          .join('')}
      </div>
    `;

    el.querySelectorAll<HTMLButtonElement>('[data-mitre-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.mitreId || '';
        const tactic = btn.dataset.mitreTactic || '';
        const list = mitreMatrix?.tactics[tactic] || [];
        const match = list.find((t) => t.technique_id === id) || null;
        selectedTechnique = match;
        renderMitrePanel();
      });
    });

    if (detailEl) {
      if (!selectedTechnique) {
        detailEl.hidden = true;
        detailEl.innerHTML = '';
        return;
      }
      const tech = selectedTechnique;
      const confPct = Math.round((tech.confidence_avg || 0) * 100);
      const matchingChains = sequences.filter((s) => sequenceMatchesTechnique(s, { id: tech.technique_id, tactic: tech.tactic }));
      const matchingLoadedAlerts = (alertsPage?.items || []).filter((a) =>
        a.mitre_techniques.some((m) => (m.technique_id || '').toUpperCase() === tech.technique_id.toUpperCase()),
      );

      detailEl.hidden = false;
      detailEl.innerHTML = `
        <div class="soc-card-head">
          <div class="soc-inline-actions">
            <span class="soc-service-chip">${escHtml(tech.technique_id)}</span>
            <h3 class="soc-card-title">${escHtml(redactIntelText(tech.technique_name, tech.technique_id, 80))}</h3>
            <span class="soc-chip mono">${escHtml(tech.tactic)}</span>
          </div>
          <button class="soc-btn-sm is-primary" type="button" data-highlight-in-chains>Highlight in Kill-Chains (${matchingChains.length})</button>
        </div>
        <p class="soc-result-meta">
          Observed count: <strong>${tech.count}</strong> · Avg confidence: <strong>${confPct}%</strong> · Matching loaded alerts: <strong>${matchingLoadedAlerts.length}</strong>.
          Because <code>GET /api/alerts</code> has no technique filter parameter, selecting a technique cross-references correlated kill-chains directly.
        </p>
        ${
          matchingLoadedAlerts.length
            ? `<div class="soc-incident-chips">${matchingLoadedAlerts
                .slice(0, 6)
                .map(
                  (a) =>
                    `<button type="button" class="soc-chip mono soc-chip-btn" data-open-alert-from-mitre="${escHtml(a.alert_id)}">${escHtml(a.alert_id)} · ${escHtml(a.source_ip || '—')}</button>`,
                )
                .join('')}</div>`
            : '<p class="soc-time">No alerts on the current detections page carry this technique ID.</p>'
        }
      `;
      detailEl.querySelector('[data-highlight-in-chains]')?.addEventListener('click', () => {
        highlightedTechnique = { id: tech.technique_id, tactic: tech.tactic };
        switchSubTab('chains', true);
      });
      detailEl.querySelectorAll<HTMLButtonElement>('[data-open-alert-from-mitre]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.dataset.openAlertFromMitre;
          if (id) void openAlertDrawer(id);
        });
      });
    }
  };

  const renderChainsPanel = () => {
    const el = root?.querySelector<HTMLElement>('[data-intel-chains-body]');
    if (!el) return;

    if (chainsLoading) {
      el.innerHTML = skeleton(3);
      return;
    }
    if (chainsError) {
      el.innerHTML = chainsError.retryable
        ? errorState(chainsError.text, 'data-intel-chains-retry')
        : `<div class="soc-error" role="alert"><p>${escHtml(chainsError.text)}</p></div>`;
      el.querySelector('[data-intel-chains-retry]')?.addEventListener('click', () => void loadChains());
      return;
    }

    if (!sequences.length) {
      el.innerHTML = `
        <div class="soc-empty soc-empty-neutral" data-intel-chains-empty>
          <p><strong>No correlated attack sequences in memory.</strong></p>
          <p>Correlated sequences are held in memory by the backend and may be empty after a backend restart until multi-stage telemetry arrives.</p>
        </div>
      `;
      return;
    }

    const highlightBar = highlightedTechnique
      ? `
        <div class="soc-card soc-card-soft soc-highlight-bar" role="status">
          <span>Highlighting sequences matching <strong>${escHtml(highlightedTechnique.id)}</strong> (${escHtml(highlightedTechnique.tactic)}).</span>
          <button class="soc-btn-sm" type="button" data-clear-chain-highlight>Clear highlight</button>
        </div>
      `
      : '';

    el.innerHTML = `
      ${highlightBar}
      <div class="soc-chain-list">
        ${sequences
          .map((seq) => {
            const matched = highlightedTechnique ? sequenceMatchesTechnique(seq, highlightedTechnique) : false;
            const stageSet = new Set(seq.stages.map((s) => s.toUpperCase()));
            const elapsed = formatDurationWindow(seq.started_at, seq.last_updated);
            return `
              <article class="soc-card soc-chain-card ${matched ? 'is-highlighted' : ''}" data-sequence-id="${escHtml(seq.sequence_id)}">
                <div class="soc-card-head">
                  <div class="soc-inline-actions">
                    <span class="mono soc-incident-ip">${escHtml(redactIntelText(seq.source_ip, '—', 48))}</span>
                    <span class="soc-chip mono">Risk ${Math.round(seq.risk_score)}/100</span>
                    <span class="soc-chip mono">${seq.event_count} events</span>
                    <span class="soc-chip mono">Window ${escHtml(elapsed)}</span>
                    ${matched ? '<span class="soc-badge soc-badge-critical"><i class="soc-badge-dot" aria-hidden="true"></i><span>Matched Technique</span></span>' : ''}
                  </div>
                  <button
                    class="soc-btn-sm is-primary"
                    type="button"
                    data-chain-dossier="${escHtml(seq.attacker_id || '')}"
                    data-chain-ip="${escHtml(seq.source_ip)}"
                    ${seq.attacker_id ? '' : 'disabled title="No attacker ID attached to this sequence"'}
                  >Open Attacker Dossier</button>
                </div>

                <ol class="soc-chain-rail" aria-label="Kill-chain stages for ${escHtml(seq.source_ip)}">
                  ${KILL_CHAIN_STAGE_ORDER.map((stage) => {
                    const reached = stageSet.has(stage);
                    return `
                      <li class="soc-chain-step ${reached ? 'is-reached' : 'is-unreached'}" data-stage="${stage}" data-reached="${reached}">
                        <span class="soc-chain-mark" aria-hidden="true">${reached ? '✓' : '○'}</span>
                        <span class="soc-chain-stage mono">${escHtml(stage.replace(/_/g, ' '))}</span>
                        <span class="soc-chain-state mono">${reached ? 'Reached' : 'Unreached'}</span>
                      </li>`;
                  }).join('')}
                </ol>

                <p class="soc-dossier-story">${escHtml(redactIntelText(seq.narrative_summary, 'No sequence narrative recorded.', 600))}</p>
                <div class="soc-incident-chips">
                  <span class="soc-time">Assets:</span>
                  ${seq.assets_involved.length ? seq.assets_involved.map((a) => `<span class="soc-chip mono">${escHtml(redactIntelText(a, '', 64))}</span>`).join('') : '<span class="soc-time">None</span>'}
                </div>
              </article>`;
          })
          .join('')}
      </div>
    `;

    el.querySelector('[data-clear-chain-highlight]')?.addEventListener('click', () => {
      highlightedTechnique = null;
      renderChainsPanel();
    });

    el.querySelectorAll<HTMLButtonElement>('[data-chain-dossier]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const attackerId = btn.dataset.chainDossier || '';
        const ip = btn.dataset.chainIp || '';
        if (!attackerId) return;
        void import('../attackerDossier').then(({ openAttackerDossier }) =>
          openAttackerDossier({
            store: deps.store,
            drawer: deps.drawer,
            announce: deps.announce,
            attackerId,
            sourceIpHint: ip,
          }),
        );
      });
    });
  };

  const openAlertDrawer = async (alertId: string) => {
    const seed = alertsPage?.items.find((a) => a.alert_id === alertId);
    const reqAbort = new AbortController();

    deps.drawer.open({
      kicker: `Rule Alert · ${alertId}`,
      title: seed ? redactIntelText(seed.title, alertId, 96) : alertId,
      bodyHtml: skeleton(4),
      onClose: () => reqAbort.abort(),
    });

    const res = await deps.store.api.getAlert(alertId, reqAbort.signal);
    if (reqAbort.signal.aborted || !deps.drawer.isOpen()) return;
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      const err = formatAuthOrGenericError(res.status, res.message);
      deps.drawer.getBody().innerHTML = err.retryable
        ? errorState(err.text, 'data-alert-retry')
        : `<div class="soc-error" role="alert"><p>${escHtml(err.text)}</p></div>`;
      deps.drawer.getBody().querySelector('[data-alert-retry]')?.addEventListener('click', () => void openAlertDrawer(alertId));
      return;
    }

    const alert: SecurityAlert = res.data;
    let baseline: SecurityAlert = {
      ...alert,
      recommended_actions: [...alert.recommended_actions],
    };

    const ruleIds = extractRuleIdsFromEvidence(alert.evidence);
    const safeActionsText = alert.recommended_actions.map((a) => redactIntelText(a, '', 280)).join('\n');
    const safeSummaryText = redactIntelText(alert.summary || '', '', 512);
    const normalizedStatus = ALERT_STATUSES.includes(alert.status.toLowerCase() as AlertStatus)
      ? alert.status.toLowerCase()
      : 'new';

    const body = deps.drawer.getBody();
    body.innerHTML = `
      <div class="soc-inline-actions">
        ${badge(alert.severity)}
        ${badge(normalizedStatus)}
        ${serviceChip(alert.threat_category)}
        <span class="soc-chip mono">Conf ${Math.round((alert.confidence || 0) * 100)}%</span>
        <span class="soc-chip mono">${alert.related_event_ids.length} event${alert.related_event_ids.length === 1 ? '' : 's'}</span>
      </div>

      <p class="soc-dossier-story">${escHtml(redactIntelText(alert.description, 'No alert description recorded.', 600))}</p>

      <div class="soc-card soc-card-soft">
        <div class="soc-card-head">
          <h3 class="soc-card-title">Risk Score &amp; Signal Evidence</h3>
          <strong class="soc-dossier-score mono">${Math.round(alert.risk_score)}<span class="soc-dossier-denom">/100</span></strong>
        </div>
        <span class="soc-risk-bar soc-risk-bar-wide" aria-label="Risk score ${Math.round(alert.risk_score)} of 100">
          <i class="soc-risk-fill ${alert.severity.toLowerCase() === 'critical' ? 'is-critical' : ''}" style="width:${Math.max(4, Math.min(100, alert.risk_score))}%"></i>
        </span>
        <p class="soc-time">Backend stores scalar <code>risk_score</code> only (component breakdown not persisted on <code>SecurityAlert</code>).</p>

        <div class="soc-field">
          <span class="soc-kpi-label">Matched Rule IDs</span>
          <div class="soc-incident-chips">
            ${
              ruleIds.length
                ? ruleIds.map((id) => `<span class="soc-chip mono">${escHtml(id)}</span>`).join('')
                : '<span class="soc-time">Not returned by backend</span>'
            }
          </div>
        </div>

        <div class="soc-field">
          <span class="soc-kpi-label">MITRE ATT&amp;CK</span>
          <div class="soc-incident-chips">
            ${
              alert.mitre_techniques.length
                ? alert.mitre_techniques
                    .map((m) => {
                      const label = redactIntelText(m.name || m.technique_name || '', '', 48);
                      const conf = typeof m.confidence === 'number' ? ` · ${Math.round(m.confidence * 100)}%` : '';
                      return `<span class="soc-chip mono">${escHtml(m.technique_id || 'TTP')}${label ? ` ${escHtml(label)}` : ''}${conf}</span>`;
                    })
                    .join('')
                : '<span class="soc-time">None mapped</span>'
            }
          </div>
        </div>

        <div class="soc-field">
          <span class="soc-kpi-label">Evidence Payload (Redacted)</span>
          ${renderEvidenceEntries(alert.evidence)}
        </div>
      </div>

      <div class="soc-inline-actions">
        <button
          class="soc-btn-sm is-primary"
          type="button"
          data-alert-dossier-btn
          ${alert.attacker_id ? '' : 'disabled'}
        >Open Attacker Dossier</button>
        ${!alert.attacker_id ? '<span class="soc-time">No attacker profile ID attached to this alert.</span>' : `<span class="soc-time mono">${escHtml(alert.source_ip || '')}</span>`}
      </div>

      <form class="soc-card soc-patch-form" novalidate data-alert-patch-form>
        <div class="soc-card-head">
          <h3 class="soc-card-title">Alert Triage (PATCH)</h3>
          <span class="soc-time">Sends changed fields only</span>
        </div>

        <div class="soc-field">
          <label for="alert-status-input">Status</label>
          <select id="alert-status-input" class="soc-select" data-patch-status>
            ${ALERT_STATUSES.map((s) => `<option value="${s}" ${normalizedStatus === s ? 'selected' : ''}>${s}</option>`).join('')}
          </select>
        </div>

        <div class="soc-field">
          <label for="alert-summary-input">Summary (max 512 chars)</label>
          <textarea id="alert-summary-input" class="soc-textarea" rows="2" maxlength="520" data-patch-summary>${escHtml(safeSummaryText)}</textarea>
        </div>

        <div class="soc-field">
          <label for="alert-actions-input">Recommended Actions (one per line)</label>
          <textarea id="alert-actions-input" class="soc-textarea" rows="3" data-patch-actions>${escHtml(safeActionsText)}</textarea>
        </div>

        <div class="soc-inline-actions">
          <button class="pill solid small" type="submit" data-patch-submit>Save Changes</button>
          <span class="soc-result-meta" aria-live="polite" data-patch-feedback></span>
        </div>
        <p class="soc-field-err" role="alert" data-patch-error></p>
      </form>
    `;

    body.querySelector('[data-alert-dossier-btn]')?.addEventListener('click', () => {
      if (!alert.attacker_id) return;
      void import('../attackerDossier').then(({ openAttackerDossier }) =>
        openAttackerDossier({
          store: deps.store,
          drawer: deps.drawer,
          announce: deps.announce,
          attackerId: alert.attacker_id!,
          sourceIpHint: alert.source_ip,
        }),
      );
    });

    const form = body.querySelector<HTMLFormElement>('[data-alert-patch-form]')!;
    const statusEl = body.querySelector<HTMLSelectElement>('[data-patch-status]')!;
    const summaryEl = body.querySelector<HTMLTextAreaElement>('[data-patch-summary]')!;
    const actionsEl = body.querySelector<HTMLTextAreaElement>('[data-patch-actions]')!;
    const submitBtn = body.querySelector<HTMLButtonElement>('[data-patch-submit]')!;
    const feedbackEl = body.querySelector<HTMLElement>('[data-patch-feedback]')!;
    const errEl = body.querySelector<HTMLElement>('[data-patch-error]')!;

    const setDisabled = (disabled: boolean) => {
      statusEl.disabled = disabled;
      summaryEl.disabled = disabled;
      actionsEl.disabled = disabled;
      submitBtn.disabled = disabled;
    };

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errEl.textContent = '';
      feedbackEl.textContent = '';

      const nextStatus = statusEl.value.trim().toLowerCase();
      const nextSummary = summaryEl.value.trim();
      const nextActions = actionsEl.value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);

      if (!ALERT_STATUSES.includes(nextStatus as AlertStatus)) {
        errEl.textContent = `Invalid status. Allowed: ${ALERT_STATUSES.join(', ')}.`;
        return;
      }
      if (nextSummary.length > 512) {
        errEl.textContent = `Summary exceeds 512 characters (${nextSummary.length}/512).`;
        return;
      }
      if (nextActions.length > 20 || nextActions.some((a) => a.length > 280)) {
        errEl.textContent = 'Limit recommended actions to 20 lines of at most 280 characters each.';
        return;
      }

      const baseStatus = baseline.status.toLowerCase();
      const baseSummary = (baseline.summary || '').trim();
      const baseActions = baseline.recommended_actions.map((a) => a.trim()).filter(Boolean);

      const patch: AlertUpdatePatch = {};
      if (nextStatus !== baseStatus) patch.status = nextStatus;
      if (nextSummary !== baseSummary) patch.summary = nextSummary;
      if (JSON.stringify(nextActions) !== JSON.stringify(baseActions)) {
        patch.recommended_actions = nextActions;
      }

      if (!Object.keys(patch).length) {
        feedbackEl.textContent = 'No changes to save.';
        return;
      }

      setDisabled(true);
      feedbackEl.textContent = 'Saving…';

      const patchRes = await deps.store.api.updateAlert(alert.alert_id, patch, reqAbort.signal);
      setDisabled(false);
      if (reqAbort.signal.aborted) return;

      if (!patchRes.ok) {
        if (patchRes.kind === 'aborted' || patchRes.kind === 'stale') return;
        const err = formatAuthOrGenericError(patchRes.status, patchRes.message);
        feedbackEl.textContent = '';
        errEl.textContent = err.text;
        deps.announce(`Failed to update alert ${alert.alert_id}: ${err.text}`);
        // Keep user edits intact in form inputs!
        return;
      }

      baseline = {
        ...patchRes.data,
        recommended_actions: [...patchRes.data.recommended_actions],
      };
      if (alertsPage) {
        const idx = alertsPage.items.findIndex((item) => item.alert_id === patchRes.data.alert_id);
        if (idx >= 0) alertsPage.items[idx] = patchRes.data;
        renderDetectionsPanel();
      }
      feedbackEl.textContent = 'Saved.';
      deps.announce(`Alert ${alert.alert_id} updated.`);
    });
  };

  const loadAlerts = async () => {
    const sig = abortCtrl?.signal;
    alertsLoading = true;
    alertsError = null;
    renderDetectionsPanel();

    const res = await deps.store.api.listAlerts(
      {
        page,
        page_size: pageSize,
        severity: severityFilter,
        threat_category: categoryFilter,
        status: statusFilter,
        source_ip: sourceIpFilter,
      },
      sig,
    );
    if (sig?.aborted) return;
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      alertsLoading = false;
      alertsError = formatAuthOrGenericError(res.status, res.message);
      renderDetectionsPanel();
      return;
    }

    alertsLoading = false;
    alertsPage = res.data;
    liveAlertsSinceLoad = 0;
    renderDetectionsPanel();
  };

  const loadMitre = async () => {
    const sig = abortCtrl?.signal;
    mitreLoading = true;
    mitreError = null;
    renderMitrePanel();

    const res = await deps.store.api.getMitreMatrix(sig);
    if (sig?.aborted) return;
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      mitreLoading = false;
      mitreError = formatAuthOrGenericError(res.status, res.message);
      renderMitrePanel();
      return;
    }
    mitreLoading = false;
    mitreMatrix = res.data;
    renderMitrePanel();
  };

  const loadChains = async () => {
    const sig = abortCtrl?.signal;
    chainsLoading = true;
    chainsError = null;
    renderChainsPanel();

    const res = await deps.store.api.getCorrelationSequences(sig);
    if (sig?.aborted) return;
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      chainsLoading = false;
      chainsError = formatAuthOrGenericError(res.status, res.message);
      renderChainsPanel();
      return;
    }
    chainsLoading = false;
    sequences = res.data.sequences || [];
    renderChainsPanel();
    // Re-render technique detail count if already selected
    if (selectedTechnique) renderMitrePanel();
  };

  const loadAll = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    await Promise.all([loadAlerts(), loadMitre(), loadChains()]);
  };

  const switchSubTab = (tab: IntelligenceSubTab, focusTab = false) => {
    deps.store.setIntelligenceSubTab(tab);
    if (!root) return;
    root.querySelectorAll<HTMLButtonElement>('[data-intel-tab]').forEach((btn) => {
      const active = btn.dataset.intelTab === tab;
      btn.setAttribute('aria-selected', String(active));
      btn.setAttribute('tabindex', active ? '0' : '-1');
      if (active && focusTab) btn.focus();
    });
    root.querySelectorAll<HTMLElement>('[data-intel-panel]').forEach((panel) => {
      panel.hidden = panel.dataset.intelPanel !== tab;
    });
    if (tab === 'mitre') renderMitrePanel();
    if (tab === 'chains') renderChainsPanel();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      const activeTab = deps.store.getIntelligenceSubTab();
      const isDemo = deps.store.getState().mode === 'demo';

      root.innerHTML = `
        ${viewHeader(
          'FIG. 02',
          'Threat Detection & Intelligence',
          'Signals that <em>correlate</em>.',
          'Explainable rule detections, MITRE ATT&CK tactic coverage, and multi-stage kill-chain timelines scoped to the active tenant.',
          `
            ${isDemo ? '<button class="soc-btn-sm" type="button" data-demo-coalesce-btn>Simulate Alert + Incident</button>' : ''}
            <button class="soc-btn-sm" type="button" data-intel-refresh>Refresh</button>
          `,
        )}

        <div class="soc-tabs" role="tablist" aria-label="Threat intelligence sections">
          <button
            id="intel-tab-detections"
            class="soc-tab"
            type="button"
            role="tab"
            aria-selected="${activeTab === 'detections'}"
            aria-controls="intel-panel-detections"
            tabindex="${activeTab === 'detections' ? '0' : '-1'}"
            data-intel-tab="detections"
          >Rule Detections</button>
          <button
            id="intel-tab-mitre"
            class="soc-tab"
            type="button"
            role="tab"
            aria-selected="${activeTab === 'mitre'}"
            aria-controls="intel-panel-mitre"
            tabindex="${activeTab === 'mitre' ? '0' : '-1'}"
            data-intel-tab="mitre"
          >MITRE ATT&amp;CK Matrix</button>
          <button
            id="intel-tab-chains"
            class="soc-tab"
            type="button"
            role="tab"
            aria-selected="${activeTab === 'chains'}"
            aria-controls="intel-panel-chains"
            tabindex="${activeTab === 'chains' ? '0' : '-1'}"
            data-intel-tab="chains"
          >Correlated Kill-Chains</button>
        </div>

        <section
          id="intel-panel-detections"
          class="soc-card"
          role="tabpanel"
          aria-labelledby="intel-tab-detections"
          data-intel-panel="detections"
          ${activeTab === 'detections' ? '' : 'hidden'}
        >
          <div class="soc-card-head">
            <div>
              <h2 class="soc-card-title">Rule Detections</h2>
              <p class="soc-result-meta">
                5-minute deduplicated rule triggers across SSH, FTP, HTTP, DB &amp; Honeytokens ·
                <a class="soc-inline-link" href="#overview">View aggregated Incidents in Overview &rarr;</a>
              </p>
            </div>
            <span class="soc-result-meta" aria-live="polite" data-intel-alerts-meta></span>
          </div>

          <div class="soc-highlight-bar soc-card-soft" role="status" aria-live="polite" data-intel-live-banner hidden></div>

          <div class="soc-filters">
            <div class="soc-filter-row">
              <label class="sr-only" for="intel-filter-severity">Severity</label>
              <select id="intel-filter-severity" class="soc-select" data-intel-severity>
                <option value="ALL">All severities</option>
                ${ALERT_SEVERITIES.map((s) => `<option value="${s}" ${severityFilter === s ? 'selected' : ''}>${s}</option>`).join('')}
              </select>

              <label class="sr-only" for="intel-filter-category">Threat category</label>
              <select id="intel-filter-category" class="soc-select" data-intel-category>
                <option value="ALL">All categories</option>
                ${ALERT_CATEGORIES.map((c) => `<option value="${c}" ${categoryFilter === c ? 'selected' : ''}>${c}</option>`).join('')}
              </select>

              <label class="sr-only" for="intel-filter-status">Alert status</label>
              <select id="intel-filter-status" class="soc-select" data-intel-status>
                <option value="ALL">All statuses</option>
                ${ALERT_STATUSES.map((s) => `<option value="${s}" ${statusFilter === s ? 'selected' : ''}>${s}</option>`).join('')}
              </select>

              <label class="sr-only" for="intel-page-size">Page size</label>
              <select id="intel-page-size" class="soc-select" data-intel-pagesize>
                ${PAGE_SIZES.map((n) => `<option value="${n}" ${pageSize === n ? 'selected' : ''}>${n} / page</option>`).join('')}
              </select>
            </div>
            <div class="soc-filter-row">
              <label class="sr-only" for="intel-filter-ip">Filter by source IP</label>
              <input
                id="intel-filter-ip"
                class="soc-search"
                type="search"
                placeholder="Filter by source IP (e.g. 203.0.113.50)…"
                value="${escHtml(sourceIpFilter)}"
                data-intel-ip
              />
            </div>
          </div>

          <div data-intel-detections-body></div>
          <div class="soc-pagination" data-intel-pagination></div>
        </section>

        <section
          id="intel-panel-mitre"
          class="soc-card"
          role="tabpanel"
          aria-labelledby="intel-tab-mitre"
          data-intel-panel="mitre"
          ${activeTab === 'mitre' ? '' : 'hidden'}
        >
          <div class="soc-card-head">
            <h2 class="soc-card-title">MITRE ATT&amp;CK Matrix</h2>
            <span class="soc-fig">TACTICS</span>
          </div>
          <div class="soc-card soc-card-soft" data-intel-technique-detail hidden></div>
          <div data-intel-mitre-body></div>
        </section>

        <section
          id="intel-panel-chains"
          class="soc-card"
          role="tabpanel"
          aria-labelledby="intel-tab-chains"
          data-intel-panel="chains"
          ${activeTab === 'chains' ? '' : 'hidden'}
        >
          <div class="soc-card-head">
            <h2 class="soc-card-title">Correlated Kill-Chains</h2>
            <span class="soc-fig">7 STAGES</span>
          </div>
          <div data-intel-chains-body></div>
        </section>
      `;

      cleanupTabs = bindWaiAriaTabs(root, 'data-intel-tab', 'data-intel-panel', (id) => {
        const nextTab = id as IntelligenceSubTab;
        deps.store.setIntelligenceSubTab(nextTab);
        if (nextTab === 'mitre') renderMitrePanel();
        if (nextTab === 'chains') renderChainsPanel();
      });

      root.querySelector('[data-intel-refresh]')?.addEventListener('click', () => void loadAll());
      root.querySelector('[data-demo-coalesce-btn]')?.addEventListener('click', () => {
        deps.store.simulateDemoCoalescedPair('203.0.113.50');
        deps.announce('Simulated paired NEW_ALERT and incident.updated for 203.0.113.50.');
      });

      const resetAndLoad = () => {
        page = 1;
        void loadAlerts();
      };

      root.querySelector<HTMLSelectElement>('[data-intel-severity]')?.addEventListener('change', (e) => {
        severityFilter = (e.target as HTMLSelectElement).value;
        resetAndLoad();
      });
      root.querySelector<HTMLSelectElement>('[data-intel-category]')?.addEventListener('change', (e) => {
        categoryFilter = (e.target as HTMLSelectElement).value;
        resetAndLoad();
      });
      root.querySelector<HTMLSelectElement>('[data-intel-status]')?.addEventListener('change', (e) => {
        statusFilter = (e.target as HTMLSelectElement).value;
        resetAndLoad();
      });
      root.querySelector<HTMLSelectElement>('[data-intel-pagesize]')?.addEventListener('change', (e) => {
        pageSize = Number.parseInt((e.target as HTMLSelectElement).value, 10) || 10;
        resetAndLoad();
      });
      root.querySelector<HTMLInputElement>('[data-intel-ip]')?.addEventListener('input', (e) => {
        sourceIpFilter = (e.target as HTMLInputElement).value;
        window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(() => resetAndLoad(), 250);
      });

      unsubWs = deps.store.subscribeWs((ev) => {
        if (ev.type !== 'NEW_ALERT') return;
        liveAlertsSinceLoad += 1;
        if (alertsPage && page === 1 && severityFilter === 'ALL' && categoryFilter === 'ALL' && statusFilter === 'ALL' && !sourceIpFilter.trim()) {
          const exists = alertsPage.items.some((a) => a.alert_id === ev.data.alert_id);
          if (!exists) {
            alertsPage.items = [ev.data, ...alertsPage.items].slice(0, pageSize);
            alertsPage.total += 1;
            alertsPage.total_pages = Math.max(1, Math.ceil(alertsPage.total / pageSize));
          }
        }
        renderDetectionsPanel();
      });

      unsubReset = deps.store.subscribeTenantReset(() => {
        deps.drawer.close();
        severityFilter = 'ALL';
        categoryFilter = 'ALL';
        statusFilter = 'ALL';
        sourceIpFilter = '';
        page = 1;
        alertsPage = null;
        mitreMatrix = null;
        selectedTechnique = null;
        highlightedTechnique = null;
        sequences = [];
        liveAlertsSinceLoad = 0;

        // Reset filter DOM inputs to defaults
        const sevSel = root?.querySelector<HTMLSelectElement>('[data-intel-severity]');
        const catSel = root?.querySelector<HTMLSelectElement>('[data-intel-category]');
        const stSel = root?.querySelector<HTMLSelectElement>('[data-intel-status]');
        const ipInp = root?.querySelector<HTMLInputElement>('[data-intel-ip]');
        if (sevSel) sevSel.value = 'ALL';
        if (catSel) catSel.value = 'ALL';
        if (stSel) stSel.value = 'ALL';
        if (ipInp) ipInp.value = '';
        switchSubTab('detections');
        void loadAll();
      });

      void loadAll();
    },

    unmount() {
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      if (searchTimer) {
        window.clearTimeout(searchTimer);
        searchTimer = 0;
      }
      cleanupTabs?.();
      cleanupTabs = null;
      unsubWs?.();
      unsubWs = null;
      unsubReset?.();
      unsubReset = null;
      deps.drawer.close();
      root = null;
    },
  };
}
