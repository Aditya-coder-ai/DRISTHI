/**
 * View 1: #overview — Overview & Kill-Chain Console
 * FIG. 01 KPI Strip, FIG. 02 Surface & Tier Bars (+ sr-only table),
 * Filterable Incident Feed + Slide-over Detail Drawer, and capped WS stream.
 */

import { redactPayload, sanitizeText } from '../../lib/bridgeCore';
import { escHtml } from '../../utils/dom';
import type { ViewHandle } from '../router';
import type { DashboardStore } from '../store';
import type {
  DashboardStats,
  Incident,
  IncidentStatus,
  LiveTelemetryItem,
} from '../types';
import {
  badge,
  emptyState,
  errorState,
  formatTimestamp,
  serviceChip,
  skeleton,
  viewHeader,
  type OverlayController,
} from '../ui';

const MAX_STREAM_ROWS = 12;
const MAX_STREAM_BUFFER = 50;
const SEVERITY_FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'SUSPICIOUS'] as const;
const STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'ALL', label: 'All statuses' },
  { value: 'open', label: 'open' },
  { value: 'investigating', label: 'investigating' },
  { value: 'resolved', label: 'resolved' },
  { value: 'false_positive', label: 'false_positive' },
];

export interface OverviewDeps {
  store: DashboardStore;
  drawer: OverlayController;
  announce: (msg: string) => void;
}

export function createOverviewView(deps: OverviewDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let searchTimer = 0;
  let unsubWs: (() => void) | null = null;
  let unsubReset: (() => void) | null = null;

  let severityFilter = 'ALL';
  let statusFilter = 'ALL';
  let searchQuery = '';

  let stats: DashboardStats | null = null;
  let allIncidents: Incident[] = [];
  let filteredIncidents: Incident[] = [];
  let triggeredPivots = 0;
  let edlCount = 0;
  let loadError = '';
  let loading = true;

  let streamPaused = false;
  let streamItems: LiveTelemetryItem[] = [];
  let streamBuffer: LiveTelemetryItem[] = [];

  const renderKpis = () => {
    const el = root?.querySelector<HTMLElement>('[data-ov-kpis]');
    if (!el) return;
    const openHighCrit = allIncidents.filter(
      (i) =>
        (i.severity === 'CRITICAL' || i.severity === 'HIGH') &&
        (i.status === 'open' || i.status === 'investigating'),
    ).length;
    deps.store.setOpenCriticalCount(openHighCrit);
    const totalEvents = stats?.total_events ?? 0;
    const noisePct = stats ? Math.round((stats.noise_filtered_ratio ?? 0) * 1000) / 10 : 0;

    el.innerHTML = `
      <div class="soc-kpi">
        <span class="soc-kpi-label">Open Crit / High</span>
        <strong class="soc-kpi-val is-accent">${openHighCrit}</strong>
        <span class="soc-kpi-meta">${allIncidents.length} total correlated</span>
      </div>
      <div class="soc-kpi">
        <span class="soc-kpi-label">Decoy Events Logged</span>
        <strong class="soc-kpi-val">${totalEvents.toLocaleString('en-US')}</strong>
        <span class="soc-kpi-meta">${noisePct}% NOISE filtered</span>
      </div>
      <div class="soc-kpi">
        <span class="soc-kpi-label">Triggered Pivots</span>
        <strong class="soc-kpi-val">${triggeredPivots}</strong>
        <span class="soc-kpi-meta">breadcrumb edges hit</span>
      </div>
      <div class="soc-kpi">
        <span class="soc-kpi-label">Active EDL Blocked</span>
        <strong class="soc-kpi-val">${edlCount}</strong>
        <span class="soc-kpi-meta">live firewall indicators</span>
      </div>
    `;
  };

  const renderTelemetryBars = () => {
    const el = root?.querySelector<HTMLElement>('[data-ov-bars]');
    if (!el) return;
    const svcOrder = ['ssh', 'ftp', 'web', 'database'];
    const svcMap = new Map<string, number>();
    for (const item of stats?.top_targeted_services || []) {
      const k = item.service.toLowerCase();
      const norm = k.includes('postgres') || k.includes('mysql') || k.includes('db') ? 'database' : k.includes('http') ? 'web' : k;
      svcMap.set(norm, (svcMap.get(norm) ?? 0) + item.count);
    }
    const svcRows = svcOrder.map((k) => ({
      label: k === 'database' ? 'Database' : k.toUpperCase(),
      count: svcMap.get(k) ?? 0,
    }));
    const svcMax = Math.max(1, ...svcRows.map((r) => r.count));

    const tiers: Array<{ key: string; cls: string; count: number }> = [
      {
        key: 'CRITICAL',
        cls: 'is-yellow',
        count: stats?.alert_tier_breakdown?.CRITICAL ?? allIncidents.filter((i) => i.severity === 'CRITICAL').length,
      },
      {
        key: 'HIGH',
        cls: '',
        count: stats?.alert_tier_breakdown?.HIGH ?? allIncidents.filter((i) => i.severity === 'HIGH').length,
      },
      {
        key: 'SUSPICIOUS',
        cls: 'is-ink',
        count: stats?.alert_tier_breakdown?.SUSPICIOUS ?? allIncidents.filter((i) => i.severity === 'SUSPICIOUS').length,
      },
      {
        key: 'NOISE',
        cls: 'is-muted',
        count: stats?.alert_tier_breakdown?.NOISE ?? stats?.severity_breakdown?.low ?? 0,
      },
    ];
    const tierMax = Math.max(1, ...tiers.map((t) => t.count));

    el.innerHTML = `
      <article class="soc-card">
        <div class="soc-card-head">
          <h2 class="soc-card-title">Decoy Surface</h2>
          <span class="soc-fig">FIG. 02A</span>
        </div>
        <div class="soc-bar-list" aria-hidden="true">
          ${svcRows
            .map(
              (r) => `
            <div class="soc-bar-row">
              <span class="soc-bar-label">${escHtml(r.label)}</span>
              <span class="soc-bar-track"><i class="soc-bar-fill" style="transform:scaleX(${(r.count / svcMax).toFixed(3)})"></i></span>
              <span class="soc-bar-val">${r.count.toLocaleString('en-US')}</span>
            </div>`,
            )
            .join('')}
        </div>
        <table class="sr-only">
          <caption>Decoy surface event distribution</caption>
          <thead><tr><th>Service</th><th>Events</th></tr></thead>
          <tbody>${svcRows.map((r) => `<tr><td>${escHtml(r.label)}</td><td>${r.count}</td></tr>`).join('')}</tbody>
        </table>
      </article>
      <article class="soc-card">
        <div class="soc-card-head">
          <h2 class="soc-card-title">Alert Tiers</h2>
          <span class="soc-fig">FIG. 02B</span>
        </div>
        <div class="soc-bar-list" aria-hidden="true">
          ${tiers
            .map(
              (t) => `
            <div class="soc-bar-row">
              <span class="soc-bar-label">${escHtml(t.key)}</span>
              <span class="soc-bar-track"><i class="soc-bar-fill ${t.cls}" style="transform:scaleX(${(t.count / tierMax).toFixed(3)})"></i></span>
              <span class="soc-bar-val">${t.count.toLocaleString('en-US')}</span>
            </div>`,
            )
            .join('')}
        </div>
        <table class="sr-only">
          <caption>Alert tier distribution</caption>
          <thead><tr><th>Tier</th><th>Count</th></tr></thead>
          <tbody>${tiers.map((t) => `<tr><td>${escHtml(t.key)}</td><td>${t.count}</td></tr>`).join('')}</tbody>
        </table>
      </article>
    `;
  };

  const renderFeed = () => {
    const listEl = root?.querySelector<HTMLElement>('[data-ov-feed]');
    const metaEl = root?.querySelector<HTMLElement>('[data-ov-result-meta]');
    if (!listEl) return;

    if (loading) {
      listEl.innerHTML = skeleton(4);
      if (metaEl) metaEl.textContent = 'Loading incidents…';
      return;
    }
    if (loadError) {
      listEl.innerHTML = errorState(loadError, 'data-ov-retry');
      listEl.querySelector('[data-ov-retry]')?.addEventListener('click', () => void loadAll());
      if (metaEl) metaEl.textContent = 'Error loading incidents.';
      return;
    }
    if (metaEl) {
      metaEl.textContent = `${filteredIncidents.length} incident${filteredIncidents.length === 1 ? '' : 's'} shown`;
    }
    if (!filteredIncidents.length) {
      listEl.innerHTML = emptyState('No incidents match the active filters.');
      return;
    }
    listEl.innerHTML = filteredIncidents
      .map(
        (inc) => `
        <button class="soc-incident-row" type="button" data-incident-id="${escHtml(inc.id)}">
          <div>${badge(inc.severity)}</div>
          <div class="soc-incident-ip mono">${escHtml(inc.attacker_ip)}</div>
          <div class="soc-incident-main">
            <span class="soc-incident-summary">${escHtml(inc.summary)}</span>
            <span class="soc-incident-chips">
              ${inc.mitre_techniques.slice(0, 4).map((m) => `<span class="soc-chip">${escHtml(m)}</span>`).join('')}
            </span>
          </div>
          <div class="soc-incident-side">
            <span class="soc-risk-bar" aria-label="Risk score ${inc.risk_score} of 100">
              <i class="soc-risk-fill ${inc.severity === 'CRITICAL' ? 'is-critical' : ''}" style="width:${Math.max(4, Math.min(100, inc.risk_score))}%"></i>
            </span>
            ${badge(inc.status)}
            <span class="soc-time">${escHtml(formatTimestamp(inc.last_seen_at))}</span>
          </div>
        </button>`,
      )
      .join('');

    listEl.querySelectorAll<HTMLButtonElement>('[data-incident-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.incidentId;
        if (id) void openIncidentDrawer(id);
      });
    });
  };

  const renderStream = () => {
    const listEl = root?.querySelector<HTMLElement>('[data-ov-stream-list]');
    const bufEl = root?.querySelector<HTMLElement>('[data-ov-stream-buffer]');
    const toggleBtn = root?.querySelector<HTMLButtonElement>('[data-ov-stream-toggle]');
    if (!listEl) return;

    if (toggleBtn) {
      toggleBtn.textContent = streamPaused ? 'Resume' : 'Pause';
      toggleBtn.classList.toggle('is-paused', streamPaused);
      toggleBtn.setAttribute('aria-pressed', String(streamPaused));
    }
    if (bufEl) {
      bufEl.hidden = streamBuffer.length === 0;
      bufEl.textContent = `${streamBuffer.length} new`;
    }
    const rows = streamItems.slice(0, MAX_STREAM_ROWS);
    if (!rows.length) {
      listEl.innerHTML = '<li class="soc-stream-item"><span class="soc-stream-time">--:--</span><span class="soc-stream-tag">WAIT</span><span class="soc-stream-msg">Awaiting telemetry frames…</span></li>';
      return;
    }
    listEl.innerHTML = rows
      .map(
        (item) => `
        <li class="soc-stream-item">
          <span class="soc-stream-time">${escHtml(formatTimestamp(item.timestamp).slice(11, 19))}</span>
          <span class="soc-stream-tag ${item.severity === 'CRITICAL' ? 'is-critical' : ''}">${escHtml(item.service)}</span>
          <span class="soc-stream-msg" title="${escHtml(sanitizeText(item.message, '', 90))}">${escHtml(sanitizeText(item.message, '', 64))}</span>
        </li>`,
      )
      .join('');
  };

  const openIncidentDrawer = async (id: string) => {
    const seed = allIncidents.find((i) => i.id === id);
    deps.drawer.open({
      kicker: `Incident ${id}`,
      title: seed ? `${seed.attacker_ip} (${seed.severity})` : id,
      bodyHtml: skeleton(3),
    });

    const res = await deps.store.api.getIncidentDetail(id, abortCtrl?.signal);
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      deps.drawer.getBody().innerHTML = errorState(res.message, 'data-drawer-retry');
      deps.drawer.getBody().querySelector('[data-drawer-retry]')?.addEventListener('click', () => void openIncidentDrawer(id));
      return;
    }

    const inc = res.data;
    const dedupMitre = [...new Set(inc.mitre_techniques)];
    const timeline = inc.timeline || [];

    const body = deps.drawer.getBody();
    body.innerHTML = `
      <div class="soc-inline-actions">
        ${badge(inc.severity)}
        ${badge(inc.status)}
        <span class="soc-chip mono">Risk ${inc.risk_score}/100</span>
        <span class="soc-chip mono">${inc.event_count} events</span>
      </div>
      <p>${escHtml(inc.summary)}</p>
      <div class="soc-card soc-card-soft">
        <div class="soc-card-head">
          <h3 class="soc-card-title">Response Actions</h3>
        </div>
        <div class="soc-form-grid">
          <div class="soc-field">
            <label for="drawer-status-select">Status</label>
            <select id="drawer-status-select" class="soc-select" data-drawer-status>
              ${(['open', 'investigating', 'resolved', 'false_positive'] as IncidentStatus[])
                .map((s) => `<option value="${s}" ${inc.status === s ? 'selected' : ''}>${s}</option>`)
                .join('')}
            </select>
          </div>
          <div class="soc-field">
            <button class="pill solid small" type="button" data-drawer-push-edl>Push IP to EDL Blocklist</button>
          </div>
        </div>
        <p class="soc-result-meta" aria-live="polite" data-drawer-feedback></p>
      </div>
      <div class="soc-field">
        <span class="soc-kpi-label">MITRE ATT&amp;CK Techniques</span>
        <div class="soc-incident-chips">
          ${dedupMitre.length ? dedupMitre.map((t) => `<span class="soc-chip">${escHtml(t)}</span>`).join('') : '<span class="soc-time">None mapped</span>'}
        </div>
      </div>
      <div class="soc-field">
        <span class="soc-kpi-label">Affected Decoy Assets</span>
        <div class="soc-incident-chips">
          ${inc.assets_touched.length ? inc.assets_touched.map((a) => `<span class="soc-chip mono">${escHtml(a)}</span>`).join('') : '<span class="soc-time">None recorded</span>'}
        </div>
      </div>
      <div class="soc-field">
        <span class="soc-kpi-label">Cross-Service Timeline</span>
        <div class="soc-timeline">
          ${
            timeline.length
              ? timeline
                  .map((ev) => {
                    const rawCmd =
                      typeof ev.activity?.command === 'string'
                        ? ev.activity.command
                        : ev.event_type;
                    const safeCmd = sanitizeText(rawCmd, ev.event_type, 120);
                    const mitreIds = (ev.mitre_techniques || [])
                      .map((m) => m.technique_id)
                      .filter(Boolean) as string[];
                    const safeMeta = redactPayload(ev.metadata || {});
                    return `
                      <div class="soc-timeline-item">
                        <div class="soc-timeline-head">
                          <div class="soc-inline-actions">
                            ${serviceChip(ev.source_service)}
                            <span class="mono soc-time">${escHtml(ev.asset_id)}</span>
                          </div>
                          <span class="soc-time">${escHtml(formatTimestamp(ev.timestamp))}</span>
                        </div>
                        <p class="soc-timeline-cmd">${escHtml(safeCmd)}</p>
                        <div class="soc-incident-chips">
                          ${mitreIds.map((m) => `<span class="soc-chip">${escHtml(m)}</span>`).join('')}
                          ${Object.keys(safeMeta as object).length ? `<span class="soc-chip">redacted meta</span>` : ''}
                        </div>
                      </div>`;
                  })
                  .join('')
              : '<p class="soc-time">No detailed timeline events returned for this incident.</p>'
          }
        </div>
      </div>
    `;

    const feedbackEl = body.querySelector<HTMLElement>('[data-drawer-feedback]');
    const statusSel = body.querySelector<HTMLSelectElement>('[data-drawer-status]');
    statusSel?.addEventListener('change', async () => {
      const prevStatus = inc.status;
      const nextStatus = statusSel.value as IncidentStatus;
      // Optimistic UI update
      inc.status = nextStatus;
      const match = allIncidents.find((i) => i.id === inc.id);
      if (match) match.status = nextStatus;
      renderKpis();
      renderFeed();
      if (feedbackEl) feedbackEl.textContent = `Updating status to ${nextStatus}…`;

      const patchRes = await deps.store.api.updateIncidentStatus(inc.id, nextStatus);
      if (!patchRes.ok) {
        // Roll back optimistic UI on PATCH failure
        inc.status = prevStatus;
        if (match) match.status = prevStatus;
        statusSel.value = prevStatus;
        renderKpis();
        renderFeed();
        if (feedbackEl) feedbackEl.textContent = `Failed to save status (${patchRes.message}). Reverted to ${prevStatus}.`;
        deps.announce(`Status update failed for ${inc.id}, reverted to ${prevStatus}.`);
        return;
      }
      if (feedbackEl) feedbackEl.textContent = `Status updated to ${nextStatus}.`;
      deps.announce(`Incident ${inc.id} updated to ${nextStatus}.`);
      await applyFilters();
    });

    const edlBtn = body.querySelector<HTMLButtonElement>('[data-drawer-push-edl]');
    edlBtn?.addEventListener('click', async () => {
      edlBtn.disabled = true;
      const resRule = await deps.store.api.createBlocklistRule({
        rule_type: 'block',
        cidr_or_ip: inc.attacker_ip,
        reason: `SOC escalation from ${inc.id}`,
      });
      edlBtn.disabled = false;
      if (!resRule.ok) {
        if (feedbackEl) feedbackEl.textContent = `EDL block failed: ${resRule.message}`;
        return;
      }
      edlCount += 1;
      renderKpis();
      if (feedbackEl) feedbackEl.textContent = `Added ${inc.attacker_ip} to EDL blocklist rules.`;
      deps.announce(`Added ${inc.attacker_ip} to EDL blocklist.`);
    });
  };

  const applyFilters = async () => {
    const res = await deps.store.api.listIncidents(
      { severity: severityFilter, status: statusFilter, search: searchQuery },
      abortCtrl?.signal,
    );
    if (!res.ok) {
      if (res.kind === 'aborted' || res.kind === 'stale') return;
      loadError = res.message;
      renderFeed();
      return;
    }
    loadError = '';
    filteredIncidents = res.data;
    renderFeed();
    deps.announce(`${filteredIncidents.length} incidents matching filters.`);
  };

  const loadAll = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;
    loading = true;
    loadError = '';
    renderFeed();

    const [statsRes, incRes, graphRes, edlRes] = await Promise.all([
      deps.store.api.getStats(sig),
      deps.store.api.listIncidents({}, sig),
      deps.store.api.getBreadcrumbGraph(sig),
      deps.store.api.getBlocklist('json', sig),
    ]);

    if (sig.aborted) return;
    loading = false;

    if (statsRes.ok) stats = statsRes.data;
    if (graphRes.ok) triggeredPivots = graphRes.data.summary.triggered_edges;
    if (edlRes.ok) edlCount = edlRes.data.count;
    if (!incRes.ok) {
      if (incRes.kind !== 'stale' && incRes.kind !== 'aborted') loadError = incRes.message;
    } else {
      allIncidents = incRes.data;
      filteredIncidents = allIncidents.filter((it) => {
        if (severityFilter !== 'ALL' && it.severity !== severityFilter) return false;
        if (statusFilter !== 'ALL' && it.status !== statusFilter) return false;
        const q = searchQuery.trim().toLowerCase();
        if (!q) return true;
        return (
          it.attacker_ip.toLowerCase().includes(q) ||
          it.summary.toLowerCase().includes(q) ||
          it.id.toLowerCase().includes(q) ||
          it.mitre_techniques.some((m) => m.toLowerCase().includes(q))
        );
      });
    }

    renderKpis();
    renderTelemetryBars();
    renderFeed();
    renderStream();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      streamItems = deps.store.getTelemetryHistory().slice(0, MAX_STREAM_ROWS);
      streamBuffer = [];
      streamPaused = false;

      root.innerHTML = `
        ${viewHeader(
          'FIG. 01',
          'Overview & Kill-Chain Console',
          'Threats that <em>surface</em>.',
          'Real-time decoy telemetry collapsed into correlated incidents, alert tiers, and live edge containment status.',
          '<button class="soc-btn-sm" type="button" data-ov-refresh>Refresh</button>',
        )}
        <section class="soc-kpi-grid" aria-label="Key SOC metrics" data-ov-kpis></section>
        <section class="soc-telemetry-grid" aria-label="Telemetry breakdowns" data-ov-bars></section>
        <section class="soc-overview-split">
          <article class="soc-card">
            <div class="soc-card-head">
              <h2 class="soc-card-title">Correlated Incident Feed</h2>
              <span class="soc-result-meta" aria-live="polite" data-ov-result-meta></span>
            </div>
            <div class="soc-filters">
              <div class="soc-filter-row">
                <div class="soc-pill-group" role="group" aria-label="Filter by severity">
                  ${SEVERITY_FILTERS.map(
                    (sev) =>
                      `<button type="button" class="soc-filter-btn" data-ov-sev="${sev}" aria-pressed="${sev === severityFilter}">${sev}</button>`,
                  ).join('')}
                </div>
                <label class="sr-only" for="ov-status-filter">Filter by status</label>
                <select id="ov-status-filter" class="soc-select" data-ov-status>
                  ${STATUS_OPTIONS.map((o) => `<option value="${o.value}" ${o.value === statusFilter ? 'selected' : ''}>${escHtml(o.label)}</option>`).join('')}
                </select>
              </div>
              <div class="soc-filter-row">
                <label class="sr-only" for="ov-search">Search attacker IP, summary, or MITRE ID</label>
                <input
                  id="ov-search"
                  class="soc-search"
                  type="search"
                  placeholder="Search attacker IP, summary, or MITRE ID (e.g. T1552)…"
                  value="${escHtml(searchQuery)}"
                  data-ov-search
                />
              </div>
            </div>
            <div class="soc-incident-list" data-ov-feed></div>
          </article>

          <aside class="soc-stream-panel" aria-label="Live WebSocket telemetry stream">
            <div class="soc-stream-head">
              <span class="soc-fig">LIVE STREAM</span>
              <button class="soc-stream-btn" type="button" data-ov-stream-toggle aria-pressed="false">Pause</button>
            </div>
            <div class="soc-stream-meta">
              <span class="soc-stream-title">Redacted WS Feed (max 12)</span>
              <span class="soc-stream-buffer" data-ov-stream-buffer hidden>0 new</span>
            </div>
            <ul class="soc-stream-list" data-ov-stream-list></ul>
          </aside>
        </section>
      `;

      root.querySelector('[data-ov-refresh]')?.addEventListener('click', () => void loadAll());

      root.querySelectorAll<HTMLButtonElement>('[data-ov-sev]').forEach((btn) => {
        btn.addEventListener('click', () => {
          severityFilter = btn.dataset.ovSev || 'ALL';
          root?.querySelectorAll<HTMLButtonElement>('[data-ov-sev]').forEach((b) => {
            b.setAttribute('aria-pressed', String(b.dataset.ovSev === severityFilter));
          });
          void applyFilters();
        });
      });

      root.querySelector<HTMLSelectElement>('[data-ov-status]')?.addEventListener('change', (e) => {
        statusFilter = (e.target as HTMLSelectElement).value;
        void applyFilters();
      });

      root.querySelector<HTMLInputElement>('[data-ov-search]')?.addEventListener('input', (e) => {
        searchQuery = (e.target as HTMLInputElement).value;
        window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(() => void applyFilters(), 220);
      });

      root.querySelector<HTMLButtonElement>('[data-ov-stream-toggle]')?.addEventListener('click', () => {
        streamPaused = !streamPaused;
        if (!streamPaused && streamBuffer.length) {
          streamItems = [...streamBuffer, ...streamItems].slice(0, MAX_STREAM_ROWS);
          streamBuffer = [];
        }
        renderStream();
      });

      unsubWs = deps.store.subscribeWs((ev) => {
        if (streamPaused) {
          streamBuffer = [ev.item, ...streamBuffer].slice(0, MAX_STREAM_BUFFER);
          renderStream();
          return;
        }
        streamItems = [ev.item, ...streamItems].slice(0, MAX_STREAM_ROWS);
        renderStream();
        if (ev.type === 'incident.created' || ev.type === 'incident.updated') {
          const idx = allIncidents.findIndex((i) => i.id === ev.data.id);
          if (idx >= 0) allIncidents[idx] = ev.data;
          else allIncidents.unshift(ev.data);
          renderKpis();
          void applyFilters();
        }
      });

      unsubReset = deps.store.subscribeTenantReset(() => {
        deps.drawer.close();
        streamItems = [];
        streamBuffer = [];
        allIncidents = [];
        filteredIncidents = [];
        stats = null;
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
      unsubWs?.();
      unsubWs = null;
      unsubReset?.();
      unsubReset = null;
      deps.drawer.close();
      root = null;
    },
  };
}
