/**
 * Public entry point for the isolated DRISHTI Threat Graph feature module.
 * Mounts cleanly into any container element without touching global routes,
 * layouts, CSS files, or duplicating network/WebSocket layers.
 */

import type { DashboardStore } from '../../dashboard/store';
import { escHtml } from '../../utils/dom';
import { createThreatGraphFilterBar } from './components/filterBar';
import { createGraphCanvas } from './components/graphCanvas';
import { createInspectorDrawer } from './components/inspectorDrawer';
import { createThreatGraphToolbar } from './components/toolbar';
import { adaptBreadcrumbGraphToEvents, adaptIncidentsToEvents } from './engine/ingest';
import { ThreatGraphState, type GraphSnapshot } from './hooks/graphState';
import { createThreatGraphLiveStream } from './hooks/liveStream';
import { buildMockThreatEvents } from './mock/mockDataset';
import { injectThreatGraphStyles } from './styles/threatGraphStyles';
import type { RawSecurityEvent } from './types/graph';

export interface ThreatGraphMountDeps {
  store: DashboardStore;
  announce?: (msg: string) => void;
}

export interface ThreatGraphHandle {
  refresh(): Promise<void>;
  unmount(): void;
}

export function mountThreatGraph(container: HTMLElement, deps: ThreatGraphMountDeps): ThreatGraphHandle {
  // Defensive guard for headless Node unit/integration environments
  if (typeof document === 'undefined' || !container || typeof container.appendChild !== 'function') {
    return {
      refresh: async () => undefined,
      unmount: () => undefined,
    };
  }

  injectThreatGraphStyles();

  const shell = document.createElement('div');
  shell.className = 'tg-shell';
  shell.innerHTML = `
    <div class="tg-metrics-row" data-tg-metrics></div>
    <div data-tg-filters></div>
    <div class="tg-workspace" data-tg-workspace>
      <div class="tg-stage">
        <div class="tg-toolbar" data-tg-toolbar></div>
        <div class="tg-path-bar" data-tg-path-bar hidden></div>
        <div class="tg-canvas-mount" data-tg-canvas-mount></div>
        <div class="tg-tooltip" data-tg-tooltip hidden></div>
        <div class="tg-empty-overlay" data-tg-empty hidden>
          <div class="tg-empty-card">
            <strong>No entities match active filters</strong>
            <span class="soc-kpi-meta">Widen severity, time window, or clear your search query.</span>
            <button class="soc-btn-sm is-primary" type="button" data-tg-empty-reset>Reset filters</button>
          </div>
        </div>
        <div class="tg-legend" aria-label="Graph visual encoding legend">
          <span class="tg-legend-item"><i class="tg-swatch is-healthy"></i>Healthy</span>
          <span class="tg-legend-item"><i class="tg-swatch is-warning"></i>Warning</span>
          <span class="tg-legend-item"><i class="tg-swatch is-high"></i>High / Active</span>
          <span class="tg-legend-item"><i class="tg-swatch is-compromised"></i>Compromised / Critical</span>
          <span class="tg-legend-item"><i class="tg-swatch is-quarantined"></i>Quarantined</span>
          <span class="tg-legend-item"><i class="tg-line-swatch"></i>Inferred</span>
        </div>
        <div class="tg-minimap-wrap" data-tg-minimap-wrap>
          <div class="tg-minimap-label">
            <span>Overview</span>
            <span>Click to pan</span>
          </div>
          <canvas class="tg-minimap-canvas" width="156" height="98" data-tg-minimap-canvas></canvas>
        </div>
      </div>
      <aside class="tg-inspector" aria-label="Graph entity and edge inspector" data-tg-inspector hidden></aside>
    </div>
    <div class="tg-community-strip" data-tg-community-strip hidden></div>
  `;
  container.innerHTML = '';
  container.appendChild(shell);

  const metricsEl = shell.querySelector<HTMLElement>('[data-tg-metrics]')!;
  const filtersEl = shell.querySelector<HTMLElement>('[data-tg-filters]')!;
  const workspaceEl = shell.querySelector<HTMLElement>('[data-tg-workspace]')!;
  const toolbarEl = shell.querySelector<HTMLElement>('[data-tg-toolbar]')!;
  const pathBarEl = shell.querySelector<HTMLElement>('[data-tg-path-bar]')!;
  const canvasMount = shell.querySelector<HTMLElement>('[data-tg-canvas-mount]')!;
  const tooltipEl = shell.querySelector<HTMLElement>('[data-tg-tooltip]')!;
  const emptyOverlay = shell.querySelector<HTMLElement>('[data-tg-empty]')!;
  const minimapWrap = shell.querySelector<HTMLElement>('[data-tg-minimap-wrap]')!;
  const minimapCanvas = shell.querySelector<HTMLCanvasElement>('[data-tg-minimap-canvas]')!;
  const inspectorEl = shell.querySelector<HTMLElement>('[data-tg-inspector]')!;
  const communityStripEl = shell.querySelector<HTMLElement>('[data-tg-community-strip]')!;

  // Start immediately with rich standalone mock dataset so zero blank frame occurs
  const graphState = new ThreatGraphState(buildMockThreatEvents(), 'DEMO · RFC 5737');
  const stream = createThreatGraphLiveStream(deps.store, graphState);

  const canvasCtrl = createGraphCanvas(canvasMount, minimapWrap, minimapCanvas, tooltipEl, {
    onSelectNode: (id) => graphState.select({ kind: 'node', id }),
    onSelectEdge: (id) => graphState.select({ kind: 'edge', id }),
    onClearSelection: () => graphState.select(null),
  });

  const toolbarCtrl = createThreatGraphToolbar(toolbarEl, pathBarEl, graphState, stream, {
    onZoomIn: () => canvasCtrl.zoomBy(1.22),
    onZoomOut: () => canvasCtrl.zoomBy(0.82),
    onFit: () => canvasCtrl.fitToView(),
  });

  const filterBarCtrl = createThreatGraphFilterBar(filtersEl, graphState);
  const inspectorCtrl = createInspectorDrawer(inspectorEl, workspaceEl, graphState, () => {
    toolbarCtrl.openPathBar();
  });

  emptyOverlay.querySelector('[data-tg-empty-reset]')?.addEventListener('click', () => {
    graphState.resetFilters();
  });

  const renderMetrics = (snap: GraphSnapshot) => {
    const st = snap.stats;
    const isoPill = snap.isolation
      ? `<button class="tg-type-chip" type="button" aria-pressed="true" data-tg-clear-iso>1-Hop: ${escHtml(snap.isolation.centerId)} &times;</button>`
      : '';
    metricsEl.innerHTML = `
      <div class="tg-metrics-group">
        <span class="soc-fig">FIG. 03A · Threat Relationship Graph</span>
        <span class="tg-metric"><strong>${st.visibleNodeCount}</strong>/${st.rawNodeCount} nodes</span>
        <span class="tg-metric"><strong>${st.visibleEdgeCount}</strong>/${st.rawEdgeCount} edges</span>
        <span class="tg-metric"><strong>${st.rawEventCount}</strong> events</span>
        <span class="tg-metric is-accent"><strong>${st.activeEdgeCount}</strong> active</span>
        ${st.compromisedCount > 0 ? `<span class="tg-metric is-alert"><strong>${st.compromisedCount}</strong> compromised</span>` : ''}
        ${st.collapsedNoiseCount > 0 ? `<span class="tg-metric"><strong>${st.collapsedNoiseCount}</strong> scanners grouped</span>` : ''}
        ${isoPill}
      </div>
      <div class="tg-metrics-group">
        <span class="soc-chip">${escHtml(snap.stream.sourceLabel)}</span>
        ${snap.stream.liveEventCount > 0 ? `<span class="tg-metric is-accent"><strong>+${snap.stream.liveEventCount}</strong> live</span>` : ''}
        <button class="soc-btn-sm" type="button" data-tg-use-mock title="Load standalone multi-stage mock dataset">Mock Dataset</button>
      </div>
    `;

    metricsEl.querySelector('[data-tg-clear-iso]')?.addEventListener('click', () => {
      graphState.clearIsolation();
    });
    metricsEl.querySelector('[data-tg-use-mock]')?.addEventListener('click', () => {
      graphState.replaceEvents(buildMockThreatEvents(), 'DEMO · Mock Dataset', true);
      deps.announce?.('Loaded standalone multi-stage mock threat dataset.');
    });

    if (snap.showCommunities && snap.communities.communities.length) {
      communityStripEl.hidden = false;
      communityStripEl.innerHTML = snap.communities.communities
        .slice(0, 8)
        .map(
          (c) =>
            `<span class="tg-comm-pill"><strong>C${c.id + 1}</strong> ${escHtml(String(c.nodeIds.length))} nodes · ${escHtml(c.highestSeverity)}</span>`,
        )
        .join('');
    } else {
      communityStripEl.hidden = true;
    }

    emptyOverlay.hidden = snap.visibleGraph.nodes.length > 0;
  };

  const unsub = graphState.subscribe((snap) => {
    renderMetrics(snap);
    filterBarCtrl.update(snap);
    toolbarCtrl.update(snap);
    canvasCtrl.update(snap);
    inspectorCtrl.update(snap);
  });

  let abortCtrl: AbortController | null = null;
  const refresh = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;

    // In DEMO mode, keep the rich standalone multi-stage mock dataset by default
    // so scanners, clusters, users, devices, credentials, and kill chains shine immediately.
    if (deps.store.getState().mode !== 'live') {
      stream.syncSourceLabel();
      return;
    }

    const [bcRes, incRes] = await Promise.all([
      deps.store.api.getBreadcrumbGraph(sig),
      deps.store.api.listIncidents({}, sig),
    ]);
    if (sig.aborted) return;

    const combined: RawSecurityEvent[] = [];
    if (bcRes.ok) combined.push(...adaptBreadcrumbGraphToEvents(bcRes.data));
    if (incRes.ok) combined.push(...adaptIncidentsToEvents(incRes.data));

    if (combined.length > 0) {
      graphState.replaceEvents(combined, `LIVE · ${deps.store.getState().hostLabel}`, true);
      deps.announce?.(`Loaded ${combined.length} live graph telemetry records.`);
    } else {
      graphState.replaceEvents(buildMockThreatEvents(), 'LIVE (empty) · Mock Fallback', true);
    }
  };

  const unsubReset = deps.store.subscribeTenantReset(() => {
    void refresh();
  });

  void refresh();

  return {
    refresh,
    unmount() {
      abortCtrl?.abort();
      unsubReset();
      unsub();
      stream.destroy();
      inspectorCtrl.destroy();
      filterBarCtrl.destroy();
      toolbarCtrl.destroy();
      canvasCtrl.destroy();
      container.innerHTML = '';
    },
  };
}
