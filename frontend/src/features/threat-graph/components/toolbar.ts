/**
 * Compact floating toolbar overlay inside the graph stage:
 * - Layout mode switcher (Force, Hierarchical, Radial) + LR/TB orientation toggle
 * - Shortest Path analytical sub-bar toggle & endpoint pickers
 * - Community detection toggle
 * - Live WS status indicator + Play/Pause Mock Live Stream toggle
 * - Zoom +, -, Fit, and Minimap toggles
 */

import { escHtml } from '../../../utils/dom';
import type { GraphSnapshot, ThreatGraphState } from '../hooks/graphState';
import type { LiveStreamController } from '../hooks/liveStream';
import type { LayoutMode, ShortestPathMode } from '../types/graph';

export interface ToolbarController {
  update(snap: GraphSnapshot): void;
  openPathBar(): void;
  destroy(): void;
}

export function createThreatGraphToolbar(
  toolbarEl: HTMLElement,
  pathBarEl: HTMLElement,
  state: ThreatGraphState,
  stream: LiveStreamController,
  actions: {
    onZoomIn(): void;
    onZoomOut(): void;
    onFit(): void;
  },
): ToolbarController {
  let pathBarOpen = false;
  let lastOptionsKey = '';

  toolbarEl.innerHTML = `
    <div class="tg-toolbar-cluster" role="group" aria-label="Graph layout controls">
      <button class="tg-tb-btn" type="button" data-tg-layout="force" aria-pressed="true">Force</button>
      <button class="tg-tb-btn" type="button" data-tg-layout="hierarchical" aria-pressed="false">Hierarchical</button>
      <button class="tg-tb-btn" type="button" data-tg-layout="radial" aria-pressed="false">Radial</button>
      <span class="tg-tb-sep" data-tg-dir-sep hidden></span>
      <button class="tg-tb-btn" type="button" data-tg-dir aria-label="Toggle hierarchical direction" title="Toggle left-to-right or top-to-bottom" hidden>LR</button>
    </div>

    <div class="tg-toolbar-cluster" role="group" aria-label="Graph analytics and stream">
      <button class="tg-tb-btn" type="button" data-tg-path-toggle aria-pressed="false">Shortest Path</button>
      <button class="tg-tb-btn" type="button" data-tg-communities aria-pressed="false">Communities</button>
      <span class="tg-tb-sep"></span>
      <button class="tg-tb-btn" type="button" data-tg-stream-toggle aria-pressed="false" title="Toggle simulated live telemetry stream">
        <span class="tg-stream-dot" data-tg-stream-dot aria-hidden="true"></span>
        <span data-tg-stream-label>Play Stream</span>
      </button>
      <span class="tg-tb-sep"></span>
      <button class="tg-tb-btn" type="button" data-tg-zoom="in" aria-label="Zoom in">+</button>
      <button class="tg-tb-btn" type="button" data-tg-zoom="out" aria-label="Zoom out">&minus;</button>
      <button class="tg-tb-btn" type="button" data-tg-zoom="fit">Fit</button>
      <button class="tg-tb-btn" type="button" data-tg-minimap aria-pressed="true">Map</button>
    </div>
  `;

  pathBarEl.innerHTML = `
    <span class="tg-filter-label">Path</span>
    <select class="tg-tb-select" data-tg-path-src aria-label="Shortest path source node"></select>
    <span aria-hidden="true">&rarr;</span>
    <select class="tg-tb-select" data-tg-path-dst aria-label="Shortest path target node"></select>
    <select class="tg-tb-select" data-tg-path-mode aria-label="Shortest path metric">
      <option value="hops">Fewest Hops (BFS)</option>
      <option value="risk">High-Signal (Dijkstra)</option>
    </select>
    <span data-tg-path-status></span>
    <button class="tg-tb-btn" type="button" data-tg-path-clear>Clear</button>
    <button class="tg-tb-btn" type="button" data-tg-path-close aria-label="Hide shortest path bar">&times;</button>
  `;

  const dirBtn = toolbarEl.querySelector<HTMLButtonElement>('[data-tg-dir]')!;
  const dirSep = toolbarEl.querySelector<HTMLElement>('[data-tg-dir-sep]')!;
  const pathToggle = toolbarEl.querySelector<HTMLButtonElement>('[data-tg-path-toggle]')!;
  const commBtn = toolbarEl.querySelector<HTMLButtonElement>('[data-tg-communities]')!;
  const streamBtn = toolbarEl.querySelector<HTMLButtonElement>('[data-tg-stream-toggle]')!;
  const streamDot = toolbarEl.querySelector<HTMLElement>('[data-tg-stream-dot]')!;
  const streamLabel = toolbarEl.querySelector<HTMLElement>('[data-tg-stream-label]')!;
  const minimapBtn = toolbarEl.querySelector<HTMLButtonElement>('[data-tg-minimap]')!;

  const srcSelect = pathBarEl.querySelector<HTMLSelectElement>('[data-tg-path-src]')!;
  const dstSelect = pathBarEl.querySelector<HTMLSelectElement>('[data-tg-path-dst]')!;
  const modeSelect = pathBarEl.querySelector<HTMLSelectElement>('[data-tg-path-mode]')!;
  const pathStatus = pathBarEl.querySelector<HTMLElement>('[data-tg-path-status]')!;

  toolbarEl.querySelectorAll<HTMLButtonElement>('[data-tg-layout]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.setLayoutMode((btn.dataset.tgLayout as LayoutMode) || 'force');
    });
  });

  dirBtn.addEventListener('click', () => {
    const cur = state.getSnapshot().hierarchyDirection;
    state.setHierarchyDirection(cur === 'LR' ? 'TB' : 'LR');
  });

  pathToggle.addEventListener('click', () => {
    pathBarOpen = !pathBarOpen;
    pathBarEl.hidden = !pathBarOpen;
    pathToggle.setAttribute('aria-pressed', String(pathBarOpen));
  });

  commBtn.addEventListener('click', () => state.toggleCommunities());
  streamBtn.addEventListener('click', () => stream.toggleMock());
  minimapBtn.addEventListener('click', () => state.toggleMinimap());

  toolbarEl.querySelector('[data-tg-zoom="in"]')?.addEventListener('click', actions.onZoomIn);
  toolbarEl.querySelector('[data-tg-zoom="out"]')?.addEventListener('click', actions.onZoomOut);
  toolbarEl.querySelector('[data-tg-zoom="fit"]')?.addEventListener('click', actions.onFit);

  srcSelect.addEventListener('change', () => state.setPathSource(srcSelect.value));
  dstSelect.addEventListener('change', () => state.setPathTarget(dstSelect.value));
  modeSelect.addEventListener('change', () => state.setPathMode(modeSelect.value as ShortestPathMode));

  pathBarEl.querySelector('[data-tg-path-clear]')?.addEventListener('click', () => state.clearPath());
  pathBarEl.querySelector('[data-tg-path-close]')?.addEventListener('click', () => {
    pathBarOpen = false;
    pathBarEl.hidden = true;
    pathToggle.setAttribute('aria-pressed', 'false');
  });

  const syncNodeOptions = (snap: GraphSnapshot) => {
    const sorted = [...snap.visibleGraph.nodes].sort((a, b) => a.label.localeCompare(b.label));
    const key = sorted.map((n) => n.id).join('|');
    if (key === lastOptionsKey) return;
    lastOptionsKey = key;

    const optsHtml = `<option value="">Select node…</option>${sorted
      .map((n) => `<option value="${escHtml(n.id)}">${escHtml(n.label)}</option>`)
      .join('')}`;
    srcSelect.innerHTML = optsHtml;
    dstSelect.innerHTML = optsHtml;
  };

  const update = (snap: GraphSnapshot) => {
    toolbarEl.querySelectorAll<HTMLButtonElement>('[data-tg-layout]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(btn.dataset.tgLayout === snap.layoutMode));
    });

    const isHier = snap.layoutMode === 'hierarchical';
    dirBtn.hidden = !isHier;
    dirSep.hidden = !isHier;
    dirBtn.textContent = snap.hierarchyDirection;

    commBtn.setAttribute('aria-pressed', String(snap.showCommunities));
    commBtn.classList.toggle('is-sky', snap.showCommunities);
    minimapBtn.setAttribute('aria-pressed', String(snap.showMinimap));

    const playing = snap.stream.mockPlaying;
    streamBtn.setAttribute('aria-pressed', String(playing));
    streamBtn.classList.toggle('is-yellow', playing);
    streamDot.classList.toggle('is-mock', playing);
    streamDot.classList.toggle('is-live', !playing && snap.stream.wsConnected);
    streamLabel.textContent = playing
      ? 'Pause Stream'
      : snap.stream.wsConnected
        ? 'WS Live · Mock'
        : 'Play Stream';

    syncNodeOptions(snap);

    if (snap.shortestPath) {
      if (!pathBarOpen && (snap.shortestPath.sourceId || snap.shortestPath.targetId)) {
        pathBarOpen = true;
      }
      srcSelect.value = snap.shortestPath.sourceId;
      dstSelect.value = snap.shortestPath.targetId;
      modeSelect.value = snap.shortestPath.mode;
      if (snap.shortestPath.sourceId && snap.shortestPath.targetId) {
        if (snap.shortestPath.found) {
          const hops = Math.max(0, snap.shortestPath.nodeIds.length - 1);
          pathStatus.innerHTML = `<span class="soc-badge soc-badge-critical">${hops} hop${hops === 1 ? '' : 's'} · ${snap.shortestPath.mode === 'risk' ? `cost ${snap.shortestPath.totalCost}` : 'shortest'}</span>`;
        } else {
          pathStatus.innerHTML = `<span class="soc-badge soc-badge-muted">No directed path</span>`;
        }
      } else {
        pathStatus.textContent = 'Pick target node';
      }
    } else {
      srcSelect.value = '';
      dstSelect.value = '';
      pathStatus.textContent = '';
    }

    pathBarEl.hidden = !pathBarOpen;
    pathToggle.setAttribute('aria-pressed', String(pathBarOpen));
    pathToggle.classList.toggle('is-yellow', Boolean(snap.shortestPath?.found));
  };

  return {
    update,
    openPathBar() {
      pathBarOpen = true;
      pathBarEl.hidden = false;
      pathToggle.setAttribute('aria-pressed', 'true');
    },
    destroy() {
      toolbarEl.innerHTML = '';
      pathBarEl.innerHTML = '';
    },
  };
}
