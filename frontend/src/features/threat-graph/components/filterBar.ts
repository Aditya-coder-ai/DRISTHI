/**
 * Multi-facet non-destructive filter bar reusing DRISHTI's existing
 * .soc-search, .soc-select, and .soc-btn-sm primitives.
 */

import type { GraphSnapshot, ThreatGraphState } from '../hooks/graphState';
import {
  ALL_NODE_TYPES,
  ALL_STATUSES,
  NODE_TYPE_LABELS,
  NODE_TYPE_SHORT,
  STATUS_LABELS,
  type EntityStatus,
  type NodeType,
  type SeverityLevel,
  type TimeWindowKey,
} from '../types/graph';

export interface FilterBarController {
  update(snap: GraphSnapshot): void;
  destroy(): void;
}

export function createThreatGraphFilterBar(
  container: HTMLElement,
  state: ThreatGraphState,
): FilterBarController {
  container.className = 'tg-filter-card';
  container.innerHTML = `
    <div class="tg-filter-row">
      <input
        class="soc-search"
        type="search"
        placeholder="Search entity ID, label, MITRE tag, protocol…"
        aria-label="Search graph entities and interactions"
        data-tg-search
      />
      <select class="soc-select" aria-label="Minimum severity" data-tg-min-sev>
        <option value="low">Severity: All (Low+)</option>
        <option value="medium">Severity: Medium+</option>
        <option value="high">Severity: High+</option>
        <option value="critical">Severity: Critical Only</option>
      </select>
      <select class="soc-select" aria-label="Time window" data-tg-window>
        <option value="all">Window: All</option>
        <option value="15m">Last 15 min</option>
        <option value="1h">Last 1 hour</option>
        <option value="6h">Last 6 hours</option>
        <option value="24h">Last 24 hours</option>
        <option value="7d">Last 7 days</option>
      </select>
      <label class="tg-weight-wrap" title="Minimum aggregated edge weight">
        <span class="tg-filter-label">Min Weight</span>
        <input class="tg-range" type="range" min="1" max="20" value="1" data-tg-weight />
        <span class="tg-weight-val" data-tg-weight-val>1</span>
      </label>
      <button class="tg-switch-btn" type="button" aria-pressed="false" data-tg-hide-noise>
        <span class="tg-switch-dot" aria-hidden="true"></span>
        <span>Hide Low-Priority Noise</span>
      </button>
      <button class="tg-type-chip" type="button" aria-pressed="true" data-tg-collapse-scanners title="Collapse single-hit low-severity scanner IPs into cluster nodes">
        Group Scanners
      </button>
      <button class="soc-btn-sm" type="button" data-tg-reset>Reset</button>
    </div>

    <div class="tg-filter-row" role="group" aria-label="Filter by entity type">
      <span class="tg-filter-label">Entities</span>
      ${ALL_NODE_TYPES.map(
        (t) => `
        <button class="tg-type-chip" type="button" aria-pressed="true" data-tg-node-type="${t}">
          <span class="tg-type-chip-code">${NODE_TYPE_SHORT[t]}</span>
          <span>${NODE_TYPE_LABELS[t]}</span>
        </button>`,
      ).join('')}
      <span class="tg-tb-sep" style="margin:0 4px"></span>
      <span class="tg-filter-label">State</span>
      ${ALL_STATUSES.map(
        (s) => `
        <button class="tg-type-chip" type="button" aria-pressed="true" data-tg-status="${s}">
          <span>${STATUS_LABELS[s]}</span>
        </button>`,
      ).join('')}
    </div>
  `;

  const searchInput = container.querySelector<HTMLInputElement>('[data-tg-search]')!;
  const sevSelect = container.querySelector<HTMLSelectElement>('[data-tg-min-sev]')!;
  const winSelect = container.querySelector<HTMLSelectElement>('[data-tg-window]')!;
  const weightRange = container.querySelector<HTMLInputElement>('[data-tg-weight]')!;
  const weightVal = container.querySelector<HTMLElement>('[data-tg-weight-val]')!;
  const hideNoiseBtn = container.querySelector<HTMLButtonElement>('[data-tg-hide-noise]')!;
  const collapseBtn = container.querySelector<HTMLButtonElement>('[data-tg-collapse-scanners]')!;
  const resetBtn = container.querySelector<HTMLButtonElement>('[data-tg-reset]')!;

  searchInput.addEventListener('input', () => state.setSearch(searchInput.value));
  sevSelect.addEventListener('change', () => state.setMinSeverity(sevSelect.value as SeverityLevel));
  winSelect.addEventListener('change', () => state.setTimeWindow(winSelect.value as TimeWindowKey));
  weightRange.addEventListener('input', () => {
    const val = Number.parseInt(weightRange.value, 10) || 1;
    weightVal.textContent = String(val);
    state.setMinEdgeWeight(val);
  });
  hideNoiseBtn.addEventListener('click', () => state.toggleHideNoise());
  collapseBtn.addEventListener('click', () => state.toggleCollapseScanners());
  resetBtn.addEventListener('click', () => {
    searchInput.value = '';
    state.resetFilters();
  });

  container.querySelectorAll<HTMLButtonElement>('[data-tg-node-type]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.toggleNodeType(btn.dataset.tgNodeType as NodeType);
    });
  });

  container.querySelectorAll<HTMLButtonElement>('[data-tg-status]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.toggleStatus(btn.dataset.tgStatus as EntityStatus);
    });
  });

  const update = (snap: GraphSnapshot) => {
    const f = snap.filters;
    if (document.activeElement !== searchInput && searchInput.value !== f.search) {
      searchInput.value = f.search;
    }
    sevSelect.value = f.minSeverity;
    winSelect.value = f.timeWindow;
    weightRange.value = String(f.minEdgeWeight);
    weightVal.textContent = String(f.minEdgeWeight);
    hideNoiseBtn.setAttribute('aria-pressed', String(f.hideLowPriorityNoise));
    collapseBtn.setAttribute('aria-pressed', String(f.collapseSingleHitScanners));

    container.querySelectorAll<HTMLButtonElement>('[data-tg-node-type]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(f.nodeTypes.has(btn.dataset.tgNodeType as NodeType)));
    });
    container.querySelectorAll<HTMLButtonElement>('[data-tg-status]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(f.statuses.has(btn.dataset.tgStatus as EntityStatus)));
    });
  };

  return {
    update,
    destroy() {
      container.innerHTML = '';
    },
  };
}
