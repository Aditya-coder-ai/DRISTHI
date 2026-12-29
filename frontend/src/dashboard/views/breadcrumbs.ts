/**
 * View 2: #breadcrumbs — Cross-Service Breadcrumb Graph
 * FIG. 03 deterministic layered SVG canvas (halftone dot-matrix grid),
 * pan/zoom/fit-to-view, accessible List-View toggle, inspector with masked
 * lure artifact preview & revoke confirm, and Create Breadcrumb Link modal.
 */

import { copyToClipboard, escHtml } from '../../utils/dom';
import { mountThreatGraph, type ThreatGraphHandle } from '../../features/threat-graph';
import { buildLureArtifactPreview } from '../constants';
import type { ViewHandle } from '../router';
import type { DashboardStore } from '../store';
import type { BreadcrumbEdge, BreadcrumbGraph, BreadcrumbNode, Honeytoken } from '../types';
import {
  badge,
  emptyState,
  errorState,
  formatTimestamp,
  normalizeServiceLabel,
  serviceChip,
  skeleton,
  validateBreadcrumbInput,
  viewHeader,
  type OverlayController,
} from '../ui';

export interface BreadcrumbsDeps {
  store: DashboardStore;
  modal: OverlayController;
  announce: (msg: string) => void;
}

const SERVICE_COLUMN: Record<string, number> = {
  SSH: 0,
  FTP: 1,
  Web: 2,
  DB: 3,
};

const NODE_W = 164;
const NODE_H = 74;
const COL_GAP = 54;
const ROW_GAP = 38;
const PAD_X = 36;
const PAD_Y = 48;

function computeLayeredLayout(nodes: BreadcrumbNode[]) {
  const cols: BreadcrumbNode[][] = [[], [], [], []];
  for (const n of nodes) {
    const svc = normalizeServiceLabel(n.service || n.asset_type);
    const colIdx = SERVICE_COLUMN[svc] ?? 2;
    cols[colIdx].push(n);
  }
  const positions = new Map<string, { x: number; y: number }>();
  const activeCols = cols.filter((c) => c.length > 0);
  const maxRows = Math.max(1, ...activeCols.map((c) => c.length));

  activeCols.forEach((col, cIdx) => {
    const x = PAD_X + cIdx * (NODE_W + COL_GAP);
    const totalHeight = col.length * NODE_H + (col.length - 1) * ROW_GAP;
    const maxHeight = maxRows * NODE_H + (maxRows - 1) * ROW_GAP;
    const startY = PAD_Y + (maxHeight - totalHeight) / 2;
    col.forEach((node, rIdx) => {
      positions.set(node.asset_id, { x, y: startY + rIdx * (NODE_H + ROW_GAP) });
    });
  });

  const width = Math.max(640, PAD_X * 2 + activeCols.length * NODE_W + Math.max(0, activeCols.length - 1) * COL_GAP);
  const height = Math.max(300, PAD_Y * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP + 40);
  return { positions, width, height };
}

export function createBreadcrumbsView(deps: BreadcrumbsDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let unsubReset: (() => void) | null = null;

  let graph: BreadcrumbGraph | null = null;
  let honeytokens: Honeytoken[] = [];
  let selectedEdgeId = '';
  let viewMode: 'threat' | 'graph' | 'list' = 'threat';
  let threatHandle: ThreatGraphHandle | null = null;
  let loadError = '';
  let loading = true;
  let confirmRevoke = false;

  let zoom = 1;
  let panX = 0;
  let panY = 0;
  let dragging = false;
  let dragStartX = 0;
  let dragStartY = 0;

  const getSelectedEdge = (): BreadcrumbEdge | null => {
    if (!graph?.edges.length) return null;
    return graph.edges.find((e) => e.id === selectedEdgeId) || graph.edges[0];
  };

  const renderGraphSvg = () => {
    const wrap = root?.querySelector<HTMLElement>('[data-bc-stage]');
    if (!wrap || !graph) return;
    const layout = computeLayeredLayout(graph.nodes);
    const activeEdge = getSelectedEdge();

    const edgePaths = graph.edges
      .map((edge, idx) => {
        const src = layout.positions.get(edge.source_asset_id);
        const dst = layout.positions.get(edge.target_asset_id);
        if (!src || !dst) return '';
        const x1 = src.x + NODE_W / 2;
        const y1 = src.y + NODE_H / 2;
        const x2 = dst.x + NODE_W / 2;
        const y2 = dst.y + NODE_H / 2;
        const mx = (x1 + x2) / 2;
        const curveOffset = (idx % 2 === 0 ? -1 : 1) * Math.max(46, Math.abs(x2 - x1) * 0.24);
        const my = (y1 + y2) / 2 + curveOffset;
        const d = `M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`;
        const labelX = mx;
        const labelY = (y1 + 2 * my + y2) / 4 - 8;
        const label = `${edge.placement_path} (${edge.trigger_count})`;
        const edgeClass =
          edge.status === 'triggered'
            ? `<path d="${d}" class="soc-graph-edge-path soc-edge-triggered-base" marker-end="url(#bc-arrow-ink)" /><path d="${d}" class="soc-graph-edge-path soc-edge-triggered-flow" />`
            : edge.status === 'active'
              ? `<path d="${d}" class="soc-graph-edge-path soc-edge-active" marker-end="url(#bc-arrow-sky)" />`
              : `<path d="${d}" class="soc-graph-edge-path soc-edge-revoked" marker-end="url(#bc-arrow-muted)" />`;

        return `
          <g
            class="soc-graph-edge ${activeEdge?.id === edge.id ? 'is-selected' : ''}"
            tabindex="0"
            role="button"
            aria-label="${escHtml(`${edge.source_asset_id} to ${edge.target_asset_id}, ${edge.placement_path}, ${edge.status}, ${edge.trigger_count} triggers`)}"
            data-bc-edge="${escHtml(edge.id)}"
          >
            <path d="${d}" fill="none" stroke="transparent" stroke-width="18" />
            ${edgeClass}
            <text x="${labelX}" y="${labelY}" text-anchor="middle" font-size="10" style="font-family:var(--font-mono);fill:var(--ink)">${escHtml(label.length > 30 ? `${label.slice(0, 29)}…` : label)}</text>
          </g>
        `;
      })
      .join('');

    const nodeBoxes = graph.nodes
      .map((node) => {
        const pos = layout.positions.get(node.asset_id);
        if (!pos) return '';
        const svc = normalizeServiceLabel(node.service || node.asset_type);
        const dotFill = node.status === 'active' ? 'var(--sky)' : 'var(--ink)';
        return `
          <g
            class="soc-graph-node"
            transform="translate(${pos.x},${pos.y})"
            tabindex="0"
            role="button"
            aria-label="${escHtml(`${node.name}, ${svc} service, ${node.environment}, status ${node.status}`)}"
            data-bc-node="${escHtml(node.asset_id)}"
          >
            <rect class="soc-node-box" width="${NODE_W}" height="${NODE_H}" rx="12" />
            <circle cx="14" cy="18" r="4" style="fill:${dotFill}" />
            <text x="24" y="22" font-size="10" font-weight="600" style="font-family:var(--font-mono);fill:var(--sky)">${escHtml(svc)}</text>
            <text x="14" y="42" font-size="12" font-weight="600" style="font-family:var(--font-display);fill:var(--ink)">${escHtml(node.name.length > 20 ? `${node.name.slice(0, 19)}…` : node.name)}</text>
            <text x="14" y="59" font-size="9.5" style="font-family:var(--font-mono);fill:var(--ink);opacity:0.65">${escHtml(node.environment)}</text>
          </g>
        `;
      })
      .join('');

    wrap.innerHTML = `
      <svg
        class="soc-graph-svg"
        viewBox="0 0 ${layout.width} ${layout.height}"
        role="img"
        aria-label="Cross-service breadcrumb lure graph"
        data-bc-svg
      >
        <defs>
          <marker id="bc-arrow-ink" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--ink)" />
          </marker>
          <marker id="bc-arrow-sky" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--sky)" />
          </marker>
          <marker id="bc-arrow-muted" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--ink);opacity:0.35" />
          </marker>
        </defs>
        <g transform="translate(${panX},${panY}) scale(${zoom})" data-bc-viewport>
          ${edgePaths}
          ${nodeBoxes}
        </g>
      </svg>
      <table class="sr-only">
        <caption>Cross-service breadcrumb links</caption>
        <thead><tr><th>Source</th><th>Target</th><th>Path</th><th>Status</th><th>Triggers</th></tr></thead>
        <tbody>
          ${graph.edges
            .map(
              (e) =>
                `<tr><td>${escHtml(e.source_asset_id)}</td><td>${escHtml(e.target_asset_id)}</td><td>${escHtml(e.placement_path)}</td><td>${escHtml(e.status)}</td><td>${e.trigger_count}</td></tr>`,
            )
            .join('')}
        </tbody>
      </table>
    `;

    const svg = wrap.querySelector<SVGSVGElement>('[data-bc-svg]');
    if (svg) {
      svg.addEventListener('pointerdown', (e) => {
        if ((e.target as Element).closest('[data-bc-edge], [data-bc-node]')) return;
        dragging = true;
        dragStartX = e.clientX - panX;
        dragStartY = e.clientY - panY;
        svg.setPointerCapture?.(e.pointerId);
      });
      svg.addEventListener('pointermove', (e) => {
        if (!dragging) return;
        panX = e.clientX - dragStartX;
        panY = e.clientY - dragStartY;
        svg.querySelector('[data-bc-viewport]')?.setAttribute('transform', `translate(${panX},${panY}) scale(${zoom})`);
      });
      svg.addEventListener('pointerup', () => { dragging = false; });
      svg.addEventListener('pointercancel', () => { dragging = false; });
    }

    wrap.querySelectorAll<SVGGElement>('[data-bc-edge]').forEach((g) => {
      const select = () => {
        selectedEdgeId = g.dataset.bcEdge || '';
        confirmRevoke = false;
        renderInspector();
        renderListTable();
        renderGraphSvg();
      };
      g.addEventListener('click', select);
      g.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          select();
        }
      });
    });

    wrap.querySelectorAll<SVGGElement>('[data-bc-node]').forEach((g) => {
      const pick = () => {
        const assetId = g.dataset.bcNode;
        const related = graph?.edges.find(
          (e) => e.source_asset_id === assetId || e.target_asset_id === assetId,
        );
        if (related) {
          selectedEdgeId = related.id;
          confirmRevoke = false;
          renderInspector();
          renderListTable();
        }
      };
      g.addEventListener('click', pick);
      g.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          pick();
        }
      });
    });
  };

  const renderListTable = () => {
    const el = root?.querySelector<HTMLElement>('[data-bc-list-wrap]');
    if (!el || !graph) return;
    const activeEdge = getSelectedEdge();
    if (!graph.edges.length) {
      el.innerHTML = emptyState('No breadcrumb links configured yet.');
      return;
    }
    el.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr>
              <th>Source &rarr; Target</th>
              <th>Placement Path</th>
              <th>Token Prefix</th>
              <th>Status</th>
              <th>Triggers</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${graph.edges
              .map(
                (edge) => `
              <tr class="${activeEdge?.id === edge.id ? 'is-selected' : ''}">
                <td class="mono">${escHtml(edge.source_asset_id)} &rarr; ${escHtml(edge.target_asset_id)}</td>
                <td class="mono">${escHtml(edge.placement_path)}</td>
                <td class="mono">${escHtml(edge.token_value_masked || 'masked_••••')}</td>
                <td>${badge(edge.status)}</td>
                <td class="mono">${edge.trigger_count}</td>
                <td>
                  <button class="soc-btn-sm" type="button" data-bc-pick-row="${escHtml(edge.id)}">Inspect</button>
                </td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
    el.querySelectorAll<HTMLButtonElement>('[data-bc-pick-row]').forEach((btn) => {
      btn.addEventListener('click', () => {
        selectedEdgeId = btn.dataset.bcPickRow || '';
        confirmRevoke = false;
        renderInspector();
        renderListTable();
        renderGraphSvg();
      });
    });
  };

  const renderInspector = () => {
    const el = root?.querySelector<HTMLElement>('[data-bc-inspector]');
    if (!el) return;
    if (loading) {
      el.innerHTML = skeleton(3);
      return;
    }
    if (loadError) {
      el.innerHTML = errorState(loadError, 'data-bc-retry');
      el.querySelector('[data-bc-retry]')?.addEventListener('click', () => void loadData());
      return;
    }
    const edge = getSelectedEdge();
    if (!edge) {
      el.innerHTML = emptyState('Select a breadcrumb edge to inspect its lure artifact.');
      return;
    }
    const preview =
      edge.artifact_preview ||
      buildLureArtifactPreview(edge.artifact_type, edge.placement_path, edge.token_value_masked || 'masked_••••', edge.target_asset_id);

    el.innerHTML = `
      <div class="soc-card-head">
        <h2 class="soc-card-title">Link Inspector</h2>
        ${badge(edge.status)}
      </div>
      <div class="soc-field">
        <span class="soc-kpi-label">Path</span>
        <div class="soc-inline-actions">
          ${serviceChip(edge.source_asset_id)}
          <span class="mono">${escHtml(edge.source_asset_id)} &rarr; ${escHtml(edge.target_asset_id)}</span>
          ${serviceChip(edge.target_asset_id)}
        </div>
      </div>
      <dl class="soc-form-grid">
        <div class="soc-field">
          <dt class="soc-kpi-label">Honeytoken Prefix</dt>
          <dd class="mono">${escHtml(edge.token_value_masked || 'masked_••••')}</dd>
        </div>
        <div class="soc-field">
          <dt class="soc-kpi-label">Trigger Count</dt>
          <dd class="mono">${edge.trigger_count}</dd>
        </div>
        <div class="soc-field">
          <dt class="soc-kpi-label">Placement Path</dt>
          <dd class="mono">${escHtml(edge.placement_path)}</dd>
        </div>
        <div class="soc-field">
          <dt class="soc-kpi-label">Last Triggered</dt>
          <dd class="mono">${escHtml(formatTimestamp(edge.last_triggered_at))}</dd>
        </div>
      </dl>
      <div class="soc-field">
        <div class="soc-card-head">
          <span class="soc-kpi-label">Lure Artifact Preview (masked)</span>
          <button class="soc-btn-sm" type="button" data-bc-copy-lure>Copy preview</button>
        </div>
        <pre class="soc-lure-pre">${escHtml(preview)}</pre>
      </div>
      <div class="soc-inline-actions">
        ${
          edge.status !== 'revoked'
            ? confirmRevoke
              ? `<span class="soc-field-err">Revoke this breadcrumb link?</span>
                 <button class="soc-btn-danger" type="button" data-bc-confirm-revoke>Confirm Revoke</button>
                 <button class="soc-btn-sm" type="button" data-bc-cancel-revoke>Cancel</button>`
              : `<button class="soc-btn-danger" type="button" data-bc-revoke>Revoke Link</button>`
            : '<span class="soc-time">Link already revoked.</span>'
        }
      </div>
    `;

    const copyBtn = el.querySelector<HTMLButtonElement>('[data-bc-copy-lure]');
    copyBtn?.addEventListener('click', async () => {
      const ok = await copyToClipboard(preview);
      copyBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
    });

    el.querySelector('[data-bc-revoke]')?.addEventListener('click', () => {
      confirmRevoke = true;
      renderInspector();
    });
    el.querySelector('[data-bc-cancel-revoke]')?.addEventListener('click', () => {
      confirmRevoke = false;
      renderInspector();
    });
    el.querySelector('[data-bc-confirm-revoke]')?.addEventListener('click', async () => {
      const res = await deps.store.api.revokeBreadcrumb(edge.id);
      confirmRevoke = false;
      if (!res.ok) {
        deps.announce(`Revoke failed: ${res.message}`);
        return;
      }
      deps.announce(`Breadcrumb ${edge.id} revoked.`);
      await loadData();
    });
  };

  const syncViewMode = () => {
    const threatPanel = root?.querySelector<HTMLElement>('[data-bc-threat-panel]');
    const bcGrid = root?.querySelector<HTMLElement>('[data-bc-grid]');
    const graphPanel = root?.querySelector<HTMLElement>('[data-bc-graph-panel]');
    const listPanel = root?.querySelector<HTMLElement>('[data-bc-list-panel]');
    const threatBtn = root?.querySelector<HTMLButtonElement>('[data-bc-mode="threat"]');
    const graphBtn = root?.querySelector<HTMLButtonElement>('[data-bc-mode="graph"]');
    const listBtn = root?.querySelector<HTMLButtonElement>('[data-bc-mode="list"]');

    const isThreat = viewMode === 'threat';
    if (threatPanel) threatPanel.hidden = !isThreat;
    if (bcGrid) bcGrid.hidden = isThreat;
    if (graphPanel) graphPanel.hidden = viewMode !== 'graph';
    if (listPanel) listPanel.hidden = viewMode !== 'list';

    threatBtn?.setAttribute('aria-pressed', String(isThreat));
    graphBtn?.setAttribute('aria-pressed', String(viewMode === 'graph'));
    listBtn?.setAttribute('aria-pressed', String(viewMode === 'list'));

    if (isThreat) {
      const threatMount = root?.querySelector<HTMLElement>('[data-bc-threat-mount]');
      if (threatMount && !threatHandle) {
        threatHandle = mountThreatGraph(threatMount, { store: deps.store, announce: deps.announce });
      }
    }
  };

  const openCreateModal = () => {
    const nodes = graph?.nodes || [];
    const tokens = honeytokens.filter((h) => h.status !== 'revoked');
    deps.modal.open({
      kicker: 'Cross-Service Lure',
      title: 'Create Breadcrumb Link',
      bodyHtml: `
        <form class="m-form" novalidate data-bc-form>
          <div class="m-row-2">
            <div class="m-field">
              <label for="bc-source">Source asset (where bait lives)</label>
              <select class="m-select" id="bc-source">
                ${nodes.map((n) => `<option value="${escHtml(n.asset_id)}">${escHtml(n.asset_id)} — ${escHtml(n.name)}</option>`).join('')}
              </select>
              <p class="m-err" role="alert" data-bc-err="source_asset_id"></p>
            </div>
            <div class="m-field">
              <label for="bc-target">Target asset (where bait works)</label>
              <select class="m-select" id="bc-target">
                ${nodes.map((n, i) => `<option value="${escHtml(n.asset_id)}" ${i === Math.min(1, nodes.length - 1) ? 'selected' : ''}>${escHtml(n.asset_id)} — ${escHtml(n.name)}</option>`).join('')}
              </select>
              <p class="m-err" role="alert" data-bc-err="target_asset_id"></p>
            </div>
          </div>
          <div class="m-field">
            <label for="bc-token">Honeytoken</label>
            <select class="m-select" id="bc-token">
              ${tokens.length ? tokens.map((t) => `<option value="${escHtml(t.token_id)}">${escHtml(t.name)} (${escHtml(t.token_value_masked)})</option>`).join('') : '<option value="">No active tokens — generate one below</option>'}
            </select>
            <p class="m-err" role="alert" data-bc-err="honeytoken_id"></p>
          </div>
          <div class="m-field">
            <label for="bc-path">Placement path (absolute)</label>
            <input class="m-input mono" id="bc-path" type="text" placeholder="/home/admin/.env" value="/home/admin/.env" />
            <p class="m-err" role="alert" data-bc-err="placement_path"></p>
          </div>
          <p class="m-err" role="alert" data-bc-err="form"></p>
          <div class="m-actions">
            <button class="pill solid small" type="submit" data-bc-submit>Create Link</button>
            <button class="pill ghost-dark small" type="button" data-bc-cancel>Cancel</button>
          </div>
        </form>
      `,
      onMount(body) {
        const form = body.querySelector<HTMLFormElement>('[data-bc-form]')!;
        const srcEl = body.querySelector<HTMLSelectElement>('#bc-source')!;
        const dstEl = body.querySelector<HTMLSelectElement>('#bc-target')!;
        const tokEl = body.querySelector<HTMLSelectElement>('#bc-token')!;
        const pathEl = body.querySelector<HTMLInputElement>('#bc-path')!;
        const submitBtn = body.querySelector<HTMLButtonElement>('[data-bc-submit]')!;

        const showErrors = (errs: Record<string, string>) => {
          ['source_asset_id', 'target_asset_id', 'honeytoken_id', 'placement_path', 'form'].forEach((k) => {
            const node = body.querySelector(`[data-bc-err="${k}"]`);
            if (node) node.textContent = errs[k] || '';
          });
          submitBtn.disabled = Object.keys(errs).filter((k) => k !== 'form').length > 0;
        };

        const validate = () => {
          const errs = validateBreadcrumbInput({
            sourceAssetId: srcEl.value,
            targetAssetId: dstEl.value,
            honeytokenId: tokEl.value,
            placementPath: pathEl.value,
          });
          showErrors(errs);
          return errs;
        };

        [srcEl, dstEl, tokEl, pathEl].forEach((el) => {
          el.addEventListener('input', validate);
          el.addEventListener('change', validate);
        });
        body.querySelector('[data-bc-cancel]')?.addEventListener('click', () => deps.modal.close());
        validate();

        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const errs = validate();
          if (Object.keys(errs).length) return;
          submitBtn.disabled = true;
          const res = await deps.store.api.createBreadcrumb({
            source_asset_id: srcEl.value,
            target_asset_id: dstEl.value,
            honeytoken_id: tokEl.value,
            placement_path: pathEl.value.trim(),
            artifact_format: pathEl.value.includes('db_backup') ? 'db_backup_conf' : 'env_file',
          });
          if (!res.ok) {
            submitBtn.disabled = false;
            showErrors({ ...(res.fieldErrors || {}), form: res.message });
            return;
          }
          selectedEdgeId = res.data.id;
          deps.modal.close();
          deps.announce(`Created breadcrumb link ${res.data.source_asset_id} to ${res.data.target_asset_id}.`);
          await loadData();
        });
      },
    });
  };

  const loadData = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;
    loading = true;
    loadError = '';
    renderInspector();

    const [gRes, htRes] = await Promise.all([
      deps.store.api.getBreadcrumbGraph(sig),
      deps.store.api.listHoneytokens(sig),
    ]);
    if (sig.aborted) return;
    loading = false;
    if (!gRes.ok) {
      if (gRes.kind !== 'stale' && gRes.kind !== 'aborted') loadError = gRes.message;
      renderInspector();
      return;
    }
    graph = gRes.data;
    if (htRes.ok) honeytokens = htRes.data;
    if (!selectedEdgeId && graph.edges.length) selectedEdgeId = graph.edges[0].id;
    renderGraphSvg();
    renderListTable();
    renderInspector();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      root.innerHTML = `
        ${viewHeader(
          'FIG. 03',
          'Lateral Movement Traps',
          'Cross-service <em>breadcrumbs</em>.',
          'Directed graph linking decoy services via planted honeytoken artifacts. Active links pulse when traversed.',
          `
            <div class="soc-pill-group" role="group" aria-label="Graph display mode">
              <button class="soc-filter-btn" type="button" data-bc-mode="threat" aria-pressed="true">Threat Graph</button>
              <button class="soc-filter-btn" type="button" data-bc-mode="graph" aria-pressed="false">Breadcrumb Links</button>
              <button class="soc-filter-btn" type="button" data-bc-mode="list" aria-pressed="false">List View</button>
            </div>
            <button class="pill solid small" type="button" data-bc-create>+ Create Link</button>
          `,
        )}
        <section data-bc-threat-panel>
          <div data-bc-threat-mount></div>
        </section>
        <section class="soc-graph-grid" data-bc-grid hidden>
          <div class="soc-card">
            <div data-bc-graph-panel>
              <div class="soc-graph-toolbar" style="margin-bottom:10px">
                <span class="soc-fig">FIG. 03 · Halftone Matrix</span>
                <div class="soc-inline-actions">
                  <button class="soc-btn-sm" type="button" data-bc-zoom="in" aria-label="Zoom in">+</button>
                  <button class="soc-btn-sm" type="button" data-bc-zoom="out" aria-label="Zoom out">&minus;</button>
                  <button class="soc-btn-sm" type="button" data-bc-zoom="fit">Fit to view</button>
                </div>
              </div>
              <div class="soc-graph-canvas-wrap" data-bc-stage></div>
            </div>
            <div data-bc-list-panel hidden>
              <div data-bc-list-wrap></div>
            </div>
          </div>
          <aside class="soc-card" aria-label="Breadcrumb link inspector" data-bc-inspector></aside>
        </section>
      `;

      root.querySelector('[data-bc-create]')?.addEventListener('click', openCreateModal);
      root.querySelectorAll<HTMLButtonElement>('[data-bc-mode]').forEach((btn) => {
        btn.addEventListener('click', () => {
          viewMode = (btn.dataset.bcMode as 'threat' | 'graph' | 'list') || 'threat';
          syncViewMode();
        });
      });
      root.querySelectorAll<HTMLButtonElement>('[data-bc-zoom]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const action = btn.dataset.bcZoom;
          if (action === 'in') zoom = Math.min(2.2, zoom + 0.2);
          else if (action === 'out') zoom = Math.max(0.6, zoom - 0.2);
          else { zoom = 1; panX = 0; panY = 0; }
          root?.querySelector('[data-bc-viewport]')?.setAttribute('transform', `translate(${panX},${panY}) scale(${zoom})`);
        });
      });

      syncViewMode();
      unsubReset = deps.store.subscribeTenantReset(() => {
        deps.modal.close();
        selectedEdgeId = '';
        void loadData();
      });
      void loadData();
    },

    unmount() {
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      threatHandle?.unmount();
      threatHandle = null;
      unsubReset?.();
      unsubReset = null;
      deps.modal.close();
      root = null;
    },
  };
}
