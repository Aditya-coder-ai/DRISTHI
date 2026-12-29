/**
 * Non-destructive slide-over inspector drawer displaying full entity/edge
 * attributes, MITRE ATT&CK tags, bounded sample events, and quick actions:
 * - Set as Radial Center
 * - Trace Path From Here (+ Trace Path To Here)
 * - Isolate 1-Hop Neighborhood
 */

import { badge, formatRelativeAge, formatTimestamp } from '../../../dashboard/ui';
import { copyToClipboard, escHtml } from '../../../utils/dom';
import type { GraphSnapshot, ThreatGraphState } from '../hooks/graphState';
import {
  EDGE_TYPE_LABELS,
  NODE_TYPE_LABELS,
  STATUS_LABELS,
  type GraphEdge,
  type GraphNode,
} from '../types/graph';

export interface InspectorDrawerController {
  update(snap: GraphSnapshot): void;
  destroy(): void;
}

export function createInspectorDrawer(
  drawerEl: HTMLElement,
  workspaceEl: HTMLElement,
  state: ThreatGraphState,
  onOpenPathBar: () => void,
): InspectorDrawerController {
  let renderedKey = '';

  const renderNode = (node: GraphNode, snap: GraphSnapshot) => {
    const deg = snap.degreeMap.get(node.id) || { inDegree: 0, outDegree: 0, degree: 0, weightedStrength: 0 };
    const isIsolated = snap.isolation?.centerId === node.id;
    const isRadial = snap.layoutMode === 'radial' && snap.radialCenterId === node.id;
    const commId = snap.communities.nodeCommunity.get(node.id);
    const metaEntries = Object.entries(node.attributes.metadata || {}).filter(
      ([k]) => k !== 'sampleIps' && k !== 'isNoiseCluster',
    );
    const sampleIps = Array.isArray(node.attributes.metadata?.sampleIps)
      ? (node.attributes.metadata.sampleIps as string[])
      : [];

    const connectedEdges = snap.visibleGraph.edges
      .filter((e) => e.source === node.id || e.target === node.id)
      .sort((a, b) => b.weight - a.weight)
      .slice(0, 6);

    drawerEl.innerHTML = `
      <div class="tg-inspector-head">
        <div style="min-width:0">
          <div class="soc-inline-actions" style="flex-wrap:wrap;gap:6px">
            <span class="soc-service-chip">${escHtml(NODE_TYPE_LABELS[node.type])}</span>
            ${badge(node.attributes.severity)}
            ${badge(node.attributes.status === 'compromised' ? 'critical' : node.attributes.status === 'warning' ? 'suspicious' : node.attributes.status === 'quarantined' ? 'muted' : 'low', STATUS_LABELS[node.attributes.status])}
          </div>
          <h3 class="tg-inspector-title">${escHtml(node.label)}</h3>
          <p class="soc-kpi-meta mono" style="margin-top:3px">${escHtml(node.id)}</p>
        </div>
        <button class="tg-inspector-close" type="button" aria-label="Close inspector" data-tg-close-insp>&times;</button>
      </div>

      <div class="tg-actions-grid" aria-label="Node quick actions">
        <button class="tg-action-btn ${isRadial ? 'is-primary' : ''}" type="button" data-tg-radial-center>
          <span>${isRadial ? 'Radial Center Active' : 'Set as Radial Center'}</span>
          <span aria-hidden="true">◎</span>
        </button>
        <button class="tg-action-btn" type="button" data-tg-trace-from>
          <span>Trace Path From Here</span>
          <span aria-hidden="true">&rarr;</span>
        </button>
        <button class="tg-action-btn" type="button" data-tg-trace-to>
          <span>Set as Path Target</span>
          <span aria-hidden="true">⇥</span>
        </button>
        <button class="tg-action-btn ${isIsolated ? 'is-primary' : ''}" type="button" data-tg-isolate>
          <span>${isIsolated ? 'Clear 1-Hop Isolation' : 'Isolate 1-Hop Neighborhood'}</span>
          <span aria-hidden="true">${isIsolated ? '×' : '1H'}</span>
        </button>
      </div>

      <div class="soc-field">
        <div class="soc-card-head">
          <span class="soc-kpi-label">Risk Score</span>
          <span class="mono" style="font-size:0.78rem;font-weight:600">${node.attributes.riskScore} / 100</span>
        </div>
        <div class="tg-risk-bar">
          <span class="tg-risk-fill ${node.attributes.riskScore >= 80 ? 'is-critical' : ''}" style="width:${node.attributes.riskScore}%"></span>
        </div>
      </div>

      <dl class="tg-kv-grid">
        <div class="tg-kv"><dt>Degree (In / Out)</dt><dd>${deg.degree} (${deg.inDegree} / ${deg.outDegree})</dd></div>
        <div class="tg-kv"><dt>Weighted Strength</dt><dd>${deg.weightedStrength}</dd></div>
        <div class="tg-kv"><dt>First Seen</dt><dd>${escHtml(formatRelativeAge(node.attributes.firstSeen))}</dd></div>
        <div class="tg-kv"><dt>Last Seen</dt><dd>${escHtml(formatTimestamp(node.attributes.lastSeen))}</dd></div>
        ${typeof commId === 'number' ? `<div class="tg-kv"><dt>Community</dt><dd>Cluster C${commId + 1}</dd></div>` : ''}
      </dl>

      ${
        node.attributes.mitreTags?.length
          ? `<div class="soc-field">
              <span class="soc-kpi-label">MITRE ATT&amp;CK Tags</span>
              <div class="tg-tag-list">
                ${node.attributes.mitreTags.map((t) => `<span class="soc-chip">${escHtml(t)}</span>`).join('')}
              </div>
            </div>`
          : ''
      }

      ${
        sampleIps.length
          ? `<div class="soc-field">
              <span class="soc-kpi-label">Collapsed Scanner IPs (sample)</span>
              <div class="tg-tag-list">
                ${sampleIps.map((ip) => `<span class="soc-chip">${escHtml(ip)}</span>`).join('')}
              </div>
            </div>`
          : ''
      }

      ${
        metaEntries.length
          ? `<div class="soc-field">
              <span class="soc-kpi-label">Metadata</span>
              <dl class="tg-kv-grid">
                ${metaEntries
                  .slice(0, 8)
                  .map(([k, v]) => `<div class="tg-kv"><dt>${escHtml(k)}</dt><dd>${escHtml(String(v))}</dd></div>`)
                  .join('')}
              </dl>
            </div>`
          : ''
      }

      <div class="soc-field">
        <div class="soc-card-head">
          <span class="soc-kpi-label">Connected Edges (${connectedEdges.length})</span>
          <button class="soc-btn-sm" type="button" data-tg-copy-id>Copy ID</button>
        </div>
        <div class="tg-sample-list">
          ${connectedEdges
            .map(
              (e) => `
            <button class="tg-action-btn" type="button" data-tg-pick-edge="${escHtml(e.id)}">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(e.source === node.id ? `→ ${e.target}` : `← ${e.source}`)}</span>
              <span class="mono" style="flex:none;opacity:0.75">w:${e.weight}</span>
            </button>`,
            )
            .join('')}
        </div>
      </div>
    `;

    drawerEl.querySelector('[data-tg-close-insp]')?.addEventListener('click', () => state.select(null));
    drawerEl.querySelector('[data-tg-radial-center]')?.addEventListener('click', () => {
      state.setRadialCenter(node.id, true);
    });
    drawerEl.querySelector('[data-tg-trace-from]')?.addEventListener('click', () => {
      state.setPathSource(node.id);
      onOpenPathBar();
    });
    drawerEl.querySelector('[data-tg-trace-to]')?.addEventListener('click', () => {
      state.setPathTarget(node.id);
      onOpenPathBar();
    });
    drawerEl.querySelector('[data-tg-isolate]')?.addEventListener('click', () => {
      state.isolateOneHop(node.id);
    });
    const copyBtn = drawerEl.querySelector<HTMLButtonElement>('[data-tg-copy-id]');
    copyBtn?.addEventListener('click', async () => {
      const ok = await copyToClipboard(node.id);
      copyBtn.textContent = ok ? 'Copied!' : 'Press Ctrl+C';
    });
    drawerEl.querySelectorAll<HTMLButtonElement>('[data-tg-pick-edge]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.tgPickEdge) state.select({ kind: 'edge', id: btn.dataset.tgPickEdge });
      });
    });
  };

  const renderEdge = (edge: GraphEdge) => {
    drawerEl.innerHTML = `
      <div class="tg-inspector-head">
        <div style="min-width:0">
          <div class="soc-inline-actions" style="flex-wrap:wrap;gap:6px">
            <span class="soc-service-chip">${escHtml(EDGE_TYPE_LABELS[edge.type])}</span>
            ${badge(edge.attributes.severity)}
            ${edge.attributes.isInferred ? '<span class="soc-chip">Inferred</span>' : ''}
            ${edge.attributes.isActive ? '<span class="soc-badge soc-badge-critical">Active</span>' : ''}
          </div>
          <h3 class="tg-inspector-title mono" style="font-size:0.9rem">${escHtml(edge.source)} &rarr; ${escHtml(edge.target)}</h3>
        </div>
        <button class="tg-inspector-close" type="button" aria-label="Close inspector" data-tg-close-insp>&times;</button>
      </div>

      <div class="tg-actions-grid">
        <button class="tg-action-btn" type="button" data-tg-focus-src>
          <span>Inspect Source: ${escHtml(edge.source)}</span>
          <span aria-hidden="true">&larr;</span>
        </button>
        <button class="tg-action-btn" type="button" data-tg-focus-dst>
          <span>Inspect Target: ${escHtml(edge.target)}</span>
          <span aria-hidden="true">&rarr;</span>
        </button>
      </div>

      <dl class="tg-kv-grid">
        <div class="tg-kv"><dt>Aggregated Weight</dt><dd>${edge.weight}</dd></div>
        <div class="tg-kv"><dt>Event Count</dt><dd>${edge.attributes.eventCount}</dd></div>
        <div class="tg-kv"><dt>Protocol</dt><dd>${escHtml(edge.attributes.protocol || '—')}</dd></div>
        <div class="tg-kv"><dt>MITRE Technique</dt><dd>${escHtml(edge.attributes.mitreTechnique || '—')}</dd></div>
        <div class="tg-kv"><dt>First Seen</dt><dd>${escHtml(formatRelativeAge(edge.attributes.firstSeen))}</dd></div>
        <div class="tg-kv"><dt>Last Seen</dt><dd>${escHtml(formatTimestamp(edge.attributes.lastSeen))}</dd></div>
      </dl>

      <div class="soc-field">
        <span class="soc-kpi-label">Aggregated Sample Events (${edge.attributes.sampleEvents.length} / 10 max)</span>
        <div class="tg-sample-list">
          ${edge.attributes.sampleEvents
            .map(
              (ev) => `
            <div class="tg-sample-item">
              <div class="tg-sample-meta">
                <span>${escHtml(ev.eventId)}</span>
                <span>${escHtml(formatRelativeAge(ev.timestamp))}</span>
              </div>
              <div>${escHtml(ev.summary)}</div>
              <div class="tg-sample-meta">
                ${badge(ev.severity)}
                <span>w:${ev.weight}${ev.mitreTechnique ? ` · ${escHtml(ev.mitreTechnique)}` : ''}</span>
              </div>
            </div>`,
            )
            .join('')}
        </div>
      </div>
    `;

    drawerEl.querySelector('[data-tg-close-insp]')?.addEventListener('click', () => state.select(null));
    drawerEl.querySelector('[data-tg-focus-src]')?.addEventListener('click', () => state.focusNode(edge.source));
    drawerEl.querySelector('[data-tg-focus-dst]')?.addEventListener('click', () => state.focusNode(edge.target));
  };

  const update = (snap: GraphSnapshot) => {
    const sel = snap.selection;
    if (!sel) {
      drawerEl.hidden = true;
      workspaceEl.classList.remove('has-inspector');
      renderedKey = '';
      return;
    }

    if (sel.kind === 'node') {
      const node = snap.nodeMap.get(sel.id);
      if (!node) {
        drawerEl.hidden = true;
        workspaceEl.classList.remove('has-inspector');
        renderedKey = '';
        return;
      }
      const key = `node:${node.id}:${node.attributes.lastSeen}:${node.attributes.riskScore}:${snap.isolation?.centerId || ''}:${snap.layoutMode}:${snap.radialCenterId}:${snap.visibleGraph.edges.length}`;
      drawerEl.hidden = false;
      workspaceEl.classList.add('has-inspector');
      if (key !== renderedKey) {
        renderedKey = key;
        renderNode(node, snap);
      }
      return;
    }

    const edge = snap.edgeMap.get(sel.id);
    if (!edge) {
      drawerEl.hidden = true;
      workspaceEl.classList.remove('has-inspector');
      renderedKey = '';
      return;
    }
    const key = `edge:${edge.id}:${edge.attributes.eventCount}:${edge.attributes.lastSeen}`;
    drawerEl.hidden = false;
    workspaceEl.classList.add('has-inspector');
    if (key !== renderedKey) {
      renderedKey = key;
      renderEdge(edge);
    }
  };

  return {
    update,
    destroy() {
      drawerEl.innerHTML = '';
      drawerEl.hidden = true;
      workspaceEl.classList.remove('has-inspector');
    },
  };
}
