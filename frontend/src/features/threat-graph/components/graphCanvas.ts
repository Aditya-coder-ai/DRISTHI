/**
 * Stage 3: HiDPI HTML5 Canvas 2D renderer with smooth layout interpolation,
 * pre-attentive DRISHTI palette encoding (zero raw color literals), animated
 * edge particles, pan/zoom/node-drag, hover tooltips, and collapsible minimap.
 */

import { escHtml, prefersReducedMotion } from '../../../utils/dom';
import { computeNodeRadius } from '../engine/analytics';
import { computeLayout } from '../engine/layouts';
import { PULSE_DURATION_MS, type GraphSnapshot } from '../hooks/graphState';
import {
  EDGE_TYPE_LABELS,
  NODE_TYPE_LABELS,
  STATUS_LABELS,
  type GraphEdge,
  type GraphNode,
  type NodeType,
  type Point2D,
} from '../types/graph';

interface ThemePalette {
  cloud: string;
  ink: string;
  sky: string;
  yellow: string;
  fontDisplay: string;
  fontMono: string;
}

function readThemePalette(): ThemePalette {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return {
      cloud: 'Canvas',
      ink: 'CanvasText',
      sky: 'Highlight',
      yellow: 'Mark',
      fontDisplay: 'Inter, system-ui, sans-serif',
      fontMono: 'JetBrains Mono, ui-monospace, monospace',
    };
  }
  const cs = window.getComputedStyle(document.documentElement);
  const pick = (prop: string, fallback: string) => cs.getPropertyValue(prop).trim() || fallback;
  return {
    cloud: pick('--cloud', 'Canvas'),
    ink: pick('--ink', 'CanvasText'),
    sky: pick('--sky', 'Highlight'),
    yellow: pick('--yellow', 'Mark'),
    fontDisplay: pick('--font-display', 'Inter, system-ui, sans-serif'),
    fontMono: pick('--font-mono', 'JetBrains Mono, ui-monospace, monospace'),
  };
}

interface EdgeGeometry {
  sx: number;
  sy: number;
  cx: number;
  cy: number;
  ex: number;
  ey: number;
  tx: number;
  ty: number;
  angle: number;
}

function quadPoint(sx: number, sy: number, cx: number, cy: number, ex: number, ey: number, t: number): Point2D {
  const mt = 1 - t;
  return {
    x: mt * mt * sx + 2 * mt * t * cx + t * t * ex,
    y: mt * mt * sy + 2 * mt * t * cy + t * t * ey,
  };
}

function distToQuad(px: number, py: number, g: EdgeGeometry): number {
  let minD = Infinity;
  for (let i = 0; i <= 14; i++) {
    const pt = quadPoint(g.sx, g.sy, g.cx, g.cy, g.ex, g.ey, i / 14);
    const dx = px - pt.x;
    const dy = py - pt.y;
    const d = dx * dx + dy * dy;
    if (d < minD) minD = d;
  }
  return Math.sqrt(minD);
}

function truncateLabel(text: string, maxLen = 18): string {
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

function drawEntityGlyph(
  ctx: CanvasRenderingContext2D,
  type: NodeType,
  x: number,
  y: number,
  size: number,
  stroke: string,
): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.strokeStyle = stroke;
  ctx.fillStyle = stroke;
  ctx.lineWidth = 1.6;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  const s = size;

  switch (type) {
    case 'attacker_ip': {
      // Crosshair target
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.52, 0, Math.PI * 2);
      ctx.moveTo(-s * 0.85, 0);
      ctx.lineTo(-s * 0.3, 0);
      ctx.moveTo(s * 0.3, 0);
      ctx.lineTo(s * 0.85, 0);
      ctx.moveTo(0, -s * 0.85);
      ctx.lineTo(0, -s * 0.3);
      ctx.moveTo(0, s * 0.3);
      ctx.lineTo(0, s * 0.85);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.16, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'honeypot_service': {
      // Hexagon shield
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (Math.PI / 3) * i - Math.PI / 2;
        const px = Math.cos(a) * s * 0.78;
        const py = Math.sin(a) * s * 0.78;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, s * 0.22, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'honeytoken': {
      // Diamond canary
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.82);
      ctx.lineTo(s * 0.72, 0);
      ctx.lineTo(0, s * 0.82);
      ctx.lineTo(-s * 0.72, 0);
      ctx.closePath();
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.3);
      ctx.lineTo(s * 0.28, 0);
      ctx.lineTo(0, s * 0.3);
      ctx.lineTo(-s * 0.28, 0);
      ctx.closePath();
      ctx.fill();
      break;
    }
    case 'credential': {
      // Key silhouette
      ctx.beginPath();
      ctx.arc(-s * 0.36, 0, s * 0.34, 0, Math.PI * 2);
      ctx.moveTo(-s * 0.02, 0);
      ctx.lineTo(s * 0.76, 0);
      ctx.moveTo(s * 0.42, 0);
      ctx.lineTo(s * 0.42, s * 0.3);
      ctx.moveTo(s * 0.7, 0);
      ctx.lineTo(s * 0.7, s * 0.26);
      ctx.stroke();
      break;
    }
    case 'server': {
      // Stacked rack units
      ctx.beginPath();
      ctx.rect(-s * 0.68, -s * 0.62, s * 1.36, s * 0.5);
      ctx.rect(-s * 0.68, s * 0.12, s * 1.36, s * 0.5);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(-s * 0.38, -s * 0.37, s * 0.1, 0, Math.PI * 2);
      ctx.arc(-s * 0.38, s * 0.37, s * 0.1, 0, Math.PI * 2);
      ctx.fill();
      break;
    }
    case 'user': {
      // Avatar head & shoulders
      ctx.beginPath();
      ctx.arc(0, -s * 0.34, s * 0.32, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, s * 0.72, s * 0.62, Math.PI * 1.15, Math.PI * 1.85);
      ctx.stroke();
      break;
    }
    case 'device': {
      // Monitor / terminal frame
      ctx.beginPath();
      ctx.rect(-s * 0.72, -s * 0.56, s * 1.44, s * 0.92);
      ctx.moveTo(-s * 0.36, s * 0.64);
      ctx.lineTo(s * 0.36, s * 0.64);
      ctx.moveTo(0, s * 0.36);
      ctx.lineTo(0, s * 0.64);
      ctx.stroke();
      break;
    }
  }
  ctx.restore();
}

export interface GraphCanvasCallbacks {
  onSelectNode(nodeId: string): void;
  onSelectEdge(edgeId: string): void;
  onClearSelection(): void;
}

export interface GraphCanvasController {
  update(snap: GraphSnapshot): void;
  zoomBy(factor: number): void;
  fitToView(): void;
  destroy(): void;
}

export function createGraphCanvas(
  mountEl: HTMLElement,
  minimapWrap: HTMLElement,
  minimapCanvas: HTMLCanvasElement,
  tooltipEl: HTMLElement,
  callbacks: GraphCanvasCallbacks,
): GraphCanvasController {
  const canvas = document.createElement('canvas');
  canvas.className = 'tg-canvas';
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', 'Interactive DRISHTI Threat Relationship Graph');
  mountEl.appendChild(canvas);

  const ctx = canvas.getContext('2d');
  const mmCtx = minimapCanvas.getContext('2d');
  const palette = readThemePalette();
  const reducedMotion = prefersReducedMotion();

  let snap: GraphSnapshot | null = null;
  let lastLayoutVersion = -1;
  let lastFitVersion = -1;
  let lastFocusSeq = -1;

  // World-space positions with smooth animation interpolation
  const currentPos = new Map<string, Point2D>();
  const targetPos = new Map<string, Point2D>();
  const startPos = new Map<string, Point2D>();
  const pinnedIds = new Set<string>();
  let animStartMs = 0;
  let animDurationMs = 460;

  // Camera state
  let width = 800;
  let height = 620;
  let dpr = 1;
  let camX = 0;
  let camY = 0;
  let camZoom = 1;
  let camGoal: { x: number; y: number; zoom: number } | null = null;

  // Interaction state
  let hoveredNodeId = '';
  let hoveredEdgeId = '';
  let dragMode: 'none' | 'pan' | 'node' = 'none';
  let dragNodeId = '';
  let dragMoved = false;
  let pointerDownX = 0;
  let pointerDownY = 0;
  let panStartX = 0;
  let panStartY = 0;

  let rafId = 0;
  let disposed = false;

  const resize = () => {
    const rect = mountEl.getBoundingClientRect();
    width = Math.max(320, Math.round(rect.width || 800));
    height = Math.max(420, Math.round(rect.height || 620));
    dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
  };

  let resizeObserver: ResizeObserver | null = null;
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(() => {
      resize();
    });
    resizeObserver.observe(mountEl);
  }
  resize();

  const screenToWorld = (sx: number, sy: number): Point2D => ({
    x: (sx - width / 2) / camZoom + camX,
    y: (sy - height / 2) / camZoom + camY,
  });

  const getBounds = (posMap: Map<string, Point2D>, nodes: readonly GraphNode[]) => {
    if (!nodes.length) return { minX: -200, maxX: 200, minY: -150, maxY: 150 };
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of nodes) {
      const p = posMap.get(n.id);
      if (!p) continue;
      if (p.x < minX) minX = p.x;
      if (p.x > maxX) maxX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.y > maxY) maxY = p.y;
    }
    if (!Number.isFinite(minX)) return { minX: -200, maxX: 200, minY: -150, maxY: 150 };
    return { minX: minX - 75, maxX: maxX + 75, minY: minY - 75, maxY: maxY + 85 };
  };

  const fitToView = (useTarget = true) => {
    if (!snap || !snap.visibleGraph.nodes.length) {
      camGoal = { x: 0, y: 0, zoom: 1 };
      return;
    }
    const map = useTarget && targetPos.size ? targetPos : currentPos;
    const b = getBounds(map, snap.visibleGraph.nodes);
    const spanW = Math.max(180, b.maxX - b.minX);
    const spanH = Math.max(160, b.maxY - b.minY);
    const padW = Math.max(160, width - 84);
    const padH = Math.max(160, height - 150);
    const goalZoom = Math.max(0.32, Math.min(1.55, Math.min(padW / spanW, padH / spanH)));
    const goalX = (b.minX + b.maxX) / 2;
    const goalY = (b.minY + b.maxY) / 2 - 12 / goalZoom;

    if (reducedMotion || lastFitVersion === -1) {
      camX = goalX;
      camY = goalY;
      camZoom = goalZoom;
      camGoal = null;
    } else {
      camGoal = { x: goalX, y: goalY, zoom: goalZoom };
    }
  };

  const zoomBy = (factor: number) => {
    camGoal = null;
    camZoom = Math.max(0.28, Math.min(2.8, camZoom * factor));
  };

  const computeEdgeGeometryMap = (s: GraphSnapshot): Map<string, EdgeGeometry> => {
    const out = new Map<string, EdgeGeometry>();
    const pairCounts = new Map<string, number>();
    const pairIndex = new Map<string, number>();

    for (const e of s.visibleGraph.edges) {
      const key = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
      pairCounts.set(key, (pairCounts.get(key) || 0) + 1);
    }

    for (const e of s.visibleGraph.edges) {
      const p1 = currentPos.get(e.source);
      const p2 = currentPos.get(e.target);
      const n1 = s.nodeMap.get(e.source);
      const n2 = s.nodeMap.get(e.target);
      if (!p1 || !p2 || !n1 || !n2) continue;

      const r1 = computeNodeRadius(n1, s.degreeMap.get(n1.id)?.degree || 0, s.maxDegree);
      const r2 = computeNodeRadius(n2, s.degreeMap.get(n2.id)?.degree || 0, s.maxDegree);

      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const dist = Math.hypot(dx, dy) || 1;
      const nx = -dy / dist;
      const ny = dx / dist;

      const key = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
      const count = pairCounts.get(key) || 1;
      const idx = pairIndex.get(key) || 0;
      pairIndex.set(key, idx + 1);

      const curveSpread = count > 1 ? (idx - (count - 1) / 2) * 44 : 18 * (e.source < e.target ? 1 : -1);
      const cx = (p1.x + p2.x) / 2 + nx * curveSpread;
      const cy = (p1.y + p2.y) / 2 + ny * curveSpread;

      const startDirX = cx - p1.x;
      const startDirY = cy - p1.y;
      const sd = Math.hypot(startDirX, startDirY) || 1;
      const sx = p1.x + (startDirX / sd) * (r1 + 2);
      const sy = p1.y + (startDirY / sd) * (r1 + 2);

      const endDirX = p2.x - cx;
      const endDirY = p2.y - cy;
      const ed = Math.hypot(endDirX, endDirY) || 1;
      const ex = p2.x - (endDirX / ed) * (r2 + 6);
      const ey = p2.y - (endDirY / ed) * (r2 + 6);

      const angle = Math.atan2(endDirY, endDirX);
      out.set(e.id, { sx, sy, cx, cy, ex, ey, tx: p2.x, ty: p2.y, angle });
    }
    return out;
  };

  const hitTestNode = (wx: number, wy: number): GraphNode | null => {
    if (!snap) return null;
    for (let i = snap.visibleGraph.nodes.length - 1; i >= 0; i--) {
      const node = snap.visibleGraph.nodes[i];
      const p = currentPos.get(node.id);
      if (!p) continue;
      const r = computeNodeRadius(node, snap.degreeMap.get(node.id)?.degree || 0, snap.maxDegree) + 6;
      if (Math.hypot(wx - p.x, wy - p.y) <= r) return node;
    }
    return null;
  };

  const hitTestEdge = (wx: number, wy: number): GraphEdge | null => {
    if (!snap) return null;
    const geoms = computeEdgeGeometryMap(snap);
    const tol = 9 / Math.max(0.4, camZoom);
    let best: GraphEdge | null = null;
    let bestDist = tol;
    for (const e of snap.visibleGraph.edges) {
      const g = geoms.get(e.id);
      if (!g) continue;
      const d = distToQuad(wx, wy, g);
      if (d < bestDist) {
        bestDist = d;
        best = e;
      }
    }
    return best;
  };

  const hideTooltip = () => {
    tooltipEl.hidden = true;
  };

  const showTooltip = (sx: number, sy: number, html: string) => {
    tooltipEl.innerHTML = html;
    tooltipEl.hidden = false;
    const left = Math.min(width - 252, Math.max(12, sx + 14));
    const top = Math.min(height - 86, Math.max(58, sy + 14));
    tooltipEl.style.left = `${left}px`;
    tooltipEl.style.top = `${top}px`;
  };

  // Pointer interactions
  const onPointerDown = (e: PointerEvent) => {
    if (!snap) return;
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const w = screenToWorld(sx, sy);

    pointerDownX = sx;
    pointerDownY = sy;
    dragMoved = false;
    camGoal = null;

    const hitNode = hitTestNode(w.x, w.y);
    if (hitNode) {
      dragMode = 'node';
      dragNodeId = hitNode.id;
      pinnedIds.add(hitNode.id);
      canvas.classList.add('is-dragging');
    } else {
      dragMode = 'pan';
      panStartX = camX;
      panStartY = camY;
      canvas.classList.add('is-dragging');
    }
    canvas.setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e: PointerEvent) => {
    if (!snap) return;
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const w = screenToWorld(sx, sy);

    if (dragMode === 'node' && dragNodeId) {
      if (Math.hypot(sx - pointerDownX, sy - pointerDownY) > 3) dragMoved = true;
      currentPos.set(dragNodeId, { x: w.x, y: w.y });
      targetPos.set(dragNodeId, { x: w.x, y: w.y });
      startPos.set(dragNodeId, { x: w.x, y: w.y });
      hideTooltip();
      return;
    }

    if (dragMode === 'pan') {
      const dx = sx - pointerDownX;
      const dy = sy - pointerDownY;
      if (Math.hypot(dx, dy) > 3) dragMoved = true;
      camX = panStartX - dx / camZoom;
      camY = panStartY - dy / camZoom;
      hideTooltip();
      return;
    }

    const node = hitTestNode(w.x, w.y);
    if (node) {
      hoveredNodeId = node.id;
      hoveredEdgeId = '';
      canvas.classList.add('is-pointer');
      const deg = snap.degreeMap.get(node.id)?.degree || 0;
      showTooltip(
        sx,
        sy,
        `<strong>${escHtml(node.label)}</strong><span class="tg-tooltip-sub">${escHtml(NODE_TYPE_LABELS[node.type])} · ${escHtml(STATUS_LABELS[node.attributes.status])} · Risk ${node.attributes.riskScore} · Deg ${deg}</span>`,
      );
      return;
    }
    const edge = hitTestEdge(w.x, w.y);
    if (edge) {
      hoveredNodeId = '';
      hoveredEdgeId = edge.id;
      canvas.classList.add('is-pointer');
      showTooltip(
        sx,
        sy,
        `<strong>${escHtml(EDGE_TYPE_LABELS[edge.type])}</strong><span class="tg-tooltip-sub">${escHtml(edge.source)} &rarr; ${escHtml(edge.target)} · Weight ${edge.weight} · Events ${edge.attributes.eventCount}</span>`,
      );
      return;
    }

    hoveredNodeId = '';
    hoveredEdgeId = '';
    canvas.classList.remove('is-pointer');
    hideTooltip();
  };

  const onPointerUp = (e: PointerEvent) => {
    const wasDrag = dragMoved;
    const prevMode = dragMode;
    const prevNode = dragNodeId;
    dragMode = 'none';
    dragNodeId = '';
    canvas.classList.remove('is-dragging');
    canvas.releasePointerCapture?.(e.pointerId);

    if (!wasDrag && snap) {
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      const w = screenToWorld(sx, sy);
      if (prevMode === 'node' && prevNode) {
        callbacks.onSelectNode(prevNode);
      } else {
        const edge = hitTestEdge(w.x, w.y);
        if (edge) callbacks.onSelectEdge(edge.id);
        else callbacks.onClearSelection();
      }
    }
  };

  const onPointerLeave = () => {
    if (dragMode === 'none') {
      hoveredNodeId = '';
      hoveredEdgeId = '';
      hideTooltip();
    }
  };

  const onWheel = (e: WheelEvent) => {
    e.preventDefault();
    camGoal = null;
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const before = screenToWorld(sx, sy);
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    camZoom = Math.max(0.28, Math.min(2.8, camZoom * factor));
    const after = screenToWorld(sx, sy);
    camX += before.x - after.x;
    camY += before.y - after.y;
  };

  // Minimap click-to-jump
  const onMinimapClick = (e: MouseEvent) => {
    if (!snap || !snap.visibleGraph.nodes.length) return;
    const rect = minimapCanvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const b = getBounds(currentPos, snap.visibleGraph.nodes);
    const spanW = Math.max(100, b.maxX - b.minX);
    const spanH = Math.max(100, b.maxY - b.minY);
    const scale = Math.min((rect.width - 12) / spanW, (rect.height - 12) / spanH);
    const offX = (rect.width - spanW * scale) / 2;
    const offY = (rect.height - spanH * scale) / 2;
    camGoal = {
      x: b.minX + (mx - offX) / scale,
      y: b.minY + (my - offY) / scale,
      zoom: camZoom,
    };
  };

  canvas.addEventListener('pointerdown', onPointerDown);
  canvas.addEventListener('pointermove', onPointerMove);
  canvas.addEventListener('pointerup', onPointerUp);
  canvas.addEventListener('pointercancel', onPointerUp);
  canvas.addEventListener('pointerleave', onPointerLeave);
  canvas.addEventListener('wheel', onWheel, { passive: false });
  minimapCanvas.addEventListener('click', onMinimapClick);

  // Rendering helpers
  const drawBackdropGuides = (s: GraphSnapshot) => {
    if (!ctx) return;

    if (s.layoutMode === 'radial') {
      const center = currentPos.get(s.radialCenterId) || { x: 0, y: 0 };
      const ringRadii = [148, 296, 444];
      ctx.save();
      ringRadii.forEach((r, idx) => {
        ctx.beginPath();
        ctx.arc(center.x, center.y, r, 0, Math.PI * 2);
        ctx.strokeStyle = idx === 0 ? palette.sky : palette.ink;
        ctx.globalAlpha = idx === 0 ? 0.28 : 0.14;
        ctx.lineWidth = 1 / camZoom;
        ctx.setLineDash([5 / camZoom, 5 / camZoom]);
        ctx.stroke();

        ctx.setLineDash([]);
        ctx.fillStyle = idx === 0 ? palette.sky : palette.ink;
        ctx.globalAlpha = idx === 0 ? 0.72 : 0.45;
        ctx.font = `600 ${Math.max(9, 10 / camZoom)}px ${palette.fontMono}`;
        ctx.textAlign = 'center';
        ctx.fillText(`${idx + 1}-HOP`, center.x, center.y - r - 6 / camZoom);
      });
      ctx.restore();
    }

    if (s.showCommunities && s.communities.communities.length > 0) {
      const commColors = [palette.sky, palette.yellow, palette.ink];
      ctx.save();
      for (const comm of s.communities.communities) {
        if (comm.nodeIds.length < 2) continue;
        let minX = Infinity;
        let maxX = -Infinity;
        let minY = Infinity;
        let maxY = -Infinity;
        for (const id of comm.nodeIds) {
          const p = currentPos.get(id);
          if (!p) continue;
          if (p.x < minX) minX = p.x;
          if (p.x > maxX) maxX = p.x;
          if (p.y < minY) minY = p.y;
          if (p.y > maxY) maxY = p.y;
        }
        if (!Number.isFinite(minX)) continue;
        const pad = 42;
        const col = commColors[comm.id % commColors.length];
        const rx = minX - pad;
        const ry = minY - pad;
        const rw = maxX - minX + pad * 2;
        const rh = maxY - minY + pad * 2 + 12;

        ctx.beginPath();
        ctx.roundRect(rx, ry, rw, rh, 22);
        ctx.fillStyle = col;
        ctx.globalAlpha = col === palette.yellow ? 0.10 : 0.05;
        ctx.fill();
        ctx.strokeStyle = col === palette.yellow ? palette.ink : col;
        ctx.globalAlpha = 0.38;
        ctx.lineWidth = 1.25 / camZoom;
        ctx.setLineDash([6 / camZoom, 5 / camZoom]);
        ctx.stroke();

        ctx.setLineDash([]);
        ctx.fillStyle = palette.ink;
        ctx.globalAlpha = 0.72;
        ctx.font = `600 ${Math.max(9.5, 10.5 / camZoom)}px ${palette.fontMono}`;
        ctx.textAlign = 'left';
        ctx.fillText(`C${comm.id + 1} · ${comm.nodeIds.length} nodes`, rx + 12, ry + 16);
      }
      ctx.restore();
    }
  };

  const renderMinimap = (s: GraphSnapshot) => {
    if (!mmCtx || !s.showMinimap || !s.visibleGraph.nodes.length) return;
    const mw = minimapCanvas.width;
    const mh = minimapCanvas.height;
    mmCtx.clearRect(0, 0, mw, mh);

    const b = getBounds(currentPos, s.visibleGraph.nodes);
    const spanW = Math.max(100, b.maxX - b.minX);
    const spanH = Math.max(100, b.maxY - b.minY);
    const scale = Math.min((mw - 12) / spanW, (mh - 12) / spanH);
    const offX = (mw - spanW * scale) / 2;
    const offY = (mh - spanH * scale) / 2;

    const toMM = (wx: number, wy: number) => ({
      x: offX + (wx - b.minX) * scale,
      y: offY + (wy - b.minY) * scale,
    });

    mmCtx.save();
    mmCtx.strokeStyle = palette.ink;
    mmCtx.globalAlpha = 0.22;
    mmCtx.lineWidth = 1;
    for (const e of s.visibleGraph.edges) {
      const p1 = currentPos.get(e.source);
      const p2 = currentPos.get(e.target);
      if (!p1 || !p2) continue;
      const a = toMM(p1.x, p1.y);
      const c = toMM(p2.x, p2.y);
      mmCtx.beginPath();
      mmCtx.moveTo(a.x, a.y);
      mmCtx.lineTo(c.x, c.y);
      mmCtx.stroke();
    }

    for (const n of s.visibleGraph.nodes) {
      const p = currentPos.get(n.id);
      if (!p) continue;
      const pt = toMM(p.x, p.y);
      mmCtx.globalAlpha = 1;
      mmCtx.beginPath();
      mmCtx.arc(pt.x, pt.y, n.attributes.status === 'compromised' ? 3.5 : 2.6, 0, Math.PI * 2);
      mmCtx.fillStyle =
        n.attributes.status === 'compromised'
          ? palette.yellow
          : n.attributes.status === 'warning'
            ? palette.sky
            : palette.ink;
      mmCtx.fill();
      if (n.attributes.status === 'compromised') {
        mmCtx.strokeStyle = palette.ink;
        mmCtx.lineWidth = 0.8;
        mmCtx.stroke();
      }
    }

    // Current viewport rectangle
    const tl = screenToWorld(0, 0);
    const br = screenToWorld(width, height);
    const mtl = toMM(tl.x, tl.y);
    const mbr = toMM(br.x, br.y);
    mmCtx.strokeStyle = palette.sky;
    mmCtx.lineWidth = 1.4;
    mmCtx.globalAlpha = 0.9;
    mmCtx.strokeRect(mtl.x, mtl.y, mbr.x - mtl.x, mbr.y - mtl.y);
    mmCtx.restore();
  };

  const renderFrame = (nowMs: number) => {
    if (disposed || !ctx) return;
    rafId = window.requestAnimationFrame(renderFrame);
    if (!snap) return;

    // 1. Interpolate node positions smoothly
    if (animStartMs > 0) {
      const tRaw = reducedMotion ? 1 : Math.min(1, (nowMs - animStartMs) / animDurationMs);
      const t = 1 - Math.pow(1 - tRaw, 3);
      for (const [id, goal] of targetPos.entries()) {
        if (dragMode === 'node' && dragNodeId === id) continue;
        const start = startPos.get(id) || goal;
        currentPos.set(id, {
          x: start.x + (goal.x - start.x) * t,
          y: start.y + (goal.y - start.y) * t,
        });
      }
      if (tRaw >= 1) animStartMs = 0;
    }

    // 2. Smooth camera goal lerp
    if (camGoal) {
      if (reducedMotion) {
        camX = camGoal.x;
        camY = camGoal.y;
        camZoom = camGoal.zoom;
        camGoal = null;
      } else {
        camX += (camGoal.x - camX) * 0.14;
        camY += (camGoal.y - camY) * 0.14;
        camZoom += (camGoal.zoom - camZoom) * 0.14;
        if (Math.hypot(camGoal.x - camX, camGoal.y - camY) < 0.8 && Math.abs(camGoal.zoom - camZoom) < 0.005) {
          camX = camGoal.x;
          camY = camGoal.y;
          camZoom = camGoal.zoom;
          camGoal = null;
        }
      }
    }

    // 3. Clear frame
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    ctx.save();
    ctx.translate(width / 2, height / 2);
    ctx.scale(camZoom, camZoom);
    ctx.translate(-camX, -camY);

    drawBackdropGuides(snap);

    const wallNow = Date.now();
    const pathNodes = snap.shortestPath?.found ? new Set(snap.shortestPath.nodeIds) : null;
    const pathEdges = snap.shortestPath?.found ? new Set(snap.shortestPath.edgeIds) : null;
    const isoNodes = snap.isolation ? snap.isolation.nodeIds : null;
    const isoEdges = snap.isolation ? snap.isolation.edgeIds : null;
    const hoverActive = Boolean(hoveredNodeId && !pathNodes && !isoNodes);

    const isNodeFocused = (id: string): boolean => {
      if (pathNodes && !pathNodes.has(id)) return false;
      if (isoNodes && !isoNodes.has(id)) return false;
      if (hoverActive) {
        if (id === hoveredNodeId) return true;
        return snap!.visibleGraph.edges.some(
          (e) =>
            (e.source === hoveredNodeId && e.target === id) ||
            (e.target === hoveredNodeId && e.source === id),
        );
      }
      return true;
    };

    const isEdgeFocused = (e: GraphEdge): boolean => {
      if (pathEdges && !pathEdges.has(e.id)) return false;
      if (isoEdges && !isoEdges.has(e.id)) return false;
      if (hoverActive) return e.source === hoveredNodeId || e.target === hoveredNodeId;
      return true;
    };

    const geoms = computeEdgeGeometryMap(snap);

    // 4. Draw edges
    for (const edge of snap.visibleGraph.edges) {
      const g = geoms.get(edge.id);
      if (!g) continue;
      const focused = isEdgeFocused(edge);
      const selected = snap.selection?.kind === 'edge' && snap.selection.id === edge.id;
      const onPath = Boolean(pathEdges?.has(edge.id));
      const hovered = hoveredEdgeId === edge.id;
      const pulseTs = snap.pulses.edges.get(edge.id);
      const pulsing = typeof pulseTs === 'number' && wallNow - pulseTs < PULSE_DURATION_MS;

      const thickness = Math.min(5.2, 1.35 + Math.log10(edge.weight + 1) * 1.9);
      const sev = edge.attributes.severity;
      const strokeColor = onPath || sev === 'critical'
        ? palette.ink
        : sev === 'high' || edge.attributes.isActive || selected || hovered
          ? palette.sky
          : palette.ink;

      ctx.save();
      ctx.globalAlpha = focused ? (sev === 'low' && !selected && !hovered && !onPath ? 0.36 : 0.92) : 0.13;
      ctx.beginPath();
      ctx.moveTo(g.sx, g.sy);
      ctx.quadraticCurveTo(g.cx, g.cy, g.ex, g.ey);

      if (edge.attributes.isInferred) {
        ctx.setLineDash([6, 5]);
      } else {
        ctx.setLineDash([]);
      }

      ctx.strokeStyle = strokeColor;
      ctx.lineWidth = thickness + (selected || hovered || onPath ? 1.5 : 0);
      ctx.lineCap = 'round';
      ctx.stroke();

      // Critical / Shortest-path / live-pulse secondary yellow highlight stroke
      if ((sev === 'critical' || onPath || pulsing) && focused) {
        ctx.setLineDash([]);
        ctx.strokeStyle = palette.yellow;
        ctx.lineWidth = Math.max(1.6, thickness * 0.52);
        ctx.globalAlpha = onPath ? 0.95 : pulsing ? 0.9 : 0.78;
        ctx.stroke();
      }

      // Arrowhead
      ctx.setLineDash([]);
      ctx.beginPath();
      const headLen = 8 + Math.min(4, thickness * 0.8);
      ctx.moveTo(g.ex, g.ey);
      ctx.lineTo(g.ex - headLen * Math.cos(g.angle - 0.38), g.ey - headLen * Math.sin(g.angle - 0.38));
      ctx.lineTo(g.ex - headLen * Math.cos(g.angle + 0.38), g.ey - headLen * Math.sin(g.angle + 0.38));
      ctx.closePath();
      ctx.fillStyle = onPath ? palette.yellow : strokeColor;
      ctx.fill();
      if (onPath) {
        ctx.strokeStyle = palette.ink;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Subtle animated particle along active, critical, or shortest-path edges
      if (!reducedMotion && focused && (edge.attributes.isActive || sev === 'critical' || onPath)) {
        const speed = onPath ? 0.00075 : sev === 'critical' ? 0.00055 : 0.00038;
        const phase = (edge.id.length * 0.17) % 1;
        const t = (nowMs * speed + phase) % 1;
        const pt = quadPoint(g.sx, g.sy, g.cx, g.cy, g.ex, g.ey, t);
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, onPath ? 4.4 : 3.4, 0, Math.PI * 2);
        ctx.fillStyle = onPath || sev === 'critical' ? palette.yellow : palette.sky;
        ctx.fill();
        ctx.strokeStyle = palette.ink;
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }

      // Event count pill on aggregated edges
      if (focused && edge.attributes.eventCount > 1 && camZoom >= 0.65) {
        const mid = quadPoint(g.sx, g.sy, g.cx, g.cy, g.ex, g.ey, 0.5);
        const txt = `×${edge.attributes.eventCount}`;
        ctx.font = `600 9.5px ${palette.fontMono}`;
        const tw = ctx.measureText(txt).width + 8;
        ctx.fillStyle = palette.cloud;
        ctx.strokeStyle = sev === 'critical' || onPath ? palette.ink : palette.sky;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(mid.x - tw / 2, mid.y - 8, tw, 16, 8);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = palette.ink;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(txt, mid.x, mid.y + 0.5);
      }

      ctx.restore();
    }

    // 5. Draw nodes
    const commAccents = [palette.sky, palette.yellow, palette.ink];
    for (const node of snap.visibleGraph.nodes) {
      const p = currentPos.get(node.id);
      if (!p) continue;
      const focused = isNodeFocused(node.id);
      const selected = snap.selection?.kind === 'node' && snap.selection.id === node.id;
      const hovered = hoveredNodeId === node.id;
      const onPath = Boolean(pathNodes?.has(node.id));
      const isRadialCenter = snap.layoutMode === 'radial' && snap.radialCenterId === node.id;
      const r = computeNodeRadius(node, snap.degreeMap.get(node.id)?.degree || 0, snap.maxDegree);
      const pulseTs = snap.pulses.nodes.get(node.id);
      const pulseAge = typeof pulseTs === 'number' ? wallNow - pulseTs : Infinity;

      ctx.save();
      ctx.globalAlpha = focused ? 1 : 0.17;

      // Fresh live-update pulse ring
      if (!reducedMotion && pulseAge < PULSE_DURATION_MS) {
        const pr = pulseAge / PULSE_DURATION_MS;
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 4 + pr * 22, 0, Math.PI * 2);
        ctx.strokeStyle = node.attributes.severity === 'critical' ? palette.yellow : palette.sky;
        ctx.globalAlpha = (1 - pr) * 0.72;
        ctx.lineWidth = 2.6;
        ctx.stroke();
        ctx.globalAlpha = focused ? 1 : 0.17;
      }

      // Selection / shortest-path / radial-center halo
      if (selected || hovered || onPath || isRadialCenter) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 7, 0, Math.PI * 2);
        ctx.strokeStyle = onPath ? palette.yellow : palette.sky;
        ctx.lineWidth = selected || onPath ? 3 : 2;
        ctx.stroke();
        if (onPath || isRadialCenter) {
          ctx.beginPath();
          ctx.arc(p.x, p.y, r + 9, 0, Math.PI * 2);
          ctx.strokeStyle = palette.ink;
          ctx.lineWidth = 1;
          ctx.setLineDash([4, 3]);
          ctx.stroke();
          ctx.setLineDash([]);
        }
      }

      // Optional community ring indicator
      if (snap.showCommunities) {
        const cid = snap.communities.nodeCommunity.get(node.id) ?? 0;
        const cColor = commAccents[cid % commAccents.length];
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 4, 0, Math.PI * 2);
        ctx.strokeStyle = cColor;
        ctx.lineWidth = 2.4;
        ctx.stroke();
      }

      // Main circle fill by status
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      if (node.attributes.status === 'compromised') {
        ctx.fillStyle = palette.yellow;
      } else {
        ctx.fillStyle = palette.cloud;
      }
      ctx.fill();

      if (node.attributes.status === 'warning') {
        ctx.save();
        ctx.beginPath();
        ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
        ctx.fillStyle = palette.sky;
        ctx.globalAlpha = focused ? 0.16 : 0.04;
        ctx.fill();
        ctx.restore();
      }

      // Border stroke by status
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      if (node.attributes.status === 'quarantined') {
        ctx.setLineDash([4, 3]);
        ctx.strokeStyle = palette.ink;
        ctx.lineWidth = 2;
      } else if (node.attributes.status === 'compromised') {
        ctx.setLineDash([]);
        ctx.strokeStyle = palette.ink;
        ctx.lineWidth = 2.4;
      } else if (node.attributes.status === 'warning') {
        ctx.setLineDash([]);
        ctx.strokeStyle = palette.sky;
        ctx.lineWidth = 2.1;
      } else {
        ctx.setLineDash([]);
        ctx.strokeStyle = palette.ink;
        ctx.globalAlpha = focused ? 0.42 : 0.12;
        ctx.lineWidth = 1.5;
      }
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = focused ? 1 : 0.17;

      // Entity glyph
      const glyphColor =
        node.attributes.status === 'compromised'
          ? palette.ink
          : node.attributes.status === 'warning'
            ? palette.sky
            : palette.ink;
      drawEntityGlyph(ctx, node.type, p.x, p.y, r * 0.56, glyphColor);

      // Noise cluster badge indicator
      if (node.attributes.metadata.isNoiseCluster) {
        const count = Number(node.attributes.metadata.collapsedCount || 0);
        if (count > 0) {
          ctx.beginPath();
          ctx.arc(p.x + r * 0.72, p.y - r * 0.72, 8.5, 0, Math.PI * 2);
          ctx.fillStyle = palette.ink;
          ctx.fill();
          ctx.fillStyle = palette.cloud;
          ctx.font = `600 8.5px ${palette.fontMono}`;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(count > 99 ? '99+' : String(count), p.x + r * 0.72, p.y - r * 0.72 + 0.5);
        }
      }

      // Crisp label underneath node
      if (camZoom >= 0.48 || selected || hovered || onPath || node.attributes.severity === 'critical') {
        const label = truncateLabel(node.label, 18);
        ctx.font = `${selected || onPath || node.attributes.severity === 'critical' ? 600 : 500} 11px ${palette.fontMono}`;
        const tw = ctx.measureText(label).width + 10;
        const ly = p.y + r + 14;
        ctx.fillStyle = palette.cloud;
        ctx.globalAlpha = focused ? 0.9 : 0.25;
        ctx.beginPath();
        ctx.roundRect(p.x - tw / 2, ly - 8, tw, 16, 6);
        ctx.fill();
        ctx.fillStyle = palette.ink;
        ctx.globalAlpha = focused ? 0.92 : 0.22;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(label, p.x, ly + 0.5);
      }

      ctx.restore();
    }

    ctx.restore();
    renderMinimap(snap);
  };

  rafId = window.requestAnimationFrame(renderFrame);

  const update = (next: GraphSnapshot) => {
    const prevNodes = new Set(targetPos.keys());
    snap = next;
    minimapWrap.hidden = !next.showMinimap;

    // Recompute layout whenever layoutVersion advances
    if (next.layoutVersion !== lastLayoutVersion) {
      const firstRun = lastLayoutVersion === -1;
      lastLayoutVersion = next.layoutVersion;

      const computed = computeLayout(next.visibleGraph.nodes, next.visibleGraph.edges, {
        mode: next.layoutMode,
        direction: next.hierarchyDirection,
        focalNodeId: next.radialCenterId,
        previousPositions: currentPos,
        incremental: next.lastUpdateIncremental && next.layoutMode === 'force',
      });

      startPos.clear();
      targetPos.clear();

      for (const n of next.visibleGraph.nodes) {
        const goal = computed.get(n.id) || { x: 0, y: 0 };
        // Respect manually dragged nodes during live incremental updates
        if (next.lastUpdateIncremental && pinnedIds.has(n.id) && currentPos.has(n.id)) {
          const cur = currentPos.get(n.id)!;
          targetPos.set(n.id, cur);
          startPos.set(n.id, cur);
          continue;
        }
        const cur = currentPos.get(n.id);
        if (firstRun || !cur || !prevNodes.has(n.id) || reducedMotion) {
          currentPos.set(n.id, { x: goal.x, y: goal.y });
          startPos.set(n.id, { x: goal.x, y: goal.y });
          targetPos.set(n.id, { x: goal.x, y: goal.y });
        } else {
          startPos.set(n.id, { x: cur.x, y: cur.y });
          targetPos.set(n.id, { x: goal.x, y: goal.y });
        }
      }

      if (!next.lastUpdateIncremental) {
        pinnedIds.clear();
      }
      animStartMs = firstRun || reducedMotion ? 0 : performance.now();
      animDurationMs = next.lastUpdateIncremental ? 300 : 480;
    }

    if (next.fitVersion !== lastFitVersion) {
      fitToView(true);
      lastFitVersion = next.fitVersion;
    }

    if (next.focusRequest && next.focusRequest.seq !== lastFocusSeq) {
      lastFocusSeq = next.focusRequest.seq;
      const p = targetPos.get(next.focusRequest.nodeId) || currentPos.get(next.focusRequest.nodeId);
      if (p) {
        camGoal = { x: p.x, y: p.y, zoom: Math.max(0.95, Math.min(1.45, camZoom)) };
      }
    }
  };

  return {
    update,
    zoomBy,
    fitToView: () => fitToView(false),
    destroy() {
      disposed = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      resizeObserver?.disconnect();
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('pointercancel', onPointerUp);
      canvas.removeEventListener('pointerleave', onPointerLeave);
      canvas.removeEventListener('wheel', onWheel);
      minimapCanvas.removeEventListener('click', onMinimapClick);
      canvas.remove();
    },
  };
}
