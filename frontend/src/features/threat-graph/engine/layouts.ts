/**
 * Stage 2: Pure (x, y) layout calculators for Force-Directed, Hierarchical DAG,
 * and Radial/Concentric blast-radius layouts.
 */

import {
  SEVERITY_RANK,
  type GraphEdge,
  type GraphNode,
  type HierarchyDirection,
  type LayoutMode,
  type Point2D,
} from '../types/graph';

export interface LayoutOptions {
  mode: LayoutMode;
  direction?: HierarchyDirection;
  focalNodeId?: string;
  previousPositions?: Map<string, Point2D>;
  incremental?: boolean;
}

function hashSeed(str: string): number {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967296;
}

export function computeLayout(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  options: LayoutOptions,
): Map<string, Point2D> {
  if (!nodes.length) return new Map();
  if (options.mode === 'hierarchical') {
    return computeHierarchicalLayout(nodes, edges, options.direction || 'LR');
  }
  if (options.mode === 'radial') {
    return computeRadialLayout(nodes, edges, options.focalNodeId);
  }
  return computeForceLayout(nodes, edges, options.previousPositions, Boolean(options.incremental));
}

export function computeForceLayout(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  previousPositions?: Map<string, Point2D>,
  incremental = false,
): Map<string, Point2D> {
  const n = nodes.length;
  const pos = new Map<string, Point2D>();
  const vel = new Map<string, Point2D>();
  const spread = Math.max(260, Math.sqrt(n) * 115);

  const neighborMean = new Map<string, { sx: number; sy: number; count: number }>();
  if (previousPositions && incremental) {
    for (const e of edges) {
      const pSrc = previousPositions.get(e.source);
      const pDst = previousPositions.get(e.target);
      if (pSrc && !previousPositions.has(e.target)) {
        const cur = neighborMean.get(e.target) || { sx: 0, sy: 0, count: 0 };
        cur.sx += pSrc.x;
        cur.sy += pSrc.y;
        cur.count += 1;
        neighborMean.set(e.target, cur);
      } else if (pDst && !previousPositions.has(e.source)) {
        const cur = neighborMean.get(e.source) || { sx: 0, sy: 0, count: 0 };
        cur.sx += pDst.x;
        cur.sy += pDst.y;
        cur.count += 1;
        neighborMean.set(e.source, cur);
      }
    }
  }

  nodes.forEach((node, idx) => {
    const prev = previousPositions?.get(node.id);
    if (prev && incremental) {
      pos.set(node.id, { x: prev.x, y: prev.y });
    } else if (incremental && neighborMean.has(node.id)) {
      const avg = neighborMean.get(node.id)!;
      const angle = hashSeed(node.id) * Math.PI * 2;
      pos.set(node.id, {
        x: avg.sx / avg.count + Math.cos(angle) * 90,
        y: avg.sy / avg.count + Math.sin(angle) * 90,
      });
    } else {
      const angle = (idx / Math.max(1, n)) * Math.PI * 2 + hashSeed(node.id) * 0.25;
      const r = spread * (0.45 + 0.45 * hashSeed(`${node.id}-r`));
      pos.set(node.id, { x: Math.cos(angle) * r, y: Math.sin(angle) * r });
    }
    vel.set(node.id, { x: 0, y: 0 });
  });

  const iterations = incremental ? 28 : n > 120 ? 90 : 150;
  const repulsionK = n > 100 ? 18000 : 28000;
  const springRest = n > 100 ? 130 : 155;
  const springK = 0.036;
  const gravityK = 0.018;
  const damping = incremental ? 0.72 : 0.84;
  const maxStep = incremental ? 18 : 42;

  for (let iter = 0; iter < iterations; iter++) {
    const temp = 1 - iter / (iterations + 12);

    // Pairwise repulsion (capped cleanly for very large graphs)
    for (let i = 0; i < n; i++) {
      const a = nodes[i];
      const pa = pos.get(a.id)!;
      const va = vel.get(a.id)!;
      for (let j = i + 1; j < n; j++) {
        const b = nodes[j];
        const pb = pos.get(b.id)!;
        const vb = vel.get(b.id)!;
        let dx = pa.x - pb.x;
        let dy = pa.y - pb.y;
        const distSq = dx * dx + dy * dy + 16;
        if (n > 150 && distSq > 420 * 420) continue;
        const dist = Math.sqrt(distSq);
        const force = (repulsionK / distSq) * temp;
        dx /= dist;
        dy /= dist;
        va.x += dx * force;
        va.y += dy * force;
        vb.x -= dx * force;
        vb.y -= dy * force;
      }
    }

    // Spring edge attraction
    for (const edge of edges) {
      const pa = pos.get(edge.source);
      const pb = pos.get(edge.target);
      const va = vel.get(edge.source);
      const vb = vel.get(edge.target);
      if (!pa || !pb || !va || !vb) continue;
      let dx = pb.x - pa.x;
      let dy = pb.y - pa.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const weightBoost = Math.min(1.6, 0.9 + Math.log10(edge.weight + 1) * 0.35);
      const displacement = dist - springRest / weightBoost;
      const force = displacement * springK * temp;
      dx /= dist;
      dy /= dist;
      va.x += dx * force;
      va.y += dy * force;
      vb.x -= dx * force;
      vb.y -= dy * force;
    }

    // Center gravity & position update
    for (const node of nodes) {
      const p = pos.get(node.id)!;
      const v = vel.get(node.id)!;
      v.x -= p.x * gravityK * temp;
      v.y -= p.y * gravityK * temp;
      v.x *= damping;
      v.y *= damping;
      const step = Math.sqrt(v.x * v.x + v.y * v.y);
      if (step > maxStep) {
        const s = maxStep / step;
        v.x *= s;
        v.y *= s;
      }
      // Keep previously settled nodes slightly anchored during incremental updates
      const mobility = incremental && previousPositions?.has(node.id) ? 0.32 : 1;
      p.x += v.x * mobility;
      p.y += v.y * mobility;
    }
  }

  return centerPositions(pos);
}

export function computeHierarchicalLayout(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  direction: HierarchyDirection = 'LR',
): Map<string, Point2D> {
  const nodeIds = new Set(nodes.map((n) => n.id));
  const outAdj = new Map<string, string[]>();
  const inAdj = new Map<string, string[]>();
  const inDeg = new Map<string, number>();

  for (const n of nodes) {
    outAdj.set(n.id, []);
    inAdj.set(n.id, []);
    inDeg.set(n.id, 0);
  }
  for (const e of edges) {
    if (!nodeIds.has(e.source) || !nodeIds.has(e.target) || e.source === e.target) continue;
    outAdj.get(e.source)!.push(e.target);
    inAdj.get(e.target)!.push(e.source);
    inDeg.set(e.target, (inDeg.get(e.target) || 0) + 1);
  }

  // Longest-path DAG layering with cycle safety
  const layer = new Map<string, number>();
  const visited = new Set<string>();
  const inStack = new Set<string>();

  const dfs = (id: string, depth: number) => {
    const prev = layer.get(id) ?? -1;
    if (depth <= prev && visited.has(id)) return;
    if (inStack.has(id)) return;
    inStack.add(id);
    visited.add(id);
    layer.set(id, Math.max(prev, depth));
    for (const next of outAdj.get(id) || []) {
      dfs(next, depth + 1);
    }
    inStack.delete(id);
  };

  const roots = nodes
    .filter((n) => (inDeg.get(n.id) || 0) === 0)
    .sort((a, b) => SEVERITY_RANK[b.attributes.severity] - SEVERITY_RANK[a.attributes.severity]);

  for (const r of roots) dfs(r.id, 0);
  for (const n of nodes) {
    if (!layer.has(n.id)) dfs(n.id, 0);
  }

  // Group into ordered columns/rows
  const maxLayer = Math.max(0, ...Array.from(layer.values()));
  const tiers: GraphNode[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const n of nodes) {
    tiers[layer.get(n.id) ?? 0].push(n);
  }

  // Initial sort by severity & riskScore, then 2 barycenter passes to cut crossings
  tiers.forEach((tier) => {
    tier.sort(
      (a, b) =>
        SEVERITY_RANK[b.attributes.severity] - SEVERITY_RANK[a.attributes.severity] ||
        b.attributes.riskScore - a.attributes.riskScore ||
        a.label.localeCompare(b.label),
    );
  });

  const indexInTier = new Map<string, number>();
  const syncIndices = () => {
    tiers.forEach((tier) => {
      tier.forEach((node, i) => indexInTier.set(node.id, i));
    });
  };
  syncIndices();

  for (let pass = 0; pass < 2; pass++) {
    for (let t = 1; t < tiers.length; t++) {
      tiers[t].sort((a, b) => {
        const pa = inAdj.get(a.id) || [];
        const pb = inAdj.get(b.id) || [];
        const ba = pa.length ? pa.reduce((s, id) => s + (indexInTier.get(id) ?? 0), 0) / pa.length : indexInTier.get(a.id) ?? 0;
        const bb = pb.length ? pb.reduce((s, id) => s + (indexInTier.get(id) ?? 0), 0) / pb.length : indexInTier.get(b.id) ?? 0;
        return ba - bb;
      });
      syncIndices();
    }
  }

  const tierSpacing = direction === 'LR' ? 230 : 148;
  const siblingSpacing = direction === 'LR' ? 98 : 168;
  const pos = new Map<string, Point2D>();

  tiers.forEach((tier, tIdx) => {
    const primary = tIdx * tierSpacing;
    const totalSpan = Math.max(0, tier.length - 1) * siblingSpacing;
    tier.forEach((node, sIdx) => {
      const secondary = sIdx * siblingSpacing - totalSpan / 2;
      if (direction === 'LR') {
        pos.set(node.id, { x: primary, y: secondary });
      } else {
        pos.set(node.id, { x: secondary, y: primary });
      }
    });
  });

  return centerPositions(pos);
}

export function computeRadialLayout(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  focalNodeId?: string,
): Map<string, Point2D> {
  const pos = new Map<string, Point2D>();
  if (!nodes.length) return pos;

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const focal =
    (focalNodeId && nodeMap.has(focalNodeId) ? nodeMap.get(focalNodeId) : undefined) ||
    [...nodes].sort(
      (a, b) =>
        SEVERITY_RANK[b.attributes.severity] - SEVERITY_RANK[a.attributes.severity] ||
        b.attributes.riskScore - a.attributes.riskScore,
    )[0];

  // Undirected adjacency for hop-ring blast-radius layout
  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    if (!adj.has(e.source) || !adj.has(e.target)) continue;
    adj.get(e.source)!.add(e.target);
    adj.get(e.target)!.add(e.source);
  }

  const hop = new Map<string, number>();
  hop.set(focal.id, 0);
  const queue: string[] = [focal.id];
  while (queue.length) {
    const cur = queue.shift()!;
    const dist = hop.get(cur)!;
    for (const next of adj.get(cur) || []) {
      if (!hop.has(next)) {
        hop.set(next, dist + 1);
        queue.push(next);
      }
    }
  }

  const maxConnectedHop = Math.max(1, ...Array.from(hop.values()));
  const rings = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const d = hop.has(n.id) ? hop.get(n.id)! : maxConnectedHop + 1;
    const list = rings.get(d) || [];
    list.push(n);
    rings.set(d, list);
  }

  pos.set(focal.id, { x: 0, y: 0 });
  const ringStep = 148;
  for (const [d, ringNodes] of rings.entries()) {
    if (d === 0) continue;
    ringNodes.sort(
      (a, b) =>
        SEVERITY_RANK[b.attributes.severity] - SEVERITY_RANK[a.attributes.severity] ||
        a.label.localeCompare(b.label),
    );
    const minRadiusForCircumference = (ringNodes.length * 76) / (Math.PI * 2);
    const radius = Math.max(d * ringStep, minRadiusForCircumference);
    const startAngle = -Math.PI / 2 + (d % 2) * (Math.PI / Math.max(4, ringNodes.length));
    ringNodes.forEach((node, idx) => {
      const angle = startAngle + (idx / ringNodes.length) * Math.PI * 2;
      pos.set(node.id, {
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
      });
    });
  }

  return pos;
}

function centerPositions(pos: Map<string, Point2D>): Map<string, Point2D> {
  if (!pos.size) return pos;
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const p of pos.values()) {
    if (p.x < minX) minX = p.x;
    if (p.x > maxX) maxX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.y > maxY) maxY = p.y;
  }
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  for (const p of pos.values()) {
    p.x -= cx;
    p.y -= cy;
  }
  return pos;
}
