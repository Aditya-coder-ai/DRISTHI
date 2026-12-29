/**
 * Graph analytics engine:
 * - Degree centrality & dynamic node radius calculation
 * - 1-hop neighborhood extraction
 * - Directed Shortest Path (BFS fewest-hops & Dijkstra risk-weighted)
 * - Community detection (deterministic weighted label propagation)
 */

import {
  SEVERITY_RANK,
  type CommunityResult,
  type GraphEdge,
  type GraphNode,
  type SeverityLevel,
  type ShortestPathMode,
  type ShortestPathState,
} from '../types/graph';

export interface NodeDegreeStats {
  inDegree: number;
  outDegree: number;
  degree: number;
  weightedStrength: number;
}

export function computeDegreeMap(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
): Map<string, NodeDegreeStats> {
  const map = new Map<string, NodeDegreeStats>();
  for (const n of nodes) {
    map.set(n.id, { inDegree: 0, outDegree: 0, degree: 0, weightedStrength: 0 });
  }
  for (const e of edges) {
    const src = map.get(e.source);
    const dst = map.get(e.target);
    if (src) {
      src.outDegree += 1;
      src.degree += 1;
      src.weightedStrength += e.weight;
    }
    if (dst) {
      dst.inDegree += 1;
      dst.degree += 1;
      dst.weightedStrength += e.weight;
    }
  }
  return map;
}

export function computeNodeRadius(
  node: GraphNode,
  degree: number,
  maxDegree: number,
): number {
  const degNorm = maxDegree > 0 ? Math.sqrt(degree / maxDegree) : 0;
  const riskNorm = Math.max(0, Math.min(1, node.attributes.riskScore / 100));
  const score = degNorm * 0.55 + riskNorm * 0.45;
  return 16 + score * 14;
}

export function computeOneHopNeighborhood(
  centerId: string,
  edges: readonly GraphEdge[],
): { nodeIds: Set<string>; edgeIds: Set<string> } {
  const nodeIds = new Set<string>([centerId]);
  const edgeIds = new Set<string>();
  for (const e of edges) {
    if (e.source === centerId || e.target === centerId) {
      nodeIds.add(e.source);
      nodeIds.add(e.target);
      edgeIds.add(e.id);
    }
  }
  return { nodeIds, edgeIds };
}

/**
 * Computes the shortest directed path between sourceId and targetId.
 * - 'hops': unweighted BFS (fewest edges)
 * - 'risk': Dijkstra prioritizing higher-weight/higher-signal corridors
 */
export function findShortestPath(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  sourceId: string,
  targetId: string,
  mode: ShortestPathMode = 'hops',
): ShortestPathState {
  const empty: ShortestPathState = {
    sourceId,
    targetId,
    mode,
    nodeIds: [],
    edgeIds: [],
    totalCost: 0,
    found: false,
  };
  if (!sourceId || !targetId) return empty;
  const valid = new Set(nodes.map((n) => n.id));
  if (!valid.has(sourceId) || !valid.has(targetId)) return empty;
  if (sourceId === targetId) {
    return {
      sourceId,
      targetId,
      mode,
      nodeIds: [sourceId],
      edgeIds: [],
      totalCost: 0,
      found: true,
    };
  }

  const adj = new Map<string, GraphEdge[]>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    if (valid.has(e.source) && valid.has(e.target)) {
      adj.get(e.source)!.push(e);
    }
  }

  if (mode === 'hops') {
    const visited = new Set<string>([sourceId]);
    const prevEdge = new Map<string, GraphEdge>();
    const queue: string[] = [sourceId];
    let hit = false;

    while (queue.length) {
      const cur = queue.shift()!;
      if (cur === targetId) {
        hit = true;
        break;
      }
      const nextEdges = (adj.get(cur) || []).slice().sort((a, b) => b.weight - a.weight);
      for (const e of nextEdges) {
        if (!visited.has(e.target)) {
          visited.add(e.target);
          prevEdge.set(e.target, e);
          queue.push(e.target);
        }
      }
    }

    if (!hit) return empty;
    return reconstructPath(sourceId, targetId, mode, prevEdge, (edgeIds) => edgeIds.length);
  }

  // Dijkstra weighted shortest path favoring stronger / higher-severity edges
  const dist = new Map<string, number>();
  const prevEdge = new Map<string, GraphEdge>();
  const settled = new Set<string>();
  for (const n of nodes) dist.set(n.id, Infinity);
  dist.set(sourceId, 0);

  while (settled.size < nodes.length) {
    let bestNode = '';
    let bestDist = Infinity;
    for (const [id, d] of dist.entries()) {
      if (!settled.has(id) && d < bestDist) {
        bestDist = d;
        bestNode = id;
      }
    }
    if (!bestNode || bestNode === targetId) break;
    settled.add(bestNode);

    for (const e of adj.get(bestNode) || []) {
      const sevFactor = 1 + (4 - SEVERITY_RANK[e.attributes.severity]) * 0.45;
      const edgeCost = Math.max(0.25, (18 / Math.max(1, e.weight)) * sevFactor);
      const alt = bestDist + edgeCost;
      if (alt < (dist.get(e.target) ?? Infinity)) {
        dist.set(e.target, alt);
        prevEdge.set(e.target, e);
      }
    }
  }

  const finalCost = dist.get(targetId) ?? Infinity;
  if (!Number.isFinite(finalCost)) return empty;
  return reconstructPath(sourceId, targetId, mode, prevEdge, () => Number(finalCost.toFixed(2)));
}

function reconstructPath(
  sourceId: string,
  targetId: string,
  mode: ShortestPathMode,
  prevEdge: Map<string, GraphEdge>,
  costFn: (edgeIds: string[]) => number,
): ShortestPathState {
  const nodeIds: string[] = [targetId];
  const edgeIds: string[] = [];
  let cursor = targetId;
  let guard = 0;

  while (cursor !== sourceId && guard < 1000) {
    const e = prevEdge.get(cursor);
    if (!e) break;
    edgeIds.unshift(e.id);
    nodeIds.unshift(e.source);
    cursor = e.source;
    guard += 1;
  }

  return {
    sourceId,
    targetId,
    mode,
    nodeIds,
    edgeIds,
    totalCost: costFn(edgeIds),
    found: cursor === sourceId,
  };
}

/**
 * Deterministic weighted label propagation community detection.
 * Groups tightly connected clusters for visual hull/ring encoding.
 */
export function detectCommunities(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
): CommunityResult {
  const nodeCommunity = new Map<string, number>();
  if (!nodes.length) return { nodeCommunity, communities: [] };

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map<string, Array<{ neighbor: string; weight: number }>>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    if (!nodeMap.has(e.source) || !nodeMap.has(e.target) || e.source === e.target) continue;
    const w = Math.max(1, e.weight);
    adj.get(e.source)!.push({ neighbor: e.target, weight: w });
    adj.get(e.target)!.push({ neighbor: e.source, weight: w });
  }

  // Initialize each node with its own deterministic label
  const sortedIds = nodes.map((n) => n.id).sort();
  const labels = new Map<string, string>();
  for (const id of sortedIds) labels.set(id, id);

  for (let pass = 0; pass < 14; pass++) {
    let changed = 0;
    for (const id of sortedIds) {
      const neighbors = adj.get(id) || [];
      if (!neighbors.length) continue;
      const tally = new Map<string, number>();
      for (const nb of neighbors) {
        const lbl = labels.get(nb.neighbor)!;
        tally.set(lbl, (tally.get(lbl) || 0) + nb.weight);
      }
      let bestLabel = labels.get(id)!;
      let bestScore = -1;
      for (const [lbl, score] of tally.entries()) {
        if (score > bestScore || (score === bestScore && lbl < bestLabel)) {
          bestScore = score;
          bestLabel = lbl;
        }
      }
      if (bestLabel !== labels.get(id)) {
        labels.set(id, bestLabel);
        changed += 1;
      }
    }
    if (changed === 0) break;
  }

  const buckets = new Map<string, string[]>();
  for (const id of sortedIds) {
    const lbl = labels.get(id)!;
    const list = buckets.get(lbl) || [];
    list.push(id);
    buckets.set(lbl, list);
  }

  const sortedGroups = Array.from(buckets.values()).sort(
    (a, b) => b.length - a.length || a[0].localeCompare(b[0]),
  );

  const communities = sortedGroups.map((nodeIds, idx) => {
    let highestSeverity: SeverityLevel = 'low';
    for (const id of nodeIds) {
      nodeCommunity.set(id, idx);
      const sev = nodeMap.get(id)?.attributes.severity || 'low';
      if (SEVERITY_RANK[sev] > SEVERITY_RANK[highestSeverity]) {
        highestSeverity = sev;
      }
    }
    const representative = nodeMap.get(nodeIds[0]);
    const label = `Cluster ${idx + 1}${representative ? ` · ${representative.label}` : ''}`;
    return { id: idx, label, nodeIds, highestSeverity };
  });

  return { nodeCommunity, communities };
}
