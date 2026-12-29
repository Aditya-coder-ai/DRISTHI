/**
 * Framework-agnostic state controller for the Threat Graph module.
 * Keeps raw ingested events immutable relative to active filters so analysts
 * can toggle facets, layouts, shortest path, communities, and 1-hop isolation
 * live without losing underlying telemetry.
 */

import {
  computeDegreeMap,
  computeOneHopNeighborhood,
  detectCommunities,
  findShortestPath,
  type NodeDegreeStats,
} from '../engine/analytics';
import { ingestSecurityEvents } from '../engine/ingest';
import {
  ALL_NODE_TYPES,
  ALL_STATUSES,
  SEVERITY_RANK,
  type CommunityResult,
  type EntityStatus,
  type FilterState,
  type GraphData,
  type GraphEdge,
  type GraphNode,
  type GraphViewStats,
  type HierarchyDirection,
  type LayoutMode,
  type NodeType,
  type PulseState,
  type RawSecurityEvent,
  type SelectionTarget,
  type SeverityLevel,
  type ShortestPathMode,
  type ShortestPathState,
  type StreamStatus,
  type TimeWindowKey,
} from '../types/graph';

const MAX_RAW_EVENTS = 1500;
export const PULSE_DURATION_MS = 2600;

const TIME_WINDOW_MS: Record<TimeWindowKey, number> = {
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '6h': 6 * 60 * 60_000,
  '24h': 24 * 60 * 60_000,
  '7d': 7 * 24 * 60 * 60_000,
  all: Infinity,
};

export interface GraphSnapshot {
  rawGraph: GraphData;
  visibleGraph: GraphData;
  nodeMap: Map<string, GraphNode>;
  edgeMap: Map<string, GraphEdge>;
  degreeMap: Map<string, NodeDegreeStats>;
  maxDegree: number;
  communities: CommunityResult;
  shortestPath: ShortestPathState | null;
  isolation: { centerId: string; nodeIds: Set<string>; edgeIds: Set<string> } | null;
  layoutMode: LayoutMode;
  hierarchyDirection: HierarchyDirection;
  radialCenterId: string;
  showCommunities: boolean;
  showMinimap: boolean;
  selection: SelectionTarget;
  filters: FilterState;
  stats: GraphViewStats;
  stream: StreamStatus;
  pulses: PulseState;
  /** Monotonic counter incremented when full layout recompute should run */
  layoutVersion: number;
  /** True if the last update was incremental live telemetry */
  lastUpdateIncremental: boolean;
  /** Increment to signal canvas fit-to-view */
  fitVersion: number;
  /** Node ID requested for smooth center-on-node camera pan */
  focusRequest: { nodeId: string; seq: number } | null;
}

export function createDefaultFilters(): FilterState {
  return {
    nodeTypes: new Set<NodeType>(ALL_NODE_TYPES),
    minSeverity: 'low',
    statuses: new Set<EntityStatus>(ALL_STATUSES),
    minEdgeWeight: 1,
    timeWindow: 'all',
    search: '',
    hideLowPriorityNoise: false,
    collapseSingleHitScanners: true,
  };
}

export class ThreatGraphState {
  private rawEvents: RawSecurityEvent[] = [];
  private filters: FilterState = createDefaultFilters();
  private layoutMode: LayoutMode = 'force';
  private hierarchyDirection: HierarchyDirection = 'LR';
  private radialCenterId = 'ssh-decoy-01';
  private showCommunities = false;
  private showMinimap = true;
  private selection: SelectionTarget = null;
  private isolatedNodeId = '';
  private pathSourceId = '';
  private pathTargetId = '';
  private pathMode: ShortestPathMode = 'hops';
  private pulses: PulseState = { nodes: new Map(), edges: new Map() };
  private stream: StreamStatus = {
    mockPlaying: false,
    wsConnected: false,
    sourceLabel: 'Standalone Mock',
    liveEventCount: 0,
    lastEventAt: null,
  };

  private layoutVersion = 1;
  private lastUpdateIncremental = false;
  private fitVersion = 1;
  private focusSeq = 0;
  private focusRequest: { nodeId: string; seq: number } | null = null;

  private listeners = new Set<(snap: GraphSnapshot) => void>();
  private snapshot: GraphSnapshot;

  constructor(initialEvents: RawSecurityEvent[] = [], sourceLabel = 'Standalone Mock') {
    this.rawEvents = initialEvents.slice(-MAX_RAW_EVENTS);
    this.stream.sourceLabel = sourceLabel;
    this.snapshot = this.computeSnapshot();
  }

  getSnapshot(): GraphSnapshot {
    return this.snapshot;
  }

  subscribe(fn: (snap: GraphSnapshot) => void): () => void {
    this.listeners.add(fn);
    fn(this.snapshot);
    return () => {
      this.listeners.delete(fn);
    };
  }

  replaceEvents(events: RawSecurityEvent[], sourceLabel?: string, fit = true): void {
    this.rawEvents = events.slice(-MAX_RAW_EVENTS);
    if (sourceLabel) this.stream = { ...this.stream, sourceLabel };
    this.pulses = { nodes: new Map(), edges: new Map() };
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    if (fit) this.fitVersion += 1;

    // Ensure radial center points to a valid node
    const temp = ingestSecurityEvents(this.rawEvents, {
      collapseSingleHitScanners: this.filters.collapseSingleHitScanners,
    });
    if (!temp.nodes.some((n) => n.id === this.radialCenterId) && temp.nodes.length) {
      const top = [...temp.nodes].sort((a, b) => b.attributes.riskScore - a.attributes.riskScore)[0];
      this.radialCenterId = top.id;
    }
    this.emit();
  }

  appendLiveEvents(events: RawSecurityEvent[]): void {
    if (!events.length) return;
    const now = Date.now();
    const seen = new Set(this.rawEvents.map((e) => e.eventId));
    const fresh = events.filter((e) => !seen.has(e.eventId));
    if (!fresh.length) return;

    this.rawEvents = [...this.rawEvents, ...fresh].slice(-MAX_RAW_EVENTS);
    for (const ev of fresh) {
      this.pulses.nodes.set(ev.source.id, now);
      this.pulses.nodes.set(ev.target.id, now);
      this.pulses.edges.set(`${ev.source.id}::${ev.target.id}::${ev.edgeType}`, now);
      if (this.filters.collapseSingleHitScanners && ev.severity === 'low') {
        this.pulses.nodes.set(`noise-group::${ev.target.id}`, now);
        this.pulses.edges.set(`noise-group::${ev.target.id}::${ev.target.id}::network_traffic`, now);
      }
    }
    // Prune expired pulses
    for (const [k, ts] of this.pulses.nodes.entries()) {
      if (now - ts > PULSE_DURATION_MS * 2) this.pulses.nodes.delete(k);
    }
    for (const [k, ts] of this.pulses.edges.entries()) {
      if (now - ts > PULSE_DURATION_MS * 2) this.pulses.edges.delete(k);
    }

    this.stream = {
      ...this.stream,
      liveEventCount: this.stream.liveEventCount + fresh.length,
      lastEventAt: fresh[fresh.length - 1].timestamp,
    };
    this.lastUpdateIncremental = true;
    this.layoutVersion += 1;
    this.emit();
  }

  setStreamStatus(patch: Partial<StreamStatus>): void {
    this.stream = { ...this.stream, ...patch };
    this.emit();
  }

  setLayoutMode(mode: LayoutMode): void {
    if (this.layoutMode === mode) return;
    this.layoutMode = mode;
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.fitVersion += 1;
    this.emit();
  }

  setHierarchyDirection(dir: HierarchyDirection): void {
    if (this.hierarchyDirection === dir) return;
    this.hierarchyDirection = dir;
    if (this.layoutMode === 'hierarchical') {
      this.lastUpdateIncremental = false;
      this.layoutVersion += 1;
      this.fitVersion += 1;
    }
    this.emit();
  }

  setRadialCenter(nodeId: string, switchToRadial = true): void {
    this.radialCenterId = nodeId;
    if (switchToRadial) this.layoutMode = 'radial';
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.fitVersion += 1;
    this.emit();
  }

  toggleCommunities(): void {
    this.showCommunities = !this.showCommunities;
    this.emit();
  }

  toggleMinimap(): void {
    this.showMinimap = !this.showMinimap;
    this.emit();
  }

  requestFit(): void {
    this.fitVersion += 1;
    this.emit();
  }

  focusNode(nodeId: string): void {
    this.focusSeq += 1;
    this.focusRequest = { nodeId, seq: this.focusSeq };
    this.selection = { kind: 'node', id: nodeId };
    this.emit();
  }

  select(target: SelectionTarget): void {
    this.selection = target;
    this.emit();
  }

  isolateOneHop(nodeId: string): void {
    this.isolatedNodeId = this.isolatedNodeId === nodeId ? '' : nodeId;
    if (this.isolatedNodeId) {
      this.selection = { kind: 'node', id: nodeId };
      this.focusSeq += 1;
      this.focusRequest = { nodeId, seq: this.focusSeq };
    }
    this.emit();
  }

  clearIsolation(): void {
    if (!this.isolatedNodeId) return;
    this.isolatedNodeId = '';
    this.emit();
  }

  setPathEndpoints(sourceId: string, targetId: string, mode?: ShortestPathMode): void {
    this.pathSourceId = sourceId;
    this.pathTargetId = targetId;
    if (mode) this.pathMode = mode;
    this.emit();
  }

  setPathSource(sourceId: string): void {
    this.pathSourceId = sourceId;
    this.emit();
  }

  setPathTarget(targetId: string): void {
    this.pathTargetId = targetId;
    this.emit();
  }

  setPathMode(mode: ShortestPathMode): void {
    this.pathMode = mode;
    this.emit();
  }

  clearPath(): void {
    if (!this.pathSourceId && !this.pathTargetId) return;
    this.pathSourceId = '';
    this.pathTargetId = '';
    this.emit();
  }

  toggleNodeType(type: NodeType): void {
    const next = new Set(this.filters.nodeTypes);
    if (next.has(type)) {
      if (next.size > 1) next.delete(type);
    } else {
      next.add(type);
    }
    this.filters = { ...this.filters, nodeTypes: next };
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.emit();
  }

  toggleStatus(status: EntityStatus): void {
    const next = new Set(this.filters.statuses);
    if (next.has(status)) {
      if (next.size > 1) next.delete(status);
    } else {
      next.add(status);
    }
    this.filters = { ...this.filters, statuses: next };
    this.emit();
  }

  setMinSeverity(minSeverity: SeverityLevel): void {
    this.filters = { ...this.filters, minSeverity };
    this.emit();
  }

  setMinEdgeWeight(minEdgeWeight: number): void {
    this.filters = { ...this.filters, minEdgeWeight: Math.max(1, minEdgeWeight) };
    this.emit();
  }

  setTimeWindow(timeWindow: TimeWindowKey): void {
    this.filters = { ...this.filters, timeWindow };
    this.emit();
  }

  setSearch(search: string): void {
    this.filters = { ...this.filters, search };
    this.emit();
  }

  toggleHideNoise(): void {
    this.filters = { ...this.filters, hideLowPriorityNoise: !this.filters.hideLowPriorityNoise };
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.fitVersion += 1;
    this.emit();
  }

  toggleCollapseScanners(): void {
    this.filters = { ...this.filters, collapseSingleHitScanners: !this.filters.collapseSingleHitScanners };
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.fitVersion += 1;
    this.emit();
  }

  resetFilters(): void {
    this.filters = createDefaultFilters();
    this.isolatedNodeId = '';
    this.pathSourceId = '';
    this.pathTargetId = '';
    this.lastUpdateIncremental = false;
    this.layoutVersion += 1;
    this.fitVersion += 1;
    this.emit();
  }

  private emit(): void {
    this.snapshot = this.computeSnapshot();
    this.listeners.forEach((fn) => fn(this.snapshot));
  }

  private computeSnapshot(): GraphSnapshot {
    const nowMs = Date.now();
    const windowLimit = TIME_WINDOW_MS[this.filters.timeWindow];

    // Time-window filtering before aggregation so edge counts reflect window cleanly
    const windowedEvents = Number.isFinite(windowLimit)
      ? this.rawEvents.filter((ev) => {
          const ts = new Date(ev.timestamp).getTime();
          return Number.isNaN(ts) || nowMs - ts <= windowLimit;
        })
      : this.rawEvents;

    const rawGraph = ingestSecurityEvents(windowedEvents, {
      collapseSingleHitScanners: this.filters.collapseSingleHitScanners,
    });

    const minRank = SEVERITY_RANK[this.filters.minSeverity];
    const query = this.filters.search.trim().toLowerCase();

    const keptEdgesInitial = rawGraph.edges.filter((e) => {
      if (e.weight < this.filters.minEdgeWeight) return false;
      if (SEVERITY_RANK[e.attributes.severity] < minRank) return false;
      if (this.filters.hideLowPriorityNoise && e.attributes.severity === 'low' && !e.attributes.isActive) {
        return false;
      }
      return true;
    });

    const matchingNodes = rawGraph.nodes.filter((n) => {
      if (!this.filters.nodeTypes.has(n.type)) return false;
      if (!this.filters.statuses.has(n.attributes.status)) return false;
      if (SEVERITY_RANK[n.attributes.severity] < minRank) return false;
      if (this.filters.hideLowPriorityNoise) {
        if (n.attributes.metadata.isNoiseCluster) return false;
        if (n.attributes.severity === 'low' && n.attributes.status === 'healthy' && n.type === 'attacker_ip') {
          return false;
        }
      }
      return true;
    });

    let nodeSet = new Set(matchingNodes.map((n) => n.id));
    let visibleEdges = keptEdgesInitial.filter((e) => nodeSet.has(e.source) && nodeSet.has(e.target));

    if (query) {
      const directMatches = new Set<string>();
      for (const n of matchingNodes) {
        const hay = [
          n.id,
          n.label,
          n.type,
          n.attributes.status,
          ...(n.attributes.mitreTags || []),
        ]
          .join(' ')
          .toLowerCase();
        if (hay.includes(query)) directMatches.add(n.id);
      }
      for (const e of visibleEdges) {
        const hay = `${e.type} ${e.attributes.protocol || ''} ${e.attributes.mitreTechnique || ''} ${e.attributes.sampleEvents.map((s) => s.summary).join(' ')}`.toLowerCase();
        if (hay.includes(query)) {
          directMatches.add(e.source);
          directMatches.add(e.target);
        }
      }
      nodeSet = directMatches;
      visibleEdges = visibleEdges.filter((e) => nodeSet.has(e.source) && nodeSet.has(e.target));
    }

    // If hiding low-priority noise, also hide orphaned healthy low-severity nodes
    let visibleNodes = matchingNodes.filter((n) => nodeSet.has(n.id));
    if (this.filters.hideLowPriorityNoise) {
      const connected = new Set<string>();
      visibleEdges.forEach((e) => {
        connected.add(e.source);
        connected.add(e.target);
      });
      visibleNodes = visibleNodes.filter(
        (n) => connected.has(n.id) || n.attributes.severity !== 'low' || n.attributes.status !== 'healthy',
      );
      const finalSet = new Set(visibleNodes.map((n) => n.id));
      visibleEdges = visibleEdges.filter((e) => finalSet.has(e.source) && finalSet.has(e.target));
    }

    const visibleGraph: GraphData = {
      nodes: visibleNodes,
      edges: visibleEdges,
      collapsedNoiseCount: rawGraph.collapsedNoiseCount,
    };

    const nodeMap = new Map(visibleNodes.map((n) => [n.id, n]));
    const edgeMap = new Map(visibleEdges.map((e) => [e.id, e]));

    const degreeMap = computeDegreeMap(visibleNodes, visibleEdges);
    const maxDegree = Math.max(1, ...Array.from(degreeMap.values()).map((d) => d.degree));
    const communities = detectCommunities(visibleNodes, visibleEdges);

    const isolation =
      this.isolatedNodeId && nodeMap.has(this.isolatedNodeId)
        ? {
            centerId: this.isolatedNodeId,
            ...computeOneHopNeighborhood(this.isolatedNodeId, visibleEdges),
          }
        : null;

    const shortestPath =
      this.pathSourceId || this.pathTargetId
        ? findShortestPath(visibleNodes, visibleEdges, this.pathSourceId, this.pathTargetId, this.pathMode)
        : null;

    const stats: GraphViewStats = {
      rawNodeCount: rawGraph.nodes.length,
      rawEdgeCount: rawGraph.edges.length,
      rawEventCount: this.rawEvents.length,
      visibleNodeCount: visibleNodes.length,
      visibleEdgeCount: visibleEdges.length,
      collapsedNoiseCount: rawGraph.collapsedNoiseCount,
      compromisedCount: visibleNodes.filter((n) => n.attributes.status === 'compromised').length,
      activeEdgeCount: visibleEdges.filter((e) => e.attributes.isActive).length,
      communityCount: communities.communities.length,
    };

    return {
      rawGraph,
      visibleGraph,
      nodeMap,
      edgeMap,
      degreeMap,
      maxDegree,
      communities,
      shortestPath,
      isolation,
      layoutMode: this.layoutMode,
      hierarchyDirection: this.hierarchyDirection,
      radialCenterId: this.radialCenterId,
      showCommunities: this.showCommunities,
      showMinimap: this.showMinimap,
      selection: this.selection,
      filters: this.filters,
      stats,
      stream: this.stream,
      pulses: this.pulses,
      layoutVersion: this.layoutVersion,
      lastUpdateIncremental: this.lastUpdateIncremental,
      fitVersion: this.fitVersion,
      focusRequest: this.focusRequest,
    };
  }
}
