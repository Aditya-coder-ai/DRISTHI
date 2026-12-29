/**
 * Strict TypeScript contracts for the DRISHTI interactive Threat Graph module.
 */

export type NodeType =
  | 'attacker_ip'
  | 'honeypot_service'
  | 'honeytoken'
  | 'credential'
  | 'server'
  | 'user'
  | 'device';

export type EdgeType =
  | 'network_traffic'
  | 'login_attempt'
  | 'token_triggered'
  | 'lateral_pivot'
  | 'data_transfer';

export type EntityStatus = 'healthy' | 'warning' | 'compromised' | 'quarantined';
export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

export type LayoutMode = 'force' | 'hierarchical' | 'radial';
export type HierarchyDirection = 'LR' | 'TB';
export type ShortestPathMode = 'hops' | 'risk';
export type TimeWindowKey = '15m' | '1h' | '6h' | '24h' | '7d' | 'all';
export type StreamSourceMode = 'auto' | 'ws' | 'mock';

export interface NodeAttributes {
  status: EntityStatus;
  severity: SeverityLevel;
  riskScore: number;
  firstSeen: string;
  lastSeen: string;
  mitreTags?: string[];
  metadata: Record<string, unknown>;
}

export interface GraphNode {
  id: string;
  label: string;
  type: NodeType;
  attributes: NodeAttributes;
}

export interface SampleEventRecord {
  eventId: string;
  timestamp: string;
  summary: string;
  severity: SeverityLevel;
  protocol?: string;
  mitreTechnique?: string;
  weight: number;
  metadata?: Record<string, unknown>;
}

export interface EdgeAttributes {
  protocol?: string;
  isActive: boolean;
  isInferred?: boolean;
  severity: SeverityLevel;
  eventCount: number;
  firstSeen: string;
  lastSeen: string;
  mitreTechnique?: string;
  sampleEvents: SampleEventRecord[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: EdgeType;
  weight: number;
  attributes: EdgeAttributes;
}

export interface RawEntityHint {
  id: string;
  label: string;
  type: NodeType;
  status?: EntityStatus;
  severity?: SeverityLevel;
  riskScore?: number;
  mitreTags?: string[];
  metadata?: Record<string, unknown>;
}

/**
 * Unified input schema produced from JSON logs, REST payloads, WS frames,
 * or the standalone mock dataset.
 */
export interface RawSecurityEvent {
  eventId: string;
  timestamp: string;
  source: RawEntityHint;
  target: RawEntityHint;
  edgeType: EdgeType;
  weight?: number;
  protocol?: string;
  isActive?: boolean;
  isInferred?: boolean;
  severity: SeverityLevel;
  mitreTechnique?: string;
  summary: string;
  metadata?: Record<string, unknown>;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  collapsedNoiseCount: number;
}

export interface Point2D {
  x: number;
  y: number;
}

export interface FilterState {
  nodeTypes: Set<NodeType>;
  minSeverity: SeverityLevel;
  statuses: Set<EntityStatus>;
  minEdgeWeight: number;
  timeWindow: TimeWindowKey;
  search: string;
  hideLowPriorityNoise: boolean;
  collapseSingleHitScanners: boolean;
}

export interface ShortestPathState {
  sourceId: string;
  targetId: string;
  mode: ShortestPathMode;
  nodeIds: string[];
  edgeIds: string[];
  totalCost: number;
  found: boolean;
}

export interface CommunityResult {
  nodeCommunity: Map<string, number>;
  communities: Array<{
    id: number;
    label: string;
    nodeIds: string[];
    highestSeverity: SeverityLevel;
  }>;
}

export type SelectionTarget =
  | { kind: 'node'; id: string }
  | { kind: 'edge'; id: string }
  | null;

export interface PulseState {
  nodes: Map<string, number>;
  edges: Map<string, number>;
}

export interface GraphViewStats {
  rawNodeCount: number;
  rawEdgeCount: number;
  rawEventCount: number;
  visibleNodeCount: number;
  visibleEdgeCount: number;
  collapsedNoiseCount: number;
  compromisedCount: number;
  activeEdgeCount: number;
  communityCount: number;
}

export interface StreamStatus {
  mockPlaying: boolean;
  wsConnected: boolean;
  sourceLabel: string;
  liveEventCount: number;
  lastEventAt: string | null;
}

export const ALL_NODE_TYPES: readonly NodeType[] = [
  'attacker_ip',
  'honeypot_service',
  'honeytoken',
  'credential',
  'server',
  'user',
  'device',
] as const;

export const ALL_STATUSES: readonly EntityStatus[] = [
  'healthy',
  'warning',
  'compromised',
  'quarantined',
] as const;

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const NODE_TYPE_LABELS: Record<NodeType, string> = {
  attacker_ip: 'Attacker IP',
  honeypot_service: 'Honeypot',
  honeytoken: 'Honeytoken',
  credential: 'Credential',
  server: 'Server',
  user: 'User',
  device: 'Device',
};

export const NODE_TYPE_SHORT: Record<NodeType, string> = {
  attacker_ip: 'IP',
  honeypot_service: 'DEC',
  honeytoken: 'TOK',
  credential: 'CRD',
  server: 'SRV',
  user: 'USR',
  device: 'DEV',
};

export const EDGE_TYPE_LABELS: Record<EdgeType, string> = {
  network_traffic: 'Network Traffic',
  login_attempt: 'Login Attempt',
  token_triggered: 'Token Triggered',
  lateral_pivot: 'Lateral Pivot',
  data_transfer: 'Data Transfer',
};

export const STATUS_LABELS: Record<EntityStatus, string> = {
  healthy: 'Healthy',
  warning: 'Warning',
  compromised: 'Compromised',
  quarantined: 'Quarantined',
};

export const MAX_SAMPLE_EVENTS = 10;
