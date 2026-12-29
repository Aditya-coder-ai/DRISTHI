/**
 * Stage 1: Data ingestion, node deduplication, edge aggregation, and scanner-noise
 * collapsing pipeline, plus adapters for DRISHTI REST/WebSocket payloads.
 */

import type { BreadcrumbGraph, Incident, WsEvent } from '../../../dashboard/types';
import {
  MAX_SAMPLE_EVENTS,
  SEVERITY_RANK,
  type EdgeType,
  type EntityStatus,
  type GraphData,
  type GraphEdge,
  type GraphNode,
  type NodeType,
  type RawEntityHint,
  type RawSecurityEvent,
  type SampleEventRecord,
  type SeverityLevel,
} from '../types/graph';

const STATUS_RANK: Record<EntityStatus, number> = {
  healthy: 1,
  warning: 2,
  quarantined: 3,
  compromised: 4,
};

function mergeSeverity(a: SeverityLevel, b: SeverityLevel): SeverityLevel {
  return SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a;
}

function mergeStatus(a: EntityStatus, b: EntityStatus): EntityStatus {
  return STATUS_RANK[b] > STATUS_RANK[a] ? b : a;
}

function minIso(a: string, b: string): string {
  return new Date(b).getTime() < new Date(a).getTime() ? b : a;
}

function maxIso(a: string, b: string): string {
  return new Date(b).getTime() > new Date(a).getTime() ? b : a;
}

function deriveStatus(severity: SeverityLevel, hint?: EntityStatus): EntityStatus {
  if (hint) return hint;
  if (severity === 'critical') return 'compromised';
  if (severity === 'high' || severity === 'medium') return 'warning';
  return 'healthy';
}

function deriveRiskScore(severity: SeverityLevel, hint?: number): number {
  if (typeof hint === 'number' && Number.isFinite(hint)) {
    return Math.max(0, Math.min(100, Math.round(hint)));
  }
  if (severity === 'critical') return 90;
  if (severity === 'high') return 72;
  if (severity === 'medium') return 48;
  return 16;
}

function mergeTags(existing?: string[], incoming?: string[]): string[] | undefined {
  if (!existing?.length && !incoming?.length) return undefined;
  const set = new Set<string>([...(existing || []), ...(incoming || [])]);
  return Array.from(set).sort();
}

function upsertNode(
  map: Map<string, GraphNode>,
  hint: RawEntityHint,
  timestamp: string,
  eventSeverity: SeverityLevel,
  mitreTechnique?: string,
): void {
  const existing = map.get(hint.id);
  const nextSeverity = hint.severity ?? eventSeverity;
  const nextStatus = deriveStatus(nextSeverity, hint.status);
  const nextRisk = deriveRiskScore(nextSeverity, hint.riskScore);
  const incomingTags = [
    ...(hint.mitreTags || []),
    ...(mitreTechnique ? [mitreTechnique] : []),
  ];

  if (!existing) {
    map.set(hint.id, {
      id: hint.id,
      label: hint.label || hint.id,
      type: hint.type,
      attributes: {
        status: nextStatus,
        severity: nextSeverity,
        riskScore: nextRisk,
        firstSeen: timestamp,
        lastSeen: timestamp,
        mitreTags: incomingTags.length ? Array.from(new Set(incomingTags)).sort() : undefined,
        metadata: { ...(hint.metadata || {}) },
      },
    });
    return;
  }

  existing.label = existing.label || hint.label || hint.id;
  existing.attributes.status = mergeStatus(existing.attributes.status, nextStatus);
  existing.attributes.severity = mergeSeverity(existing.attributes.severity, nextSeverity);
  existing.attributes.riskScore = Math.max(existing.attributes.riskScore, nextRisk);
  existing.attributes.firstSeen = minIso(existing.attributes.firstSeen, timestamp);
  existing.attributes.lastSeen = maxIso(existing.attributes.lastSeen, timestamp);
  existing.attributes.mitreTags = mergeTags(existing.attributes.mitreTags, incomingTags);
  if (hint.metadata) {
    existing.attributes.metadata = { ...existing.attributes.metadata, ...hint.metadata };
  }
}

export interface IngestOptions {
  collapseSingleHitScanners?: boolean;
}

export function ingestSecurityEvents(
  rawEvents: readonly RawSecurityEvent[],
  options: IngestOptions = {},
): GraphData {
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();

  for (const ev of rawEvents) {
    if (!ev.source?.id || !ev.target?.id) continue;
    if (ev.source.id === ev.target.id) continue;

    const ts = ev.timestamp || new Date().toISOString();
    const sev = ev.severity || 'low';
    const weight = typeof ev.weight === 'number' && Number.isFinite(ev.weight) && ev.weight > 0 ? ev.weight : 1;

    upsertNode(nodeMap, ev.source, ts, sev, ev.mitreTechnique);
    upsertNode(nodeMap, ev.target, ts, sev, ev.mitreTechnique);

    const edgeKey = `${ev.source.id}::${ev.target.id}::${ev.edgeType}`;
    const sample: SampleEventRecord = {
      eventId: ev.eventId,
      timestamp: ts,
      summary: ev.summary,
      severity: sev,
      protocol: ev.protocol,
      mitreTechnique: ev.mitreTechnique,
      weight,
      metadata: ev.metadata,
    };

    const existing = edgeMap.get(edgeKey);
    if (!existing) {
      edgeMap.set(edgeKey, {
        id: edgeKey,
        source: ev.source.id,
        target: ev.target.id,
        type: ev.edgeType,
        weight,
        attributes: {
          protocol: ev.protocol,
          isActive: Boolean(ev.isActive),
          isInferred: Boolean(ev.isInferred),
          severity: sev,
          eventCount: 1,
          firstSeen: ts,
          lastSeen: ts,
          mitreTechnique: ev.mitreTechnique,
          sampleEvents: [sample],
        },
      });
    } else {
      existing.weight += weight;
      existing.attributes.eventCount += 1;
      existing.attributes.isActive = existing.attributes.isActive || Boolean(ev.isActive);
      existing.attributes.isInferred = Boolean(existing.attributes.isInferred) && Boolean(ev.isInferred);
      existing.attributes.severity = mergeSeverity(existing.attributes.severity, sev);
      existing.attributes.firstSeen = minIso(existing.attributes.firstSeen, ts);
      existing.attributes.lastSeen = maxIso(existing.attributes.lastSeen, ts);
      if (!existing.attributes.protocol && ev.protocol) {
        existing.attributes.protocol = ev.protocol;
      }
      if (!existing.attributes.mitreTechnique && ev.mitreTechnique) {
        existing.attributes.mitreTechnique = ev.mitreTechnique;
      }
      existing.attributes.sampleEvents = [sample, ...existing.attributes.sampleEvents]
        .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
        .slice(0, MAX_SAMPLE_EVENTS);
    }
  }

  let nodes = Array.from(nodeMap.values());
  let edges = Array.from(edgeMap.values());
  let collapsedNoiseCount = 0;

  if (options.collapseSingleHitScanners) {
    const collapsed = collapseNoiseScanners(nodes, edges);
    nodes = collapsed.nodes;
    edges = collapsed.edges;
    collapsedNoiseCount = collapsed.collapsedNoiseCount;
  }

  return { nodes, edges, collapsedNoiseCount };
}

/**
 * Collapses single-hit low-severity scanner IPs pointing to the same target
 * into one summary cluster node per target so high-signal chains stay readable.
 */
function collapseNoiseScanners(nodes: GraphNode[], edges: GraphEdge[]): GraphData {
  const incidentEdges = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    const srcList = incidentEdges.get(e.source) || [];
    srcList.push(e);
    incidentEdges.set(e.source, srcList);
    const dstList = incidentEdges.get(e.target) || [];
    dstList.push(e);
    incidentEdges.set(e.target, dstList);
  }

  const noiseCandidatesByTarget = new Map<string, Array<{ node: GraphNode; edge: GraphEdge }>>();
  const removedNodeIds = new Set<string>();
  const removedEdgeIds = new Set<string>();

  for (const node of nodes) {
    if (node.type !== 'attacker_ip') continue;
    if (node.attributes.severity !== 'low') continue;
    const touched = incidentEdges.get(node.id) || [];
    if (touched.length !== 1) continue;
    const edge = touched[0];
    if (edge.source !== node.id || edge.attributes.eventCount > 1 || edge.attributes.severity !== 'low') continue;
    const bucket = noiseCandidatesByTarget.get(edge.target) || [];
    bucket.push({ node, edge });
    noiseCandidatesByTarget.set(edge.target, bucket);
  }

  const clusterNodes: GraphNode[] = [];
  const clusterEdges: GraphEdge[] = [];
  let collapsedNoiseCount = 0;

  for (const [targetId, items] of noiseCandidatesByTarget.entries()) {
    if (items.length < 2) continue;
    collapsedNoiseCount += items.length;
    for (const item of items) {
      removedNodeIds.add(item.node.id);
      removedEdgeIds.add(item.edge.id);
    }

    const firstSeen = items.reduce(
      (acc, it) => minIso(acc, it.node.attributes.firstSeen),
      items[0].node.attributes.firstSeen,
    );
    const lastSeen = items.reduce(
      (acc, it) => maxIso(acc, it.node.attributes.lastSeen),
      items[0].node.attributes.lastSeen,
    );
    const sampleEvents = items
      .flatMap((it) => it.edge.attributes.sampleEvents)
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, MAX_SAMPLE_EVENTS);

    const clusterId = `noise-group::${targetId}`;
    const sampleIps = items.slice(0, 6).map((it) => it.node.label);

    clusterNodes.push({
      id: clusterId,
      label: `Scanners (${items.length})`,
      type: 'attacker_ip',
      attributes: {
        status: 'healthy',
        severity: 'low',
        riskScore: 12,
        firstSeen,
        lastSeen,
        mitreTags: ['T1595'],
        metadata: {
          isNoiseCluster: true,
          collapsedCount: items.length,
          sampleIps,
          targetAsset: targetId,
        },
      },
    });

    clusterEdges.push({
      id: `${clusterId}::${targetId}::network_traffic`,
      source: clusterId,
      target: targetId,
      type: 'network_traffic',
      weight: items.reduce((sum, it) => sum + it.edge.weight, 0),
      attributes: {
        protocol: items[0].edge.attributes.protocol,
        isActive: false,
        isInferred: false,
        severity: 'low',
        eventCount: items.length,
        firstSeen,
        lastSeen,
        mitreTechnique: 'T1595',
        sampleEvents,
      },
    });
  }

  return {
    nodes: [...nodes.filter((n) => !removedNodeIds.has(n.id)), ...clusterNodes],
    edges: [...edges.filter((e) => !removedEdgeIds.has(e.id)), ...clusterEdges],
    collapsedNoiseCount,
  };
}

function mapAssetNodeType(assetType: string | undefined): NodeType {
  const s = (assetType || '').toLowerCase();
  if (s.includes('honeypot') || s.includes('decoy') || s.includes('ssh') || s.includes('ftp') || s.includes('http')) {
    return 'honeypot_service';
  }
  return 'server';
}

function mapIncidentSeverity(raw: string): SeverityLevel {
  const s = raw.trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'suspicious' || s === 'medium') return 'medium';
  return 'low';
}

export function adaptBreadcrumbGraphToEvents(graph: BreadcrumbGraph): RawSecurityEvent[] {
  const nodeLookup = new Map(graph.nodes.map((n) => [n.asset_id, n]));
  const events: RawSecurityEvent[] = [];

  for (const edge of graph.edges) {
    const srcNode = nodeLookup.get(edge.source_asset_id);
    const dstNode = nodeLookup.get(edge.target_asset_id);
    const isTriggered = edge.status === 'triggered';
    const severity: SeverityLevel = isTriggered ? 'critical' : edge.status === 'active' ? 'medium' : 'low';
    const tokenId = edge.honeytoken_id || `ht-${edge.id}`;
    const tokenHint: RawEntityHint = {
      id: tokenId,
      label: edge.token_value_masked || tokenId,
      type: 'honeytoken',
      status: isTriggered ? 'compromised' : edge.status === 'revoked' ? 'quarantined' : 'healthy',
      severity: isTriggered ? 'critical' : 'medium',
      riskScore: isTriggered ? 94 : 45,
      metadata: { placementPath: edge.placement_path, tokenType: edge.honeytoken_type || 'canary' },
    };
    const srcHint: RawEntityHint = {
      id: edge.source_asset_id,
      label: srcNode?.name || edge.source_asset_id,
      type: mapAssetNodeType(srcNode?.asset_type || srcNode?.service || edge.source_asset_id),
      status: isTriggered ? 'warning' : 'healthy',
      severity: isTriggered ? 'high' : 'low',
      metadata: { environment: srcNode?.environment || 'unknown', service: srcNode?.service || 'decoy' },
    };
    const dstHint: RawEntityHint = {
      id: edge.target_asset_id,
      label: dstNode?.name || edge.target_asset_id,
      type: mapAssetNodeType(dstNode?.asset_type || dstNode?.service || edge.target_asset_id),
      status: isTriggered ? 'compromised' : 'healthy',
      severity: isTriggered ? 'critical' : 'low',
      metadata: { environment: dstNode?.environment || 'unknown', service: dstNode?.service || 'decoy' },
    };
    const ts = edge.last_triggered_at || edge.created_at || new Date().toISOString();
    events.push({
      eventId: `bc-src-${edge.id}`,
      timestamp: ts,
      source: srcHint,
      target: tokenHint,
      edgeType: isTriggered ? 'token_triggered' : 'lateral_pivot',
      severity,
      weight: Math.max(2, edge.trigger_count * 4 + 2),
      protocol: (srcNode?.service || 'DECOY').toUpperCase(),
      isActive: isTriggered,
      isInferred: edge.status === 'revoked',
      mitreTechnique: isTriggered ? 'T1552.001' : undefined,
      summary: `${edge.placement_path} (${edge.status}, ${edge.trigger_count} triggers)`,
    });
    events.push({
      eventId: `bc-dst-${edge.id}`,
      timestamp: ts,
      source: tokenHint,
      target: dstHint,
      edgeType: isTriggered ? 'lateral_pivot' : 'network_traffic',
      severity: isTriggered ? 'high' : 'low',
      weight: Math.max(1, edge.trigger_count * 3 + 1),
      protocol: (dstNode?.service || 'DECOY').toUpperCase(),
      isActive: isTriggered,
      isInferred: !isTriggered,
      mitreTechnique: isTriggered ? 'T1021' : undefined,
      summary: `Cross-service bait link to ${dstHint.label}`,
    });
  }

  return events;
}

export function adaptIncidentsToEvents(incidents: Incident[]): RawSecurityEvent[] {
  const events: RawSecurityEvent[] = [];
  for (const inc of incidents) {
    const sev = mapIncidentSeverity(inc.severity);
    const attackerHint: RawEntityHint = {
      id: inc.attacker_ip,
      label: inc.attacker_ip,
      type: 'attacker_ip',
      status: sev === 'critical' ? 'compromised' : sev === 'low' ? 'healthy' : 'warning',
      severity: sev,
      riskScore: Math.round(inc.risk_score),
      mitreTags: inc.mitre_techniques,
      metadata: { incidentId: inc.id, status: inc.status, eventCount: inc.event_count },
    };
    const assets = inc.assets_touched.length ? inc.assets_touched : ['decoy-ingress'];
    const firstAsset = assets[0];
    events.push({
      eventId: `inc-${inc.id}-0`,
      timestamp: inc.last_seen_at || inc.updated_at,
      source: attackerHint,
      target: {
        id: firstAsset,
        label: firstAsset,
        type: 'honeypot_service',
        status: sev === 'critical' ? 'compromised' : sev === 'low' ? 'healthy' : 'warning',
        severity: sev,
      },
      edgeType: sev === 'low' ? 'network_traffic' : 'login_attempt',
      severity: sev,
      weight: Math.max(2, Math.min(24, inc.event_count)),
      isActive: inc.status === 'open' || inc.status === 'investigating',
      mitreTechnique: inc.mitre_techniques[0],
      summary: inc.summary,
    });
    for (let i = 1; i < assets.length; i++) {
      events.push({
        eventId: `inc-${inc.id}-${i}`,
        timestamp: inc.last_seen_at || inc.updated_at,
        source: { id: assets[i - 1], label: assets[i - 1], type: 'honeypot_service' },
        target: { id: assets[i], label: assets[i], type: 'honeypot_service' },
        edgeType: 'lateral_pivot',
        severity: sev,
        weight: Math.max(2, Math.round(inc.event_count / assets.length)),
        isActive: inc.status === 'open' || inc.status === 'investigating',
        isInferred: true,
        mitreTechnique: inc.mitre_techniques[i] || 'T1021',
        summary: `Correlated incident pivot (${inc.id})`,
      });
    }
  }
  return events;
}

export function adaptWsEventToSecurityEvents(ev: WsEvent): RawSecurityEvent[] {
  const ts = ev.item.timestamp || new Date().toISOString();
  if (ev.type === 'LATERAL_MOVEMENT_DETECTED') {
    const src = String(ev.data.source_asset_id || 'ssh-decoy-01');
    const dst = String(ev.data.target_asset_id || 'db-decoy-01');
    return [
      {
        eventId: `ws-lat-${ev.item.id}`,
        timestamp: ts,
        source: { id: src, label: src, type: 'honeypot_service', status: 'warning', severity: 'high' },
        target: { id: dst, label: dst, type: 'honeypot_service', status: 'compromised', severity: 'critical' },
        edgeType: 'lateral_pivot',
        severity: mapIncidentSeverity(ev.item.severity),
        weight: 8,
        protocol: ev.item.service,
        isActive: true,
        mitreTechnique: 'T1021',
        summary: ev.item.message,
      },
    ];
  }
  if (ev.type === 'NEW_ALERT') {
    const srcIp = ev.data.source_ip || '198.51.100.99';
    const asset = ev.data.asset_id || 'web-decoy-01';
    const sev = mapIncidentSeverity(ev.data.severity);
    return [
      {
        eventId: `ws-alt-${ev.data.alert_id}`,
        timestamp: ts,
        source: {
          id: srcIp,
          label: srcIp,
          type: 'attacker_ip',
          severity: sev,
          riskScore: Math.round(ev.data.risk_score),
        },
        target: {
          id: asset,
          label: asset,
          type: 'honeypot_service',
          severity: sev,
        },
        edgeType: ev.data.threat_category.toUpperCase() === 'HONEYTOKEN' ? 'token_triggered' : 'login_attempt',
        severity: sev,
        weight: Math.max(3, Math.round((ev.data.event_count || 2) * 2)),
        protocol: ev.data.threat_category.toUpperCase(),
        isActive: sev === 'critical' || sev === 'high',
        mitreTechnique: ev.data.mitre_techniques[0]?.technique_id,
        summary: ev.data.title,
      },
    ];
  }
  if (ev.type === 'NEW_EVENT') {
    const srcIp = typeof ev.data.source_ip === 'string' ? ev.data.source_ip : '192.0.2.201';
    const asset = typeof ev.data.asset_id === 'string' ? ev.data.asset_id : 'ssh-decoy-01';
    const sev = mapIncidentSeverity(ev.item.severity);
    const edgeType: EdgeType =
      String(ev.data.event_type || '').includes('token')
        ? 'token_triggered'
        : String(ev.data.event_type || '').includes('login')
          ? 'login_attempt'
          : 'network_traffic';
    return [
      {
        eventId: `ws-evt-${ev.item.id}`,
        timestamp: ts,
        source: { id: srcIp, label: srcIp, type: 'attacker_ip', severity: sev },
        target: { id: asset, label: asset, type: 'honeypot_service', severity: sev },
        edgeType,
        severity: sev,
        weight: sev === 'critical' ? 6 : sev === 'high' ? 4 : 1,
        protocol: ev.item.service,
        isActive: sev === 'critical' || sev === 'high',
        summary: ev.item.message,
      },
    ];
  }
  return [];
}
