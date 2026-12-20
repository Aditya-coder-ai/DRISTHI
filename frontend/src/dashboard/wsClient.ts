/**
 * Tenant-scoped WebSocket telemetry client for the SOC dashboard.
 * Uses capped exponential backoff with jitter, heartbeat pings,
 * strict tenant-frame filtering, and clean teardown.
 */

import { formatTime, maskIp, pickFirstMitre, sanitizeText } from '../lib/bridgeCore';
import type { Incident, IncidentSeverity, LiveTelemetryItem, RLDecision, WsEvent } from './types';
import { normalizeServiceLabel } from './ui';

const BASE_DELAY_MS = 1000;
const MAX_DELAY_MS = 30_000;
const HEARTBEAT_MS = 25_000;

function computeBackoffWithJitter(attempt: number): number {
  const exp = Math.min(MAX_DELAY_MS, BASE_DELAY_MS * Math.pow(2, attempt));
  const jitter = 0.7 + Math.random() * 0.6;
  return Math.round(exp * jitter);
}

function toSeverity(raw: unknown, fallback: IncidentSeverity = 'SUSPICIOUS'): IncidentSeverity {
  const s = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'SUSPICIOUS' || s === 'NOISE') return s;
  return fallback;
}

export function parseDashboardWsFrame(raw: string, expectedTenantId: string): WsEvent | null {
  if (!raw || raw.trim().toLowerCase() === 'pong') return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const frame = parsed as Record<string, unknown>;
  const type = typeof frame.type === 'string' ? frame.type : '';
  const data =
    frame.data && typeof frame.data === 'object' && !Array.isArray(frame.data)
      ? (frame.data as Record<string, unknown>)
      : frame;

  // Defense-in-depth tenant isolation check
  const frameTenant =
    typeof data.tenant_id === 'string' && data.tenant_id.trim()
      ? data.tenant_id.trim()
      : typeof frame.tenant_id === 'string' && frame.tenant_id.trim()
        ? frame.tenant_id.trim()
        : '';
  if (frameTenant && frameTenant !== expectedTenantId) {
    return null;
  }

  const ts = typeof data.timestamp === 'string' ? data.timestamp : new Date().toISOString();
  const id = sanitizeText(data.event_id ?? data.decision_id ?? data.incident_id ?? data.id, `ws-${Date.now()}`, 24);

  if (type === 'NEW_EVENT') {
    const ip = maskIp(data.source_ip) || sanitizeText(data.source_ip, 'ip', 18);
    const evt = sanitizeText(data.event_type, 'event', 28);
    const asset = sanitizeText(data.asset_id ?? data.source_service, 'decoy', 18);
    const sev = toSeverity(data.alert_tier ?? data.severity, 'SUSPICIOUS');
    const item: LiveTelemetryItem = {
      id,
      timestamp: ts,
      type: 'NEW_EVENT',
      severity: sev,
      service: normalizeServiceLabel(String(data.source_service ?? asset)),
      message: `${ip} ${asset} · ${evt}`,
    };
    return { type: 'NEW_EVENT', data, item };
  }

  if (type === 'LATERAL_MOVEMENT_DETECTED') {
    const src = sanitizeText(data.source_asset_id, 'decoy-a', 18);
    const dst = sanitizeText(data.target_asset_id, 'decoy-b', 18);
    const mitre = pickFirstMitre(data.mitre_techniques);
    const sev = toSeverity(data.severity, 'CRITICAL');
    const item: LiveTelemetryItem = {
      id,
      timestamp: typeof data.detected_at === 'string' ? data.detected_at : ts,
      type: 'LATERAL_MOVEMENT_DETECTED',
      severity: sev,
      service: 'DB',
      message: mitre ? `${src} → ${dst} · ${mitre}` : `${src} → ${dst} lateral pivot`,
    };
    return { type: 'LATERAL_MOVEMENT_DETECTED', data, item };
  }

  if (type === 'incident.created' || type === 'incident.updated') {
    const inc: Incident = {
      id: typeof data.id === 'string' ? data.id : id,
      tenant_id: expectedTenantId,
      attacker_ip: typeof data.attacker_ip === 'string' ? data.attacker_ip : '—',
      status: (typeof data.status === 'string' ? data.status : 'open') as Incident['status'],
      severity: toSeverity(data.severity, 'HIGH'),
      risk_score: typeof data.risk_score === 'number' ? data.risk_score : 0,
      mitre_techniques: Array.isArray(data.mitre_techniques) ? data.mitre_techniques.map(String) : [],
      assets_touched: Array.isArray(data.assets_touched) ? data.assets_touched.map(String) : [],
      honeytokens_used: Array.isArray(data.honeytokens_used) ? data.honeytokens_used.map(String) : [],
      event_count: typeof data.event_count === 'number' ? data.event_count : 1,
      highest_webhook_tier: typeof data.highest_webhook_tier === 'string' ? data.highest_webhook_tier : null,
      summary: sanitizeText(data.summary, 'Incident updated', 160),
      first_seen_at: typeof data.first_seen_at === 'string' ? data.first_seen_at : ts,
      last_seen_at: typeof data.last_seen_at === 'string' ? data.last_seen_at : ts,
      created_at: typeof data.created_at === 'string' ? data.created_at : ts,
      updated_at: typeof data.updated_at === 'string' ? data.updated_at : ts,
    };
    const item: LiveTelemetryItem = {
      id: `${type}-${inc.id}-${Date.now()}`,
      timestamp: inc.updated_at,
      type,
      severity: inc.severity,
      service: normalizeServiceLabel(inc.assets_touched[0] || 'decoy'),
      message: `${inc.id} · ${inc.severity} · ${sanitizeText(inc.summary, 'updated', 48)}`,
    };
    return { type, data: inc, item };
  }

  if (type === 'rl.action_selected') {
    const executedAction = sanitizeText(data.action ?? data.executed_action, 'OBSERVE_PASSIVE', 32);
    const recommendedAction = sanitizeText(data.recommended_action, executedAction, 32);
    const mode = (typeof data.execution_mode === 'string' ? data.execution_mode : 'shadow') as RLDecision['execution_mode'];
    const rawIneligible =
      data.ineligible_reasons && typeof data.ineligible_reasons === 'object' && !Array.isArray(data.ineligible_reasons)
        ? (data.ineligible_reasons as Record<string, unknown>)
        : {};
    const ineligible_reasons: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawIneligible)) {
      ineligible_reasons[k] = sanitizeText(v, 'guardrail', 64);
    }
    const decision: RLDecision = {
      decision_id: typeof data.decision_id === 'string' ? data.decision_id : id,
      tenant_id: expectedTenantId,
      session_id: sanitizeText(data.session_id, 'sess', 32),
      asset_id: typeof data.asset_id === 'string' ? data.asset_id : null,
      service: normalizeServiceLabel(String(data.asset_id ?? 'decoy')),
      policy_version: sanitizeText(data.policy_version, 'linucb-v2', 24),
      policy_type: sanitizeText(data.policy_type, 'linucb_v2', 24),
      execution_mode: mode,
      recommended_action_id: typeof data.recommended_action_id === 'number' ? data.recommended_action_id : 0,
      recommended_action: recommendedAction,
      executed_action_id: typeof data.action_id === 'number' ? data.action_id : 0,
      executed_action: executedAction,
      guardrail_override: Boolean(data.guardrail_override),
      guardrail_reason: typeof data.guardrail_reason === 'string' ? sanitizeText(data.guardrail_reason, '', 80) : null,
      ineligible_reasons,
      action_scores: {},
      confidence: typeof data.confidence === 'number' ? data.confidence : 0,
      reasoning: sanitizeText(data.reasoning, 'Adaptive policy decision logged.', 180),
      created_at: ts,
    };
    const item: LiveTelemetryItem = {
      id: decision.decision_id,
      timestamp: formatTime(ts) ? ts : new Date().toISOString(),
      type: 'rl.action_selected',
      severity: decision.execution_mode === 'active' ? 'HIGH' : 'SUSPICIOUS',
      service: decision.service,
      message: `${decision.policy_version} ${decision.execution_mode} · ${decision.recommended_action}`,
    };
    return { type: 'rl.action_selected', data: decision, item };
  }

  return null;
}

export class DashboardWsClient {
  private ws: WebSocket | null = null;
  private reconnectTimer = 0;
  private heartbeatTimer = 0;
  private attempts = 0;
  private closed = true;
  private wsBase = '';
  private tenantId = '';
  private readonly onEvent: (event: WsEvent) => void;

  constructor(onEvent: (event: WsEvent) => void) {
    this.onEvent = onEvent;
  }

  connect(wsBase: string, tenantId: string): void {
    this.close();
    if (!wsBase || !tenantId) return;
    this.closed = false;
    this.wsBase = wsBase;
    this.tenantId = tenantId;
    this.attempts = 0;
    this.openSocket();
  }

  close(): void {
    this.closed = true;
    this.clearTimers();
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      try {
        sock.close(1000, 'tenant_switch_or_unmount');
      } catch {
        // Ignore already closed socket.
      }
    }
  }

  private openSocket(): void {
    if (this.closed) return;
    const url = `${this.wsBase}/ws/events?tenant_id=${encodeURIComponent(this.tenantId)}`;
    let sock: WebSocket;
    try {
      sock = new WebSocket(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = sock;

    sock.onopen = () => {
      if (this.closed || this.ws !== sock) return;
      this.attempts = 0;
      this.startHeartbeat();
    };

    sock.onmessage = (ev) => {
      if (this.closed || this.ws !== sock || typeof ev.data !== 'string') return;
      const parsed = parseDashboardWsFrame(ev.data, this.tenantId);
      if (parsed) this.onEvent(parsed);
    };

    sock.onerror = () => {
      // onclose drives reconnection.
    };

    sock.onclose = () => {
      if (this.ws === sock) this.ws = null;
      if (this.heartbeatTimer) {
        window.clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = 0;
      }
      if (!this.closed) this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer) return;
    const delay = computeBackoffWithJitter(this.attempts);
    this.attempts += 1;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = 0;
      if (!this.closed) this.openSocket();
    }, delay);
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer) window.clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = window.setInterval(() => {
      if (
        this.closed ||
        !this.ws ||
        this.ws.readyState !== WebSocket.OPEN ||
        document.visibilityState !== 'visible'
      ) {
        return;
      }
      try {
        this.ws.send('ping');
      } catch {
        // Handled by socket close/error listeners.
      }
    }, HEARTBEAT_MS);
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = 0;
    }
    if (this.heartbeatTimer) {
      window.clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = 0;
    }
  }
}
