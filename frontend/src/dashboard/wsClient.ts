/**
 * Tenant-scoped WebSocket telemetry client for the SOC dashboard.
 * Uses capped exponential backoff with jitter, heartbeat pings,
 * strict tenant-frame filtering, and clean teardown.
 */

import { clearStoredApiKey, formatTime, getStoredApiKey, maskIp, pickFirstMitre, sanitizeText } from '../lib/bridgeCore';
import { redactIntelText, redactIntelValue } from './redaction';
import type {
  AlertMitreTechnique,
  Incident,
  IncidentSeverity,
  LiveTelemetryItem,
  RLDecision,
  SecurityAlert,
  WsEvent,
} from './types';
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

  if (type === 'NEW_ALERT') {
    const alertId = typeof data.alert_id === 'string' && data.alert_id.trim() ? data.alert_id.trim() : '';
    const title = typeof data.title === 'string' ? redactIntelText(data.title, '', 140) : '';
    const category = typeof data.threat_category === 'string' ? data.threat_category.trim().toUpperCase() : '';
    if (!alertId || (!title && !category)) {
      return null;
    }
    const rawSev = typeof data.severity === 'string' ? data.severity.trim().toLowerCase() : 'medium';
    const validSev = rawSev === 'critical' || rawSev === 'high' || rawSev === 'medium' || rawSev === 'low' ? rawSev : 'medium';
    const telemetrySev: IncidentSeverity =
      validSev === 'critical' ? 'CRITICAL' : validSev === 'high' ? 'HIGH' : validSev === 'medium' ? 'SUSPICIOUS' : 'NOISE';
    const sourceIp = typeof data.source_ip === 'string' && data.source_ip.trim() ? data.source_ip.trim() : null;
    const rawMitre = Array.isArray(data.mitre_techniques) ? data.mitre_techniques : [];
    const mitreTechniques: AlertMitreTechnique[] = rawMitre
      .filter((m): m is Record<string, unknown> => Boolean(m && typeof m === 'object' && !Array.isArray(m)))
      .map((m) => ({
        technique_id: typeof m.technique_id === 'string' ? redactIntelText(m.technique_id, '', 24) : undefined,
        name: typeof m.name === 'string' ? redactIntelText(m.name, '', 80) : undefined,
        technique_name: typeof m.technique_name === 'string' ? redactIntelText(m.technique_name, '', 80) : undefined,
        tactic: typeof m.tactic === 'string' ? redactIntelText(m.tactic, '', 48) : undefined,
        confidence: typeof m.confidence === 'number' ? m.confidence : undefined,
      }));
    const rawEvidence =
      data.evidence && typeof data.evidence === 'object' && !Array.isArray(data.evidence)
        ? (redactIntelValue(data.evidence) as Record<string, unknown>)
        : {};
    const alert: SecurityAlert = {
      alert_id: alertId,
      tenant_id: expectedTenantId,
      title: title || `${category || 'SECURITY'} alert`,
      threat_category: category || 'SSH',
      severity: validSev,
      risk_score: typeof data.risk_score === 'number' && Number.isFinite(data.risk_score) ? data.risk_score : 0,
      confidence: typeof data.confidence === 'number' && Number.isFinite(data.confidence) ? data.confidence : 0,
      description: redactIntelText(data.description, title || 'Rule detection triggered.', 320),
      summary: data.summary ? redactIntelText(data.summary, '', 512) : null,
      source_ip: sourceIp,
      asset_id: typeof data.asset_id === 'string' ? data.asset_id : null,
      session_id: typeof data.session_id === 'string' ? data.session_id : null,
      attacker_id: typeof data.attacker_id === 'string' ? data.attacker_id : null,
      related_event_ids: Array.isArray(data.related_event_ids) ? data.related_event_ids.map(String) : [],
      mitre_techniques: mitreTechniques,
      evidence: rawEvidence,
      recommended_actions: Array.isArray(data.recommended_actions)
        ? data.recommended_actions.map((a) => redactIntelText(a, '', 200)).filter(Boolean)
        : [],
      status: typeof data.status === 'string' ? data.status.toLowerCase() : 'new',
      created_at: typeof data.created_at === 'string' ? data.created_at : ts,
      updated_at: typeof data.updated_at === 'string' ? data.updated_at : ts,
      event_count: typeof data.event_count === 'number' ? data.event_count : undefined,
    };
    const maskedSource = sourceIp ? maskIp(sourceIp) || sanitizeText(sourceIp, 'ip', 18) : 'ip';
    const item: LiveTelemetryItem = {
      id: `alt-${alert.alert_id}`,
      timestamp: alert.updated_at || ts,
      type: 'NEW_ALERT',
      severity: telemetrySev,
      service: normalizeServiceLabel(alert.threat_category || alert.asset_id || 'decoy'),
      message: `${maskedSource} · ${sanitizeText(alert.title, 'Rule alert', 48)}`,
    };
    return { type: 'NEW_ALERT', data: alert, item };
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
  private authed = false;
  private wsBase = '';
  private tenantId = '';
  private apiKey = '';
  private readonly onEvent: (event: WsEvent) => void;
  private readonly onAuthFailure?: (code: 4401 | 4403) => void;

  constructor(
    onEvent: (event: WsEvent) => void,
    onAuthFailure?: (code: 4401 | 4403) => void,
  ) {
    this.onEvent = onEvent;
    this.onAuthFailure = onAuthFailure;
  }

  connect(wsBase: string, tenantId: string, apiKey?: string): void {
    this.close();
    if (!wsBase || !tenantId) return;
    this.closed = false;
    this.authed = false;
    this.wsBase = wsBase;
    this.tenantId = tenantId;
    this.apiKey = (apiKey ?? '').trim();
    this.attempts = 0;
    this.openSocket();
  }

  close(): void {
    this.closed = true;
    this.authed = false;
    this.apiKey = '';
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

  private resolveActiveKey(): string {
    return this.apiKey || getStoredApiKey();
  }

  private openSocket(): void {
    if (this.closed) return;
    const activeKey = this.resolveActiveKey();
    if (!activeKey) {
      this.closed = true;
      this.clearTimers();
      this.onAuthFailure?.(4401);
      return;
    }
    const url = `${this.wsBase}/ws/events?tenant_id=${encodeURIComponent(this.tenantId)}`;
    let sock: WebSocket;
    try {
      sock = new WebSocket(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = sock;
    this.authed = false;

    sock.onopen = () => {
      if (this.closed || this.ws !== sock) return;
      const keyForAuth = this.resolveActiveKey();
      if (!keyForAuth) {
        this.closed = true;
        this.clearTimers();
        try {
          sock.close(1000, 'missing_api_key');
        } catch {
          // Ignore close errors.
        }
        this.onAuthFailure?.(4401);
        return;
      }
      try {
        sock.send(
          JSON.stringify({
            type: 'auth',
            api_key: keyForAuth,
            tenant_id: this.tenantId,
          }),
        );
      } catch {
        // onclose drives retry or fallback.
      }
    };

    sock.onmessage = (ev) => {
      if (this.closed || this.ws !== sock || typeof ev.data !== 'string') return;
      if (!this.authed) {
        let parsedAuth: unknown;
        try {
          parsedAuth = JSON.parse(ev.data);
        } catch {
          return;
        }
        if (
          parsedAuth &&
          typeof parsedAuth === 'object' &&
          !Array.isArray(parsedAuth) &&
          (parsedAuth as Record<string, unknown>).type === 'auth_ok'
        ) {
          const ackTenant = (parsedAuth as Record<string, unknown>).tenant_id;
          if (typeof ackTenant === 'string' && ackTenant.trim() && ackTenant.trim() !== this.tenantId) {
            this.closed = true;
            this.clearTimers();
            clearStoredApiKey();
            try {
              sock.close(1000, 'tenant_mismatch');
            } catch {
              // Ignore close errors.
            }
            this.onAuthFailure?.(4403);
            return;
          }
          this.authed = true;
          this.attempts = 0;
          this.startHeartbeat();
        }
        return;
      }
      const parsed = parseDashboardWsFrame(ev.data, this.tenantId);
      if (parsed) this.onEvent(parsed);
    };

    sock.onerror = () => {
      // onclose drives reconnection.
    };

    sock.onclose = (ev?: CloseEvent) => {
      if (this.ws === sock) this.ws = null;
      this.authed = false;
      if (this.heartbeatTimer) {
        window.clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = 0;
      }
      const closeCode = typeof ev?.code === 'number' ? ev.code : 0;
      if (closeCode === 4401 || closeCode === 4403) {
        this.closed = true;
        this.apiKey = '';
        this.clearTimers();
        clearStoredApiKey();
        this.onAuthFailure?.(closeCode);
        return;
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
