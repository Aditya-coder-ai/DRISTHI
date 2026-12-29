import type { KillChainLogRow, LogSeverity } from '../components/motion';
import {
  HEALTH_TIMEOUT_MS,
  SESSION_API_KEY_KEY,
  SESSION_API_KEY_KEYS,
  SESSION_TENANT_KEY,
  clearStoredApiKey,
  clearStoredSession,
  formatTime,
  getDefaultTenantId,
  getStoredSessionMeta,
  isJsonResponse,
  maskIp,
  pickFirstMitre,
  resolveBackendConfig,
  safeSessionGet,
  sanitizeText,
  setStoredSession,
  shortId,
  type ResolvedBackendConfig,
} from './bridgeCore';

export {
  SESSION_TENANT_KEY,
  SESSION_API_KEY_KEY,
  getDefaultTenantId,
  getStoredSessionMeta,
  setStoredSession,
  clearStoredApiKey,
  clearStoredSession,
};

export type BridgeMode = 'demo' | 'live';

export interface BridgeState {
  mode: BridgeMode;
  hostLabel: string;
  tenantId: string;
}

export interface LiveStatsPayload {
  total_events: number;
  active_sessions?: number;
  canary_triggers?: number;
  recent_events?: unknown[];
}

export type ConnectResult =
  | { status: 'connected'; hostLabel: string; tenantId: string; totalEvents: number }
  | { status: 'auth_error'; hostLabel: string; tenantId: string; httpStatus: 401 | 403 }
  | { status: 'unreachable'; hostLabel: string; tenantId: string; staticHost: boolean };

export type BuiltinDecoyPersona = 'legacy-staging-server' | 'corporate-file-drop' | 'full-decoy-stack';

export interface GenerateBundlePayload {
  persona: BuiltinDecoyPersona;
  environment: string;
  backend_url?: string;
  include_rl_scopes?: boolean;
}

export interface BundleIngestTokenMeta {
  id: string;
  tenant_id: string;
  token_prefix: string;
  scopes: string[];
  persona?: string | null;
  status: string;
  expires_at?: string | null;
}

export interface GenerateBundleData {
  persona: string;
  environment: string;
  tenant_id: string;
  bundle_id: string;
  services: string[];
  asset_ids: string[];
  breadcrumb_link_id?: string | null;
  ingest_token: BundleIngestTokenMeta;
  cli_command: string;
  docker_compose_filename: string;
  docker_compose_yaml: string;
  security_notes: string[];
}

export type GenerateBundleOutcome =
  | { status: 'ok'; data: GenerateBundleData }
  | { status: 'auth_error'; httpStatus: 401 | 403 }
  | { status: 'aborted' }
  | { status: 'error'; httpStatus: number | null; detail?: string };

export interface ThreatIntelSnippetsData {
  tenant_id: string;
  feed_url_text: string;
  feed_url_json: string;
  feed_url_stix: string;
  token_placeholder: string;
  snippets: Record<string, string>;
}

export type ThreatIntelSnippetsOutcome =
  | { status: 'ok'; data: ThreatIntelSnippetsData }
  | { status: 'auth_error'; httpStatus: 401 | 403 }
  | { status: 'aborted' }
  | { status: 'error'; httpStatus: number | null };

export interface LiveBridgeCallbacks {
  onStateChange?: (state: BridgeState) => void;
  onStats?: (stats: LiveStatsPayload) => void;
  onLiveEvent?: (row: KillChainLogRow, countIncrement: number) => void;
}

const STATS_TIMEOUT_MS = 2500;
const STATS_REFRESH_MS = 30_000;
const HEARTBEAT_MS = 25_000;
const RECONNECT_DELAYS_MS = [1500, 3000, 6000] as const;

type ResolvedConfig = ResolvedBackendConfig;

type FetchOutcome =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: number | null; reason: 'auth' | 'http' | 'network' | 'invalid' };

function resolveConfig(): ResolvedConfig {
  return resolveBackendConfig();
}

function severityForEvent(eventType: string, severity: string, alertTier: string): LogSeverity {
  const et = eventType.toLowerCase();
  const sev = severity.toLowerCase();
  const tier = alertTier.toLowerCase();
  if (et.includes('canary') || et.includes('bait') || et.includes('honeytoken')) return 'canary';
  if (et.includes('credential_reuse') || et.includes('pivot') || et.includes('lateral')) return 'pivot';
  if (sev === 'critical' || tier === 'critical') return 'mitre';
  if (sev === 'high' || tier === 'high') return 'alert';
  return 'probed';
}

function formatAttackEvent(data: Record<string, unknown>): KillChainLogRow {
  const id = shortId(data.incident_id ?? data.event_id, 'evt');
  const asset = sanitizeText(data.asset_id ?? data.source_service, 'decoy', 18);
  const eventType = sanitizeText(data.event_type, 'event', 24);
  const ip = maskIp(data.source_ip);
  const mitre = pickFirstMitre(data.mitre_techniques);
  const sev = severityForEvent(
    eventType,
    sanitizeText(data.severity, '', 12),
    sanitizeText(data.alert_tier, '', 12),
  );
  const tail = mitre || ip;
  return {
    t: formatTime(data.timestamp),
    s: sev,
    m: tail ? `${id} ${asset} · ${eventType} · ${tail}` : `${id} ${asset} · ${eventType}`,
  };
}

function parseWsFrame(raw: string): { row: KillChainLogRow; increment: number } | null {
  if (!raw || raw.trim().toLowerCase() === 'pong') return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const frame = parsed as Record<string, unknown>;
  const type = typeof frame.type === 'string' ? frame.type : '';
  const data =
    frame.data && typeof frame.data === 'object'
      ? (frame.data as Record<string, unknown>)
      : frame;

  if (type === 'NEW_EVENT' || type === 'attack_event') {
    return { row: formatAttackEvent(data), increment: 1 };
  }

  if (type === 'LATERAL_MOVEMENT_DETECTED') {
    const id = shortId(data.incident_id, 'inc');
    const src = sanitizeText(data.source_asset_id, 'decoy-a', 14);
    const dst = sanitizeText(data.target_asset_id, 'decoy-b', 14);
    const mitre = pickFirstMitre(data.mitre_techniques);
    return {
      row: {
        t: formatTime(data.detected_at ?? data.timestamp),
        s: 'pivot',
        m: mitre ? `${id} ${src} → ${dst} · ${mitre}` : `${id} ${src} → ${dst}`,
      },
      increment: 0,
    };
  }

  if (type === 'incident.created' || type === 'incident.updated') {
    const id = shortId(data.id ?? data.incident_id, 'inc');
    const sev = sanitizeText(data.severity, 'high', 12).toUpperCase();
    const status = sanitizeText(data.status, '', 16).toLowerCase();
    const assets = Array.isArray(data.assets_touched)
      ? sanitizeText(data.assets_touched[0], '', 14)
      : '';
    const mitre = pickFirstMitre(data.mitre_techniques);
    const badge: LogSeverity = status === 'resolved' || status === 'contained' ? 'blocked' : 'alert';
    const label = [id, sev, assets, mitre].filter(Boolean).join(' · ');
    return {
      row: {
        t: formatTime(data.updated_at ?? data.last_seen_at ?? data.timestamp),
        s: badge,
        m: label,
      },
      increment: 0,
    };
  }

  if (type === 'rl.action_selected') {
    const id = shortId(data.decision_id, 'rl');
    const policy = sanitizeText(data.policy_version, 'LinUCB', 14);
    const action = sanitizeText(data.action, 'adapt', 16);
    const mode = sanitizeText(data.execution_mode, 'shadow', 10);
    return {
      row: {
        t: formatTime(data.timestamp),
        s: 'adapted',
        m: `${id} ${policy} · ${action} (${mode})`,
      },
      increment: 0,
    };
  }

  return null;
}

export class LiveBridge {
  private cfg: ResolvedConfig;
  private readonly callbacks: LiveBridgeCallbacks;
  private readonly listeners = new Set<(state: BridgeState) => void>();

  private state: BridgeState;
  private started = false;
  private stopped = false;
  private manualDemo = false;
  private bootRunId = 0;
  private ws: WebSocket | null = null;
  private wsAuthed = false;
  private wsApiKey = '';
  private reconnectAttempts = 0;
  private reconnectTimer = 0;
  private heartbeatTimer = 0;
  private statsTimer = 0;
  private activeAbort: AbortController | null = null;
  private pendingStats: LiveStatsPayload | null = null;
  private recentSeeded = false;

  constructor(callbacks: LiveBridgeCallbacks = {}) {
    this.cfg = resolveConfig();
    this.callbacks = callbacks;
    this.state = {
      mode: 'demo',
      hostLabel: this.cfg.hostLabel,
      tenantId: this.cfg.tenantId,
    };
    if (callbacks.onStateChange) {
      this.listeners.add(callbacks.onStateChange);
    }
  }

  getState(): BridgeState {
    return { ...this.state };
  }

  getTargetHostLabel(): string {
    return this.cfg.hostLabel;
  }

  getApiBase(): string {
    return this.cfg.apiBase;
  }

  async generateDeploymentBundle(
    payload: GenerateBundlePayload,
    signal?: AbortSignal,
    tenantOverride?: string,
  ): Promise<GenerateBundleOutcome> {
    if (!this.cfg.shouldProbe) {
      return { status: 'error', httpStatus: null, detail: 'Backend unreachable from static origin.' };
    }
    const headers = this.buildAuthHeaders();
    headers['Content-Type'] = 'application/json';
    const cleanTenant = (tenantOverride || '').trim().toLowerCase();
    if (cleanTenant) {
      headers['X-Tenant-ID'] = cleanTenant;
    }

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) return { status: 'aborted' };
      signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    const timer = window.setTimeout(() => controller.abort(), 8000);

    try {
      const res = await fetch(`${this.cfg.apiBase}/api/v1/deployments/generate-bundle`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
        cache: 'no-store',
      });
      if (signal?.aborted) return { status: 'aborted' };
      if (res.status === 401 || res.status === 403) {
        return { status: 'auth_error', httpStatus: res.status };
      }
      if (!res.ok) {
        let detail: string | undefined;
        try {
          if (isJsonResponse(res)) {
            const errBody = (await res.json()) as Record<string, unknown>;
            if (typeof errBody.detail === 'string') detail = errBody.detail;
          }
        } catch {
          // Ignore malformed error body.
        }
        return { status: 'error', httpStatus: res.status, detail };
      }
      if (!isJsonResponse(res)) {
        return { status: 'error', httpStatus: res.status };
      }
      const data: unknown = await res.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { status: 'error', httpStatus: res.status };
      }
      const rec = data as Record<string, unknown>;
      if (typeof rec.cli_command !== 'string' || typeof rec.docker_compose_yaml !== 'string') {
        return { status: 'error', httpStatus: res.status };
      }
      return { status: 'ok', data: rec as unknown as GenerateBundleData };
    } catch {
      if (signal?.aborted) return { status: 'aborted' };
      return { status: 'error', httpStatus: null };
    } finally {
      window.clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onExternalAbort);
    }
  }

  async fetchThreatIntelSnippets(signal?: AbortSignal): Promise<ThreatIntelSnippetsOutcome> {
    if (!this.cfg.shouldProbe) {
      return { status: 'error', httpStatus: null };
    }
    const headers = this.buildAuthHeaders();
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) return { status: 'aborted' };
      signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    const timer = window.setTimeout(() => controller.abort(), 5000);

    try {
      const res = await fetch(`${this.cfg.apiBase}/api/v1/threat-intel/snippets`, {
        method: 'GET',
        headers,
        signal: controller.signal,
        cache: 'no-store',
      });
      if (signal?.aborted) return { status: 'aborted' };
      if (res.status === 401 || res.status === 403) {
        return { status: 'auth_error', httpStatus: res.status };
      }
      if (!res.ok || !isJsonResponse(res)) {
        return { status: 'error', httpStatus: res.status };
      }
      const data: unknown = await res.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { status: 'error', httpStatus: res.status };
      }
      const rec = data as Record<string, unknown>;
      if (!rec.snippets || typeof rec.snippets !== 'object' || Array.isArray(rec.snippets)) {
        return { status: 'error', httpStatus: res.status };
      }
      return { status: 'ok', data: rec as unknown as ThreatIntelSnippetsData };
    } catch {
      if (signal?.aborted) return { status: 'aborted' };
      return { status: 'error', httpStatus: null };
    } finally {
      window.clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onExternalAbort);
    }
  }

  subscribe(listener: (state: BridgeState) => void): () => void {
    this.listeners.add(listener);
    listener(this.getState());
    return () => {
      this.listeners.delete(listener);
    };
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    this.stopped = false;
    this.manualDemo = false;
    this.cfg = resolveConfig();
    document.addEventListener('visibilitychange', this.onVisibilityChange);

    // Emit initial demo state immediately so UI renders cleanly with zero flicker
    this.emitState('demo', true);

    if (!this.cfg.shouldProbe) {
      return;
    }

    void this.boot();
  }

  async restart(candidate?: { tenantId?: string; apiKey?: string }): Promise<ConnectResult> {
    this.bootRunId += 1;
    this.manualDemo = false;
    this.stopped = false;
    this.clearTimers();
    this.abortInFlight();
    this.closeSocket();
    this.wsApiKey = '';
    this.pendingStats = null;
    this.recentSeeded = false;
    this.reconnectAttempts = 0;
    this.cfg = resolveBackendConfig(candidate?.tenantId);

    if (!this.started) {
      this.started = true;
      document.addEventListener('visibilitychange', this.onVisibilityChange);
    }

    if (!this.cfg.shouldProbe) {
      this.emitState('demo', true);
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: true,
      };
    }

    return this.boot(true, candidate);
  }

  disconnectToDemo(): void {
    this.bootRunId += 1;
    this.manualDemo = true;
    clearStoredSession();
    this.clearTimers();
    this.abortInFlight();
    this.closeSocket();
    this.wsApiKey = '';
    this.pendingStats = null;
    this.recentSeeded = false;
    this.reconnectAttempts = 0;
    this.cfg = resolveConfig();
    this.emitState('demo', true);
  }

  stop(): void {
    this.bootRunId += 1;
    this.stopped = true;
    this.started = false;
    document.removeEventListener('visibilitychange', this.onVisibilityChange);
    this.clearTimers();
    this.abortInFlight();
    this.closeSocket();
    this.wsApiKey = '';
    this.pendingStats = null;
  }

  private emitState(mode: BridgeMode, force = false): void {
    const next: BridgeState = {
      mode,
      hostLabel: mode === 'live' ? this.cfg.hostLabel : 'demo',
      tenantId: this.cfg.tenantId,
    };
    const unchanged =
      this.state.mode === next.mode &&
      this.state.hostLabel === next.hostLabel &&
      this.state.tenantId === next.tenantId;
    this.state = next;
    if (force || !unchanged) {
      this.listeners.forEach((fn) => fn(this.getState()));
    }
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
    if (this.statsTimer) {
      window.clearInterval(this.statsTimer);
      this.statsTimer = 0;
    }
  }

  private abortInFlight(): void {
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
  }

  private closeSocket(): void {
    this.wsAuthed = false;
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      try {
        sock.close(1000, 'bridge_stopped');
      } catch {
        // Ignore already-closed socket errors.
      }
    }
  }

  private buildAuthHeaders(apiKeyOverride?: string, tenantOverride?: string): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Tenant-ID': (tenantOverride ?? this.cfg.tenantId).trim(),
    };
    const key = apiKeyOverride !== undefined ? apiKeyOverride.trim() : safeSessionGet(SESSION_API_KEY_KEYS);
    if (key) {
      headers['X-API-Key'] = key;
    }
    return headers;
  }

  private async fetchJsonWithTimeout(
    url: string,
    timeoutMs: number,
    headers: Record<string, string>,
  ): Promise<FetchOutcome> {
    this.abortInFlight();
    const controller = new AbortController();
    this.activeAbort = controller;
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'GET',
        headers,
        signal: controller.signal,
        cache: 'no-store',
      });
      if (res.status === 401 || res.status === 403) {
        return { ok: false, status: res.status, reason: 'auth' };
      }
      if (!res.ok) {
        return { ok: false, status: res.status, reason: 'http' };
      }
      if (!isJsonResponse(res)) {
        return { ok: false, status: res.status, reason: 'invalid' };
      }
      const data: unknown = await res.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { ok: false, status: res.status, reason: 'invalid' };
      }
      return { ok: true, data: data as Record<string, unknown> };
    } catch {
      return { ok: false, status: null, reason: 'network' };
    } finally {
      window.clearTimeout(timer);
      if (this.activeAbort === controller) {
        this.activeAbort = null;
      }
    }
  }

  private async probeHealth(bypassNegativeCache = false): Promise<boolean> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (this.cfg.apiBase === '' && bypassNegativeCache) {
      headers['X-Drishti-Probe-Fresh'] = '1';
    }
    const res = await this.fetchJsonWithTimeout(`${this.cfg.apiBase}/api/health`, HEALTH_TIMEOUT_MS, headers);
    if (!res.ok) return false;
    if (res.data.proxy_offline === true) return false;
    const status = typeof res.data.status === 'string' ? res.data.status.toLowerCase() : '';
    const db = typeof res.data.database === 'string' ? res.data.database.toLowerCase() : '';
    return (status === 'healthy' || status === 'ok') && db !== 'disconnected';
  }

  private async verifyAuth(
    apiKey: string,
    tenantId: string,
  ): Promise<
    | { ok: true; tenantId: string }
    | { ok: false; authError: 401 | 403 | null }
  > {
    const res = await this.fetchJsonWithTimeout(
      `${this.cfg.apiBase}/api/v1/auth/verify?tenant_id=${encodeURIComponent(tenantId)}`,
      STATS_TIMEOUT_MS,
      this.buildAuthHeaders(apiKey, tenantId),
    );
    if (!res.ok) {
      return {
        ok: false,
        authError: res.reason === 'auth' && (res.status === 401 || res.status === 403) ? res.status : null,
      };
    }
    if (res.data.valid !== true) {
      return { ok: false, authError: 401 };
    }
    const verifiedTenant =
      typeof res.data.tenant_id === 'string' && res.data.tenant_id.trim()
        ? res.data.tenant_id.trim()
        : tenantId;
    if (verifiedTenant !== tenantId) {
      return { ok: false, authError: 403 };
    }
    return { ok: true, tenantId: verifiedTenant };
  }

  private async fetchDashboardStats(
    apiKeyOverride?: string,
    tenantOverride?: string,
  ): Promise<
    | { ok: true; stats: LiveStatsPayload }
    | { ok: false; authError: 401 | 403 | null }
  > {
    const res = await this.fetchJsonWithTimeout(
      `${this.cfg.apiBase}/api/dashboard/stats`,
      STATS_TIMEOUT_MS,
      this.buildAuthHeaders(apiKeyOverride, tenantOverride),
    );
    if (!res.ok) {
      return {
        ok: false,
        authError: res.reason === 'auth' && (res.status === 401 || res.status === 403) ? res.status : null,
      };
    }
    const total = res.data.total_events;
    if (typeof total !== 'number' || !Number.isFinite(total) || total < 0) {
      return { ok: false, authError: null };
    }
    return {
      ok: true,
      stats: {
        total_events: Math.floor(total),
        active_sessions:
          typeof res.data.active_sessions === 'number' && Number.isFinite(res.data.active_sessions)
            ? Math.floor(res.data.active_sessions)
            : undefined,
        canary_triggers:
          typeof res.data.canary_triggers === 'number' && Number.isFinite(res.data.canary_triggers)
            ? Math.floor(res.data.canary_triggers)
            : undefined,
        recent_events: Array.isArray(res.data.recent_events) ? res.data.recent_events : undefined,
      },
    };
  }

  private seedRecentEvents(recentEvents: unknown[] | undefined): void {
    if (this.recentSeeded || !recentEvents?.length || !this.callbacks.onLiveEvent) return;
    this.recentSeeded = true;
    const slice = recentEvents.slice(0, 5).reverse();
    for (const item of slice) {
      if (item && typeof item === 'object') {
        this.callbacks.onLiveEvent(formatAttackEvent(item as Record<string, unknown>), 0);
      }
    }
  }

  private async boot(
    bypassNegativeCache = false,
    candidate?: { tenantId?: string; apiKey?: string },
  ): Promise<ConnectResult> {
    const runId = this.bootRunId;
    const targetTenant = this.cfg.tenantId;
    const hasCandidate = candidate !== undefined;
    const activeKey = hasCandidate
      ? (candidate?.apiKey ?? '').trim()
      : safeSessionGet(SESSION_API_KEY_KEYS);

    const healthy = await this.probeHealth(bypassNegativeCache);
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }
    if (!healthy) {
      this.fallbackToDemo();
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }

    if (!activeKey) {
      this.fallbackToDemo();
      if (hasCandidate) {
        clearStoredApiKey();
        return {
          status: 'auth_error',
          hostLabel: this.cfg.hostLabel,
          tenantId: targetTenant,
          httpStatus: 401,
        };
      }
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }

    const verifyResult = await this.verifyAuth(activeKey, targetTenant);
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }
    if (!verifyResult.ok) {
      if (verifyResult.authError) {
        clearStoredApiKey();
      }
      this.fallbackToDemo();
      if (verifyResult.authError) {
        return {
          status: 'auth_error',
          hostLabel: this.cfg.hostLabel,
          tenantId: targetTenant,
          httpStatus: verifyResult.authError,
        };
      }
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }

    if (hasCandidate) {
      setStoredSession(targetTenant, activeKey || undefined);
    }

    const statsResult = await this.fetchDashboardStats(activeKey, targetTenant);
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }
    if (!statsResult.ok) {
      if (statsResult.authError) {
        clearStoredApiKey();
      }
      this.fallbackToDemo();
      if (statsResult.authError) {
        return {
          status: 'auth_error',
          hostLabel: this.cfg.hostLabel,
          tenantId: targetTenant,
          httpStatus: statsResult.authError,
        };
      }
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: targetTenant,
        staticHost: false,
      };
    }

    const { stats } = statsResult;
    // Remain in DEMO mode until /ws/events completes first-message auth and returns auth_ok
    this.pendingStats = stats;
    this.reconnectAttempts = 0;
    this.connectSocket(activeKey);
    return {
      status: 'connected',
      hostLabel: this.cfg.hostLabel,
      tenantId: targetTenant,
      totalEvents: stats.total_events,
    };
  }

  private startStatsRefresh(): void {
    if (this.statsTimer) window.clearInterval(this.statsTimer);
    this.statsTimer = window.setInterval(() => {
      if (
        this.stopped ||
        this.manualDemo ||
        this.state.mode !== 'live' ||
        document.visibilityState !== 'visible'
      ) {
        return;
      }
      void this.fetchDashboardStats().then((res) => {
        if (this.stopped || this.manualDemo || this.state.mode !== 'live') return;
        if (res.ok) {
          this.callbacks.onStats?.(res.stats);
        } else if (res.authError) {
          clearStoredApiKey();
          this.fallbackToDemo();
        }
      });
    }, STATS_REFRESH_MS);
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer) window.clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = window.setInterval(() => {
      if (
        this.stopped ||
        this.manualDemo ||
        !this.ws ||
        !this.wsAuthed ||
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

  private connectSocket(apiKeyOverride?: string): void {
    if (this.stopped || this.manualDemo) return;
    this.closeSocket();

    const activeKey = (
      apiKeyOverride !== undefined
        ? apiKeyOverride
        : this.wsApiKey || safeSessionGet(SESSION_API_KEY_KEYS)
    ).trim();
    if (!activeKey) {
      clearStoredApiKey();
      this.fallbackToDemo();
      return;
    }
    this.wsApiKey = activeKey;

    const url = `${this.cfg.wsBase}/ws/events?tenant_id=${encodeURIComponent(this.cfg.tenantId)}`;
    let sock: WebSocket;
    try {
      sock = new WebSocket(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = sock;
    this.wsAuthed = false;

    sock.onopen = () => {
      if (this.stopped || this.manualDemo || this.ws !== sock) return;
      const keyForAuth = (this.wsApiKey || safeSessionGet(SESSION_API_KEY_KEYS)).trim();
      if (!keyForAuth) {
        clearStoredApiKey();
        this.fallbackToDemo();
        return;
      }
      try {
        sock.send(
          JSON.stringify({
            type: 'auth',
            api_key: keyForAuth,
            tenant_id: this.cfg.tenantId,
          }),
        );
      } catch {
        // onclose handles retry / fallback cleanly.
      }
    };

    sock.onmessage = (event) => {
      if (this.stopped || this.manualDemo || this.ws !== sock || typeof event.data !== 'string') return;
      if (!this.wsAuthed) {
        let parsedAuth: unknown;
        try {
          parsedAuth = JSON.parse(event.data);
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
          if (typeof ackTenant === 'string' && ackTenant.trim() && ackTenant.trim() !== this.cfg.tenantId) {
            clearStoredApiKey();
            this.fallbackToDemo();
            return;
          }
          this.wsAuthed = true;
          this.reconnectAttempts = 0;
          this.emitState('live', true);
          if (this.pendingStats) {
            const stats = this.pendingStats;
            this.pendingStats = null;
            this.callbacks.onStats?.(stats);
            this.seedRecentEvents(stats.recent_events);
          }
          this.startHeartbeat();
          this.startStatsRefresh();
        }
        return;
      }
      const parsed = parseWsFrame(event.data);
      if (parsed) {
        this.callbacks.onLiveEvent?.(parsed.row, parsed.increment);
      }
    };

    sock.onerror = () => {
      // onclose handles reconnect / fallback cleanly.
    };

    sock.onclose = (ev?: CloseEvent) => {
      if (this.ws === sock) {
        this.ws = null;
      }
      this.wsAuthed = false;
      if (this.heartbeatTimer) {
        window.clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = 0;
      }
      const closeCode = typeof ev?.code === 'number' ? ev.code : 0;
      if (closeCode === 4401 || closeCode === 4403) {
        clearStoredApiKey();
        this.wsApiKey = '';
        this.fallbackToDemo();
        return;
      }
      if (!this.stopped && !this.manualDemo) {
        this.scheduleReconnect();
      }
    };
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.manualDemo || this.reconnectTimer) return;
    if (this.reconnectAttempts >= RECONNECT_DELAYS_MS.length) {
      this.fallbackToDemo();
      return;
    }
    const delay = RECONNECT_DELAYS_MS[this.reconnectAttempts];
    this.reconnectAttempts += 1;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = 0;
      if (this.stopped || this.manualDemo) return;
      this.connectSocket();
    }, delay);
  }

  private fallbackToDemo(): void {
    this.clearTimers();
    this.closeSocket();
    this.wsApiKey = '';
    this.pendingStats = null;
    this.recentSeeded = false;
    this.emitState('demo');
  }

  private readonly onVisibilityChange = (): void => {
    if (this.stopped || this.manualDemo || this.state.mode !== 'live') return;
    if (document.visibilityState === 'visible') {
      void this.fetchDashboardStats().then((res) => {
        if (this.stopped || this.manualDemo || this.state.mode !== 'live') return;
        if (res.ok) {
          this.callbacks.onStats?.(res.stats);
        } else if (res.authError) {
          clearStoredApiKey();
          this.fallbackToDemo();
        }
      });
    }
  };
}
