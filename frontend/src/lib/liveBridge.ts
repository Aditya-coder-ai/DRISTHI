import type { KillChainLogRow, LogSeverity } from '../components/motion';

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

export const SESSION_TENANT_KEY = 'drishti_tenant_id';
export const SESSION_API_KEY_KEY = 'drishti_api_key';

const HEALTH_TIMEOUT_MS = 1200;
const STATS_TIMEOUT_MS = 2500;
const STATS_REFRESH_MS = 30_000;
const HEARTBEAT_MS = 25_000;
const RECONNECT_DELAYS_MS = [1500, 3000, 6000] as const;

const SESSION_TENANT_KEYS = [SESSION_TENANT_KEY, 'tenant_id'] as const;
const SESSION_API_KEY_KEYS = [SESSION_API_KEY_KEY] as const;

interface ResolvedConfig {
  shouldProbe: boolean;
  apiBase: string;
  wsBase: string;
  hostLabel: string;
  tenantId: string;
}

type FetchOutcome =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: number | null; reason: 'auth' | 'http' | 'network' | 'invalid' };

function safeSessionGet(keys: readonly string[]): string {
  try {
    for (const key of keys) {
      const raw = window.sessionStorage.getItem(key);
      if (raw && raw.trim()) return raw.trim();
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  return '';
}

export function getDefaultTenantId(): string {
  return (import.meta.env.VITE_DEFAULT_TENANT_ID || '').trim() || 'tenant-apex-001';
}

export function getStoredSessionMeta(): { tenantId: string; hasTenant: boolean; hasApiKey: boolean } {
  const storedTenant = safeSessionGet(SESSION_TENANT_KEYS);
  const storedKey = safeSessionGet(SESSION_API_KEY_KEYS);
  return {
    tenantId: storedTenant || getDefaultTenantId(),
    hasTenant: Boolean(storedTenant),
    hasApiKey: Boolean(storedKey),
  };
}

export function setStoredSession(tenantId: string, apiKey?: string): void {
  try {
    const cleanTenant = tenantId.trim();
    if (cleanTenant) {
      window.sessionStorage.setItem(SESSION_TENANT_KEY, cleanTenant);
    }
    const cleanKey = (apiKey || '').trim();
    if (cleanKey) {
      window.sessionStorage.setItem(SESSION_API_KEY_KEY, cleanKey);
    } else {
      window.sessionStorage.removeItem(SESSION_API_KEY_KEY);
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
}

export function clearStoredApiKey(): void {
  try {
    window.sessionStorage.removeItem(SESSION_API_KEY_KEY);
  } catch {
    // Ignore storage access errors.
  }
}

export function clearStoredSession(): void {
  try {
    window.sessionStorage.removeItem(SESSION_TENANT_KEY);
    window.sessionStorage.removeItem('tenant_id');
    window.sessionStorage.removeItem(SESSION_API_KEY_KEY);
  } catch {
    // Ignore storage access errors.
  }
}

function isLocalHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

function resolveProxyHost(): string {
  try {
    return typeof __DRISHTI_PROXY_HOST__ === 'string' && __DRISHTI_PROXY_HOST__.trim()
      ? __DRISHTI_PROXY_HOST__.trim()
      : 'localhost:8000';
  } catch {
    return 'localhost:8000';
  }
}

function resolveConfig(): ResolvedConfig {
  const rawApiBase = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
  const sessionTenant = safeSessionGet(SESSION_TENANT_KEYS);
  const tenantId = sessionTenant || getDefaultTenantId();

  if (rawApiBase) {
    let parsed: URL;
    try {
      parsed = new URL(rawApiBase);
    } catch {
      return { shouldProbe: false, apiBase: '', wsBase: '', hostLabel: 'demo', tenantId };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { shouldProbe: false, apiBase: '', wsBase: '', hostLabel: 'demo', tenantId };
    }
    const apiBase = parsed.origin + parsed.pathname.replace(/\/+$/, '');
    const wsProtocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsBase = `${wsProtocol}//${parsed.host}${parsed.pathname.replace(/\/+$/, '')}`;
    return {
      shouldProbe: true,
      apiBase,
      wsBase,
      hostLabel: parsed.host,
      tenantId,
    };
  }

  // Static-host guard: avoid failed /api/health or /ws console errors off localhost
  if (!isLocalHostname(window.location.hostname)) {
    return { shouldProbe: false, apiBase: '', wsBase: '', hostLabel: 'demo', tenantId };
  }

  const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return {
    shouldProbe: true,
    apiBase: '',
    wsBase: `${wsProtocol}//${window.location.host}`,
    hostLabel: resolveProxyHost(),
    tenantId,
  };
}

function isJsonResponse(res: Response): boolean {
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  return ct.includes('application/json');
}

function sanitizeText(value: unknown, fallback = '', maxLen = 42): string {
  if (typeof value !== 'string') return fallback;
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return fallback;
  // Never surface credential-like fragments or long high-entropy token strings
  if (/(password|passwd|secret|bearer|api[_-]?key|auth[_-]?token)/i.test(cleaned) || /[A-Za-z0-9_-]{32,}/.test(cleaned)) {
    return '[redacted]';
  }
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

function shortId(value: unknown, prefix: string): string {
  if (typeof value !== 'string' || !value.trim()) return prefix;
  const clean = value.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!clean) return prefix;
  return clean.length > 8 ? clean.slice(0, 8) : clean;
}

function maskIp(value: unknown): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  const v4 = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(trimmed);
  if (v4) return `${v4[1]}.x`;
  if (trimmed.includes(':')) {
    const parts = trimmed.split(':').filter(Boolean);
    return parts.length >= 2 ? `${parts[0]}:${parts[1]}::x` : '';
  }
  return '';
}

function formatTime(raw: unknown): string {
  const d = typeof raw === 'string' ? new Date(raw) : new Date();
  if (Number.isNaN(d.getTime())) return formatTime(undefined);
  const pad = (n: number, len = 2) => String(n).padStart(len, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

function pickFirstMitre(value: unknown): string {
  if (!Array.isArray(value) || value.length === 0) return '';
  const first = value[0];
  if (typeof first === 'string') return sanitizeText(first, '', 16);
  if (first && typeof first === 'object' && 'technique_id' in first) {
    return sanitizeText((first as Record<string, unknown>).technique_id, '', 16);
  }
  return '';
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
  private reconnectAttempts = 0;
  private reconnectTimer = 0;
  private heartbeatTimer = 0;
  private statsTimer = 0;
  private activeAbort: AbortController | null = null;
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

  async restart(): Promise<ConnectResult> {
    this.bootRunId += 1;
    this.manualDemo = false;
    this.stopped = false;
    this.clearTimers();
    this.abortInFlight();
    this.closeSocket();
    this.recentSeeded = false;
    this.reconnectAttempts = 0;
    this.cfg = resolveConfig();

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

    return this.boot();
  }

  disconnectToDemo(): void {
    this.bootRunId += 1;
    this.manualDemo = true;
    clearStoredSession();
    this.clearTimers();
    this.abortInFlight();
    this.closeSocket();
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

  private buildAuthHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Tenant-ID': this.cfg.tenantId,
    };
    const sessionKey = safeSessionGet(SESSION_API_KEY_KEYS);
    if (sessionKey) {
      headers['X-API-Key'] = sessionKey;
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

  private async probeHealth(): Promise<boolean> {
    const res = await this.fetchJsonWithTimeout(`${this.cfg.apiBase}/api/health`, HEALTH_TIMEOUT_MS, {
      Accept: 'application/json',
    });
    if (!res.ok) return false;
    const status = typeof res.data.status === 'string' ? res.data.status.toLowerCase() : '';
    const db = typeof res.data.database === 'string' ? res.data.database.toLowerCase() : '';
    return (status === 'healthy' || status === 'ok') && db !== 'disconnected';
  }

  private async fetchDashboardStats(): Promise<
    | { ok: true; stats: LiveStatsPayload }
    | { ok: false; authError: 401 | 403 | null }
  > {
    const res = await this.fetchJsonWithTimeout(
      `${this.cfg.apiBase}/api/dashboard/stats`,
      STATS_TIMEOUT_MS,
      this.buildAuthHeaders(),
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

  private async verifyAdminApiKey(): Promise<401 | 403 | null> {
    if (!safeSessionGet(SESSION_API_KEY_KEYS)) {
      return null;
    }
    const res = await this.fetchJsonWithTimeout(
      `${this.cfg.apiBase}/api/v1/threat-intel/snippets`,
      STATS_TIMEOUT_MS,
      this.buildAuthHeaders(),
    );
    if (!res.ok && res.reason === 'auth' && (res.status === 401 || res.status === 403)) {
      return res.status;
    }
    return null;
  }

  private async boot(): Promise<ConnectResult> {
    const runId = this.bootRunId;
    const healthy = await this.probeHealth();
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: false,
      };
    }
    if (!healthy) {
      this.fallbackToDemo();
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: false,
      };
    }

    const statsResult = await this.fetchDashboardStats();
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: false,
      };
    }
    if (!statsResult.ok) {
      this.fallbackToDemo();
      if (statsResult.authError) {
        return {
          status: 'auth_error',
          hostLabel: this.cfg.hostLabel,
          tenantId: this.cfg.tenantId,
          httpStatus: statsResult.authError,
        };
      }
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: false,
      };
    }

    // /api/dashboard/stats may be unauthenticated in local dev; verify supplied X-API-Key against an admin route
    const keyAuthErr = await this.verifyAdminApiKey();
    if (this.stopped || this.manualDemo || runId !== this.bootRunId) {
      return {
        status: 'unreachable',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        staticHost: false,
      };
    }
    if (keyAuthErr) {
      this.fallbackToDemo();
      return {
        status: 'auth_error',
        hostLabel: this.cfg.hostLabel,
        tenantId: this.cfg.tenantId,
        httpStatus: keyAuthErr,
      };
    }

    const { stats } = statsResult;
    this.reconnectAttempts = 0;
    this.emitState('live', true);
    this.callbacks.onStats?.(stats);
    this.seedRecentEvents(stats.recent_events);
    this.startStatsRefresh();
    this.connectSocket();
    return {
      status: 'connected',
      hostLabel: this.cfg.hostLabel,
      tenantId: this.cfg.tenantId,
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
        if (!this.stopped && !this.manualDemo && this.state.mode === 'live' && res.ok) {
          this.callbacks.onStats?.(res.stats);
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

  private connectSocket(): void {
    if (this.stopped || this.manualDemo) return;
    this.closeSocket();

    const url = `${this.cfg.wsBase}/ws/events?tenant_id=${encodeURIComponent(this.cfg.tenantId)}`;
    let sock: WebSocket;
    try {
      sock = new WebSocket(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = sock;

    sock.onopen = () => {
      if (this.stopped || this.manualDemo || this.ws !== sock) return;
      this.reconnectAttempts = 0;
      if (this.state.mode !== 'live') {
        this.emitState('live');
      }
      this.startHeartbeat();
      this.startStatsRefresh();
    };

    sock.onmessage = (event) => {
      if (this.stopped || this.manualDemo || this.ws !== sock || typeof event.data !== 'string') return;
      const parsed = parseWsFrame(event.data);
      if (parsed) {
        this.callbacks.onLiveEvent?.(parsed.row, parsed.increment);
      }
    };

    sock.onerror = () => {
      // onclose handles reconnect / fallback cleanly.
    };

    sock.onclose = () => {
      if (this.ws === sock) {
        this.ws = null;
      }
      if (this.heartbeatTimer) {
        window.clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = 0;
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
    this.recentSeeded = false;
    this.emitState('demo');
  }

  private readonly onVisibilityChange = (): void => {
    if (this.stopped || this.manualDemo || this.state.mode !== 'live') return;
    if (document.visibilityState === 'visible') {
      void this.fetchDashboardStats().then((res) => {
        if (!this.stopped && !this.manualDemo && this.state.mode === 'live' && res.ok) {
          this.callbacks.onStats?.(res.stats);
        }
      });
    }
  };
}
