/**
 * Shared DRISHTI session, URL resolution, health probe, redaction, and safe file helpers.
 * Single source of truth shared between landing `liveBridge.ts` and the SOC dashboard.
 */

export const SESSION_TENANT_KEY = 'drishti_tenant_id';
export const SESSION_API_KEY_KEY = 'drishti_api_key';

export const SESSION_TENANT_KEYS = [SESSION_TENANT_KEY, 'tenant_id'] as const;
export const SESSION_API_KEY_KEYS = [SESSION_API_KEY_KEY] as const;

export const TENANT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
export const ENVIRONMENT_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

export const HEALTH_TIMEOUT_MS = 1200;
const MASK_BULLETS = '••••••••';

export interface ResolvedBackendConfig {
  shouldProbe: boolean;
  apiBase: string;
  wsBase: string;
  hostLabel: string;
  tenantId: string;
}

export function safeSessionGet(keys: readonly string[]): string {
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

export function getStoredApiKey(): string {
  return safeSessionGet(SESSION_API_KEY_KEYS);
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

export function isLocalHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

export function resolveProxyHost(): string {
  try {
    return typeof __DRISHTI_PROXY_HOST__ === 'string' && __DRISHTI_PROXY_HOST__.trim()
      ? __DRISHTI_PROXY_HOST__.trim()
      : 'localhost:8000';
  } catch {
    return 'localhost:8000';
  }
}

export function normalizeApiBaseUrl(raw: string): string {
  const cleaned = (raw || '').trim().replace(/\/+$/, '');
  if (!cleaned) return '';
  if (cleaned.includes('://')) return cleaned;
  // Reject non-http(s) URI schemes (e.g. javascript:, ftp:) while allowing bare host:port
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:\/|$))/.test(cleaned)) {
    return cleaned;
  }
  return `https://${cleaned}`;
}

export function resolveBackendConfig(tenantOverride?: string): ResolvedBackendConfig {
  const rawApiBase = normalizeApiBaseUrl(import.meta.env.VITE_API_BASE_URL || '');
  const sessionTenant = (tenantOverride || '').trim() || safeSessionGet(SESSION_TENANT_KEYS);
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

export function isJsonResponse(res: Response): boolean {
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  return ct.includes('application/json');
}

export async function probeBackendHealth(
  apiBase: string,
  signal?: AbortSignal,
  timeoutMs = HEALTH_TIMEOUT_MS,
  bypassNegativeCache = false,
): Promise<boolean> {
  const controller = new AbortController();
  const onExternal = () => controller.abort();
  if (signal) {
    if (signal.aborted) return false;
    signal.addEventListener('abort', onExternal, { once: true });
  }
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (apiBase === '' && bypassNegativeCache) {
    headers['X-Drishti-Probe-Fresh'] = '1';
  }
  try {
    const res = await fetch(`${apiBase}/api/health`, {
      method: 'GET',
      headers,
      signal: controller.signal,
      cache: 'no-store',
    });
    if (!res.ok || !isJsonResponse(res)) return false;
    const data: unknown = await res.json();
    if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
    const rec = data as Record<string, unknown>;
    if (rec.proxy_offline === true) return false;
    const status = typeof rec.status === 'string' ? rec.status.toLowerCase() : '';
    const db = typeof rec.database === 'string' ? rec.database.toLowerCase() : '';
    return (status === 'healthy' || status === 'ok') && db !== 'disconnected';
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onExternal);
  }
}

export function sanitizeText(value: unknown, fallback = '', maxLen = 42): string {
  if (typeof value !== 'string') return fallback;
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return fallback;
  // Never surface credential-like fragments or long high-entropy token strings
  if (
    /(password|passwd|secret|bearer|api[_-]?key|auth[_-]?token|drishti_(?:live|ing|edl)_[A-Za-z0-9_-]{8,})/i.test(cleaned) ||
    /[A-Za-z0-9_-]{32,}/.test(cleaned)
  ) {
    return '[redacted]';
  }
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

const SENSITIVE_KEY_RE = /(password|passwd|secret|private_key|api[_-]?key|auth[_-]?token|authorization|cookie|access_key|token_value|connection_string)/i;

export function redactPayload(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[truncated]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    if (/(password|passwd|secret|bearer|api[_-]?key|auth[_-]?token)/i.test(value) || /[A-Za-z0-9_-]{36,}/.test(value)) {
      return '[redacted]';
    }
    return value.length > 220 ? `${value.slice(0, 219)}…` : value;
  }
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => redactPayload(item, depth + 1));
  }
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (key.endsWith('_redacted') || key.endsWith('_length') || key.endsWith('_masked')) {
      out[key] = entry;
    } else if (SENSITIVE_KEY_RE.test(key)) {
      out[key] = typeof entry === 'string' ? `[redacted; len=${entry.length}]` : '[redacted]';
    } else {
      out[key] = redactPayload(entry, depth + 1);
    }
  }
  return out;
}

export function shortId(value: unknown, prefix: string): string {
  if (typeof value !== 'string' || !value.trim()) return prefix;
  const clean = value.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!clean) return prefix;
  return clean.length > 8 ? clean.slice(0, 8) : clean;
}

export function maskIp(value: unknown): string {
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

export function formatTime(raw: unknown): string {
  const d = typeof raw === 'string' ? new Date(raw) : new Date();
  if (Number.isNaN(d.getTime())) return formatTime(undefined);
  const pad = (n: number, len = 2) => String(n).padStart(len, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function pickFirstMitre(value: unknown): string {
  if (!Array.isArray(value) || value.length === 0) return '';
  const first = value[0];
  if (typeof first === 'string') return sanitizeText(first, '', 16);
  if (first && typeof first === 'object' && 'technique_id' in first) {
    return sanitizeText((first as Record<string, unknown>).technique_id, '', 16);
  }
  return '';
}

export function extractIngestTokenFromYaml(yaml: string): string {
  const match = /^\s*-\s*DRISHTI_INGEST_TOKEN=([^\s#"']+)/m.exec(yaml);
  return match ? match[1].trim() : '';
}

export function maskIngestToken(tokenOrPrefix: string): string {
  const trimmed = tokenOrPrefix.trim();
  if (!trimmed) return `drishti_ing_${MASK_BULLETS}`;
  if (trimmed.startsWith('drishti_ing_')) {
    return `drishti_ing_${MASK_BULLETS}`;
  }
  const shortPrefix = trimmed.slice(0, Math.min(trimmed.length, 12));
  return `${shortPrefix}${MASK_BULLETS}`;
}

export function maskTokenPrefix(tokenOrPrefix: string, defaultPrefix = 'drishti_edl_'): string {
  const trimmed = tokenOrPrefix.trim();
  if (!trimmed) return `${defaultPrefix}${MASK_BULLETS}`;
  if (trimmed.startsWith('drishti_edl_')) return `drishti_edl_${MASK_BULLETS}`;
  if (trimmed.startsWith('drishti_ing_')) return `drishti_ing_${MASK_BULLETS}`;
  const cleanPrefix = trimmed.slice(0, Math.min(trimmed.length, 12));
  return `${cleanPrefix}${MASK_BULLETS}`;
}

export function downloadTextFile(filename: string, contents: string, mime = 'text/yaml;charset=utf-8'): boolean {
  if (typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
    return false;
  }
  const blob = new Blob([contents], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return true;
}

export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => el.offsetParent !== null || el === document.activeElement);
}

export function handleFocusTrapTab(e: KeyboardEvent, container: HTMLElement): void {
  if (e.key !== 'Tab') return;
  const focusable = getFocusableElements(container);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (e.shiftKey && (document.activeElement === first || document.activeElement === container)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}
