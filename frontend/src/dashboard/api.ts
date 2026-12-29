/**
 * Typed SOC Dashboard API client with single request wrapper,
 * tenant/epoch isolation, auth fallback, and Contract Gap adapters.
 */

import {
  clearStoredApiKey,
  extractIngestTokenFromYaml,
  getStoredApiKey,
  isJsonResponse,
  maskTokenPrefix,
  probeBackendHealth,
  resolveBackendConfig,
} from '../lib/bridgeCore';
import { STATIC_DNS_CNAME_SNIPPET, buildLureArtifactPreview } from './constants';
import type { DemoState } from './demoData';
import type {
  AlertListParams,
  AlertUpdatePatch,
  ApiOutcome,
  AttackerNarrative,
  AttackerTimeline,
  BlocklistFeedPayload,
  BlocklistFormat,
  BlocklistRule,
  BlocklistRuleCreateInput,
  BreadcrumbCreateInput,
  BreadcrumbEdge,
  BreadcrumbGraph,
  BuiltinPersona,
  ContainmentSnippets,
  CorrelatedSequencesResponse,
  DashboardStats,
  DecoyAssetView,
  FeedToken,
  Honeytoken,
  HoneytokenCreateInput,
  Incident,
  IncidentStatus,
  IngestTokenMeta,
  IntegrationEndpoint,
  MintedTokenResult,
  MitreMatrix,
  MonitoredWebsite,
  PaginatedAlerts,
  PersonaBundleResult,
  RLDecision,
  RLPolicy,
  RLPolicyPatch,
  SecurityAlert,
  ThreatOverview,
  WebhookDelivery,
  BeaconAccepted,
  WebsiteConnectors,
  WebsiteCreateInput,
} from './types';
import { normalizeServiceLabel } from './ui';

export interface ApiContext {
  getMode(): 'demo' | 'live';
  getTenantId(): string;
  getEpoch(): number;
  getSessionSignal(): AbortSignal;
  ensureDemoState(): Promise<DemoState>;
  getSessionIngestTokens(): IngestTokenMeta[];
  recordSessionIngestToken(meta: IngestTokenMeta): void;
  onAuthFailure(status: 401 | 403): void;
}

const REQUEST_TIMEOUT_MS = 8000;

function extractFieldErrors(body: unknown): { message: string; fieldErrors?: Record<string, string> } {
  if (!body || typeof body !== 'object') return { message: 'Request failed.' };
  const rec = body as Record<string, unknown>;
  if (typeof rec.detail === 'string') return { message: rec.detail };
  if (Array.isArray(rec.detail)) {
    const fieldErrors: Record<string, string> = {};
    const messages: string[] = [];
    for (const item of rec.detail) {
      if (item && typeof item === 'object') {
        const entry = item as Record<string, unknown>;
        const msg = typeof entry.msg === 'string' ? entry.msg : 'Invalid value';
        const loc = Array.isArray(entry.loc) ? entry.loc.map(String).filter((x) => x !== 'body') : [];
        if (loc.length) fieldErrors[loc[loc.length - 1]] = msg;
        messages.push(loc.length ? `${loc.join('.')}: ${msg}` : msg);
      }
    }
    return {
      message: messages.join('; ') || 'Validation failed.',
      fieldErrors: Object.keys(fieldErrors).length ? fieldErrors : undefined,
    };
  }
  if (typeof rec.error === 'string') return { message: rec.error };
  return { message: 'Request failed.' };
}

export class DashboardApiClient {
  private readonly ctx: ApiContext;
  private demoModPromise: Promise<typeof import('./demoData')> | null = null;
  private readonly inFlightGets = new Map<string, Promise<ApiOutcome<unknown>>>();

  constructor(ctx: ApiContext) {
    this.ctx = ctx;
  }

  private loadDemoMod(): Promise<typeof import('./demoData')> {
    if (!this.demoModPromise) {
      this.demoModPromise = import('./demoData');
    }
    return this.demoModPromise;
  }

  private awaitWithCallerSignal<T>(
    shared: Promise<ApiOutcome<T>>,
    signal?: AbortSignal,
  ): Promise<ApiOutcome<T>> {
    if (!signal) return shared;
    if (signal.aborted) {
      return Promise.resolve({ ok: false, status: null, kind: 'aborted', message: 'Request cancelled.' });
    }
    return new Promise<ApiOutcome<T>>((resolve) => {
      const onAbort = () => {
        resolve({ ok: false, status: null, kind: 'aborted', message: 'Request cancelled.' });
      };
      signal.addEventListener('abort', onAbort, { once: true });
      shared.then(
        (res) => {
          signal.removeEventListener('abort', onAbort);
          resolve(res);
        },
        () => {
          signal.removeEventListener('abort', onAbort);
          resolve({ ok: false, status: null, kind: 'network', message: 'Backend unreachable. Check connection and retry.' });
        },
      );
    });
  }

  /**
   * Single authenticated request wrapper:
   * - Attaches X-API-Key and X-Tenant-ID
   * - Deduplicates identical concurrent GET requests within the active tenant/epoch
   * - Respects session + view AbortSignal without letting one cancelled caller kill shared GETs
   * - Guards against late responses from a previous tenant via epoch check
   * - Drops to DEMO and clears stored key on 401/403 (never persists rejected key)
   */
  async request<T>(
    path: string,
    opts: {
      method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
      body?: unknown;
      signal?: AbortSignal;
      expectText?: boolean;
      apiKeyOverride?: string;
      tenantOverride?: string;
      skipAuthDrop?: boolean;
    } = {},
  ): Promise<ApiOutcome<T>> {
    const tenantId = (opts.tenantOverride ?? this.ctx.getTenantId()).trim();
    const cfg = resolveBackendConfig(tenantId);
    if (!cfg.shouldProbe) {
      return { ok: false, status: null, kind: 'network', message: 'Backend unreachable from static host.' };
    }

    const requestEpoch = this.ctx.getEpoch();
    const method = opts.method ?? 'GET';
    const sessionSig = this.ctx.getSessionSignal();
    if (sessionSig.aborted || opts.signal?.aborted) {
      return { ok: false, status: null, kind: 'aborted', message: 'Request cancelled.' };
    }

    const canDedup =
      method === 'GET' &&
      opts.body === undefined &&
      opts.apiKeyOverride === undefined &&
      opts.tenantOverride === undefined;
    const dedupKey = canDedup
      ? `${requestEpoch}::${tenantId}::${opts.expectText ? 'text' : 'json'}::${opts.skipAuthDrop ? 'keep' : 'drop'}::${path}`
      : '';

    if (canDedup) {
      const existing = this.inFlightGets.get(dedupKey);
      if (existing) {
        return this.awaitWithCallerSignal(existing as Promise<ApiOutcome<T>>, opts.signal);
      }
    }

    const apiKey = opts.apiKeyOverride !== undefined ? opts.apiKeyOverride.trim() : getStoredApiKey();
    const headers: Record<string, string> = {
      Accept: opts.expectText ? 'text/plain, application/json' : 'application/json',
      'X-Tenant-ID': tenantId,
    };
    if (apiKey) {
      headers['X-API-Key'] = apiKey;
    }
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const run = async (): Promise<ApiOutcome<T>> => {
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      sessionSig.addEventListener('abort', onAbort, { once: true });
      if (!canDedup) {
        opts.signal?.addEventListener('abort', onAbort, { once: true });
      }
      const timer = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

      try {
        const res = await fetch(`${cfg.apiBase}${path}`, {
          method,
          headers,
          body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
          signal: controller.signal,
          cache: 'no-store',
        });

        if (requestEpoch !== this.ctx.getEpoch()) {
          return { ok: false, status: null, kind: 'stale', message: 'Discarded response from previous tenant.' };
        }
        if (res.status === 401 || res.status === 403) {
          if (!opts.skipAuthDrop) {
            clearStoredApiKey();
            this.ctx.onAuthFailure(res.status);
          }
          return {
            ok: false,
            status: res.status,
            kind: 'auth',
            message: 'Workspace API key rejected or missing required permissions.',
          };
        }
        if (res.status === 404) {
          return { ok: false, status: 404, kind: 'not_found', message: 'Resource not found.' };
        }
        if (res.status === 409) {
          const body = isJsonResponse(res) ? await res.json().catch(() => null) : null;
          const { message } = extractFieldErrors(body);
          return { ok: false, status: 409, kind: 'conflict', message };
        }
        if (res.status === 422 || res.status === 400) {
          const body = isJsonResponse(res) ? await res.json().catch(() => null) : null;
          const parsed = extractFieldErrors(body);
          return {
            ok: false,
            status: res.status,
            kind: 'validation',
            message: parsed.message,
            fieldErrors: parsed.fieldErrors,
          };
        }
        if (!res.ok) {
          return { ok: false, status: res.status, kind: 'network', message: `Server error (${res.status}). Retry shortly.` };
        }

        if (opts.expectText) {
          const text = await res.text();
          if (requestEpoch !== this.ctx.getEpoch()) {
            return { ok: false, status: null, kind: 'stale', message: 'Discarded stale text response.' };
          }
          return { ok: true, data: text as unknown as T };
        }

        if (!isJsonResponse(res)) {
          return { ok: false, status: res.status, kind: 'network', message: 'Unexpected non-JSON response from backend.' };
        }
        const data = (await res.json()) as T;
        if (requestEpoch !== this.ctx.getEpoch()) {
          return { ok: false, status: null, kind: 'stale', message: 'Discarded stale response.' };
        }
        return { ok: true, data };
      } catch {
        if (requestEpoch !== this.ctx.getEpoch()) {
          return { ok: false, status: null, kind: 'stale', message: 'Discarded stale error.' };
        }
        if (controller.signal.aborted) {
          return { ok: false, status: null, kind: 'aborted', message: 'Request cancelled.' };
        }
        return { ok: false, status: null, kind: 'network', message: 'Backend unreachable. Check connection and retry.' };
      } finally {
        window.clearTimeout(timer);
        sessionSig.removeEventListener('abort', onAbort);
        if (!canDedup) {
          opts.signal?.removeEventListener('abort', onAbort);
        }
      }
    };

    const promise = run();
    if (!canDedup) {
      return promise;
    }
    this.inFlightGets.set(dedupKey, promise as Promise<ApiOutcome<unknown>>);
    void promise.finally(() => {
      if (this.inFlightGets.get(dedupKey) === promise) {
        this.inFlightGets.delete(dedupKey);
      }
    });
    return this.awaitWithCallerSignal(promise, opts.signal);
  }

  /**
   * Resolves LIVE vs DEMO strictly:
   * LIVE only if /api/health succeeds AND authenticated GET /api/v1/auth/verify returns 200 with valid=true.
   * Does not persist rejected keys.
   */
  async probeConnection(
    tenantId: string,
    candidateApiKey?: string,
    bypassNegativeCache = false,
  ): Promise<
    | { status: 'live'; hostLabel: string; apiBase: string; wsBase: string; tenantId: string }
    | { status: 'auth_error'; httpStatus: 401 | 403; hostLabel: string }
    | { status: 'unreachable'; hostLabel: string; staticHost: boolean }
  > {
    const cfg = resolveBackendConfig(tenantId);
    if (!cfg.shouldProbe) {
      return { status: 'unreachable', hostLabel: 'demo', staticHost: true };
    }
    const healthy = await probeBackendHealth(
      cfg.apiBase,
      this.ctx.getSessionSignal(),
      undefined,
      bypassNegativeCache,
    );
    if (!healthy) {
      return { status: 'unreachable', hostLabel: cfg.hostLabel, staticHost: false };
    }
    const probeRes = await this.request<{ valid?: boolean; tenant_id?: string; key_prefix?: string }>(
      `/api/v1/auth/verify?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        tenantOverride: tenantId,
        apiKeyOverride: candidateApiKey !== undefined ? candidateApiKey : getStoredApiKey(),
        skipAuthDrop: true,
      },
    );
    if (!probeRes.ok) {
      if (probeRes.kind === 'auth' && (probeRes.status === 401 || probeRes.status === 403)) {
        return { status: 'auth_error', httpStatus: probeRes.status, hostLabel: cfg.hostLabel };
      }
      return { status: 'unreachable', hostLabel: cfg.hostLabel, staticHost: false };
    }
    if (probeRes.data?.valid !== true) {
      return { status: 'auth_error', httpStatus: 401, hostLabel: cfg.hostLabel };
    }
    if (
      typeof probeRes.data.tenant_id === 'string' &&
      probeRes.data.tenant_id.trim() &&
      probeRes.data.tenant_id.trim() !== tenantId.trim()
    ) {
      return { status: 'auth_error', httpStatus: 403, hostLabel: cfg.hostLabel };
    }
    return {
      status: 'live',
      hostLabel: cfg.hostLabel,
      apiBase: cfg.apiBase,
      wsBase: cfg.wsBase,
      tenantId,
    };
  }

  // ---- View 1: Overview & Incidents ----

  async getStats(signal?: AbortSignal): Promise<ApiOutcome<DashboardStats>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return {
        ok: true,
        data: {
          ...demo.stats,
          alert_tier_breakdown: {
            CRITICAL: demo.incidents.filter((i) => i.severity === 'CRITICAL').length,
            HIGH: demo.incidents.filter((i) => i.severity === 'HIGH').length,
            SUSPICIOUS: demo.incidents.filter((i) => i.severity === 'SUSPICIOUS').length,
            NOISE: demo.stats.severity_breakdown.low ?? 0,
          },
        },
      };
    }
    const res = await this.request<DashboardStats>('/api/dashboard/stats', { signal });
    if (!res.ok) return res;
    const total = res.data.total_events || 0;
    const low = res.data.severity_breakdown?.low ?? 0;
    return {
      ok: true,
      data: {
        ...res.data,
        noise_filtered_ratio: total > 0 ? low / total : 0,
      },
    };
  }

  async listIncidents(
    params: { severity?: string; status?: string; search?: string } = {},
    signal?: AbortSignal,
  ): Promise<ApiOutcome<Incident[]>> {
    const filterClient = (items: Incident[]): Incident[] => {
      const q = (params.search || '').trim().toLowerCase();
      return items.filter((it) => {
        if (params.severity && params.severity !== 'ALL' && it.severity !== params.severity) return false;
        if (params.status && params.status !== 'ALL' && it.status !== params.status) return false;
        if (!q) return true;
        return (
          it.attacker_ip.toLowerCase().includes(q) ||
          it.summary.toLowerCase().includes(q) ||
          it.id.toLowerCase().includes(q) ||
          it.mitre_techniques.some((m) => m.toLowerCase().includes(q))
        );
      });
    };

    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: filterClient(demo.incidents) };
    }
    const qs = new URLSearchParams({ page_size: '100' });
    if (params.severity && params.severity !== 'ALL' && params.severity !== 'NOISE') {
      qs.set('severity', params.severity);
    }
    if (params.status && params.status !== 'ALL') {
      qs.set('status', params.status);
    }
    const res = await this.request<{ items: Incident[] }>(`/api/v1/incidents?${qs.toString()}`, { signal });
    if (!res.ok) return res;
    return { ok: true, data: filterClient(res.data.items || []) };
  }

  async getIncidentDetail(id: string, signal?: AbortSignal): Promise<ApiOutcome<Incident>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.incidents.find((i) => i.id === id);
      if (!found) return { ok: false, status: 404, kind: 'not_found', message: 'Incident not found.' };
      return { ok: true, data: { ...found, timeline: [...(found.timeline || [])] } };
    }
    return this.request<Incident>(`/api/v1/incidents/${encodeURIComponent(id)}`, { signal });
  }

  async updateIncidentStatus(id: string, status: IncidentStatus): Promise<ApiOutcome<Incident>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.incidents.find((i) => i.id === id);
      if (!found) return { ok: false, status: 404, kind: 'not_found', message: 'Incident not found.' };
      found.status = status;
      found.updated_at = new Date().toISOString();
      return { ok: true, data: { ...found } };
    }
    return this.request<Incident>(`/api/v1/incidents/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: { status },
    });
  }

  // ---- View 2: Breadcrumb Graph ----

  async getBreadcrumbGraph(signal?: AbortSignal): Promise<ApiOutcome<BreadcrumbGraph>> {
    if (this.ctx.getMode() === 'demo') {
      const g = (await this.ctx.ensureDemoState()).graph;
      const summary = {
        node_count: g.nodes.length,
        edge_count: g.edges.length,
        active_edges: g.edges.filter((e) => e.status === 'active').length,
        triggered_edges: g.edges.filter((e) => e.status === 'triggered').length,
        revoked_edges: g.edges.filter((e) => e.status === 'revoked').length,
        total_triggers: g.edges.reduce((acc, e) => acc + e.trigger_count, 0),
        incident_count: g.summary.incident_count,
      };
      return { ok: true, data: { ...g, summary } };
    }
    const res = await this.request<BreadcrumbGraph>('/api/v1/breadcrumbs/graph?include_unlinked_assets=true', { signal });
    if (!res.ok) return res;
    // Populate safe placeholder previews (backend /graph does not return artifact.content)
    const edges = (res.data.edges || []).map((edge) => ({
      ...edge,
      artifact_preview:
        edge.artifact_preview ||
        buildLureArtifactPreview(edge.artifact_type, edge.placement_path, edge.token_value_masked || 'masked_••••', edge.target_asset_id),
    }));
    return { ok: true, data: { ...res.data, edges } };
  }

  async createBreadcrumb(input: BreadcrumbCreateInput): Promise<ApiOutcome<BreadcrumbEdge>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ mintDemoHoneytoken }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      let tokenId = input.honeytoken_id || '';
      let masked = 'demo_ht_••••';
      let tokenType = 'database_credential';
      if (input.generate_honeytoken) {
        const minted = mintDemoHoneytoken(
          demo.tenantId,
          input.target_asset_id,
          input.generate_honeytoken.token_type,
          input.generate_honeytoken.name,
        );
        demo.honeytokens.unshift(minted.meta);
        tokenId = minted.meta.token_id;
        masked = minted.meta.token_value_masked;
        tokenType = minted.meta.token_type;
      } else {
        const existing = demo.honeytokens.find((h) => h.token_id === tokenId);
        if (existing) {
          masked = existing.token_value_masked;
          tokenType = existing.token_type;
        }
      }
      const edge: BreadcrumbEdge = {
        id: `bc-demo-${Date.now().toString(36)}`,
        source: input.source_asset_id,
        target: input.target_asset_id,
        source_asset_id: input.source_asset_id,
        target_asset_id: input.target_asset_id,
        honeytoken_id: tokenId,
        honeytoken_type: tokenType,
        token_value_masked: masked,
        placement_path: input.placement_path,
        description: input.description || 'Cross-service breadcrumb link',
        status: 'active',
        trigger_count: 0,
        artifact_type: input.artifact_format === 'db_backup_conf' ? 'db_backup_conf' : 'env_file',
        created_at: new Date().toISOString(),
        last_triggered_at: null,
        artifact_preview: buildLureArtifactPreview(input.artifact_format, input.placement_path, masked, input.target_asset_id),
      };
      demo.graph.edges.push(edge);
      return { ok: true, data: edge };
    }
    const res = await this.request<Record<string, unknown>>('/api/v1/breadcrumbs', {
      method: 'POST',
      body: input,
    });
    if (!res.ok) return res;
    const artifact = (res.data.artifact || {}) as Record<string, unknown>;
    return {
      ok: true,
      data: {
        id: String(res.data.id),
        source: String(res.data.source_asset_id),
        target: String(res.data.target_asset_id),
        source_asset_id: String(res.data.source_asset_id),
        target_asset_id: String(res.data.target_asset_id),
        honeytoken_id: String(res.data.honeytoken_id),
        honeytoken_type: typeof res.data.honeytoken_type === 'string' ? res.data.honeytoken_type : null,
        token_value_masked: typeof res.data.honeytoken_value_masked === 'string' ? res.data.honeytoken_value_masked : null,
        placement_path: String(res.data.placement_path),
        description: typeof res.data.description === 'string' ? res.data.description : null,
        status: (res.data.status as BreadcrumbEdge['status']) || 'active',
        trigger_count: Number(res.data.trigger_count || 0),
        artifact_type: typeof artifact.artifact_type === 'string' ? artifact.artifact_type : null,
        created_at: typeof res.data.created_at === 'string' ? res.data.created_at : null,
        last_triggered_at: null,
        artifact_preview: buildLureArtifactPreview(
          typeof artifact.artifact_type === 'string' ? artifact.artifact_type : null,
          String(res.data.placement_path),
          typeof res.data.honeytoken_value_masked === 'string' ? res.data.honeytoken_value_masked : 'masked_••••',
          String(res.data.target_asset_id),
        ),
      },
    };
  }

  async revokeBreadcrumb(linkId: string): Promise<ApiOutcome<{ id: string; action: string }>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const edge = demo.graph.edges.find((e) => e.id === linkId);
      if (!edge) return { ok: false, status: 404, kind: 'not_found', message: 'Breadcrumb link not found.' };
      edge.status = 'revoked';
      return { ok: true, data: { id: linkId, action: 'revoked' } };
    }
    return this.request<{ id: string; action: string }>(
      `/api/v1/breadcrumbs/${encodeURIComponent(linkId)}?hard=false`,
      { method: 'DELETE' },
    );
  }

  // ---- View 3: Adaptive RL ----

  async getRLPolicy(signal?: AbortSignal): Promise<ApiOutcome<RLPolicy>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: { ...demo.rlPolicy } };
    }
    const res = await this.request<Omit<RLPolicy, 'exploration_alpha_min' | 'exploration_alpha_max'>>(
      '/api/v1/rl/policy',
      { signal },
    );
    if (!res.ok) return res;
    return {
      ok: true,
      data: {
        ...res.data,
        exploration_alpha_min: 0.0,
        exploration_alpha_max: 5.0,
      },
    };
  }

  async patchRLPolicy(patch: RLPolicyPatch): Promise<ApiOutcome<RLPolicy>> {
    if (this.ctx.getMode() === 'demo') {
      const p = (await this.ctx.ensureDemoState()).rlPolicy;
      if (patch.execution_mode !== undefined) p.execution_mode = patch.execution_mode;
      if (patch.exploration_alpha !== undefined) p.exploration_alpha = patch.exploration_alpha;
      if (patch.online_learning_enabled !== undefined) p.online_learning_enabled = patch.online_learning_enabled;
      p.updated_at = new Date().toISOString();
      return { ok: true, data: { ...p } };
    }
    const res = await this.request<Omit<RLPolicy, 'exploration_alpha_min' | 'exploration_alpha_max'>>(
      '/api/v1/rl/policy',
      { method: 'PATCH', body: patch },
    );
    if (!res.ok) return res;
    return {
      ok: true,
      data: {
        ...res.data,
        exploration_alpha_min: 0.0,
        exploration_alpha_max: 5.0,
      },
    };
  }

  async listRLDecisions(signal?: AbortSignal): Promise<ApiOutcome<RLDecision[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.rlDecisions] };
    }
    const res = await this.request<{ items: Array<Record<string, unknown>> }>(
      '/api/v1/rl/decisions?page_size=50',
      { signal },
    );
    if (!res.ok) return res;
    const mapped: RLDecision[] = (res.data.items || []).map((item) => {
      const snapshot = (item.state_snapshot || {}) as Record<string, unknown>;
      const serviceRaw = String(snapshot.asset_type || item.asset_id || 'decoy');
      return {
        decision_id: String(item.decision_id),
        tenant_id: String(item.tenant_id),
        session_id: String(item.session_id),
        asset_id: typeof item.asset_id === 'string' ? item.asset_id : null,
        service: normalizeServiceLabel(serviceRaw),
        policy_version: String(item.policy_version || 'linucb-v2'),
        policy_type: String(item.policy_type || 'linucb_v2'),
        execution_mode: (item.execution_mode as RLDecision['execution_mode']) || 'shadow',
        recommended_action_id: Number(item.recommended_action_id || 0),
        recommended_action: String(item.recommended_action || ''),
        executed_action_id: Number(item.executed_action_id || 0),
        executed_action: String(item.executed_action || ''),
        guardrail_override: Boolean(item.guardrail_override),
        guardrail_reason: typeof item.guardrail_reason === 'string' ? item.guardrail_reason : null,
        ineligible_reasons: (item.ineligible_reasons || {}) as Record<string, string>,
        action_scores: (item.action_scores || {}) as Record<string, number>,
        confidence: Number(item.confidence || 0),
        reasoning: String(item.reasoning || ''),
        created_at: String(item.created_at || new Date().toISOString()),
      };
    });
    return { ok: true, data: mapped };
  }

  // ---- View 4: Containment & Zero-Hardware Deploy ----

  async getBlocklist(format: BlocklistFormat, signal?: AbortSignal): Promise<ApiOutcome<BlocklistFeedPayload>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ renderDemoBlocklist }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      return { ok: true, data: renderDemoBlocklist(demo, format) };
    }
    const res = await this.request<string>(`/api/v1/threat-intel/blocklist?format=${format}`, {
      signal,
      expectText: true,
    });
    if (!res.ok) return res;
    if (format === 'text') {
      const lines = res.data.split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#'));
      return { ok: true, data: { format, raw: res.data, count: lines.length } };
    }
    try {
      const parsed = JSON.parse(res.data) as Record<string, unknown>;
      const formatted = JSON.stringify(parsed, null, 2);
      if (format === 'json') {
        const entries = Array.isArray(parsed.entries) ? (parsed.entries as BlocklistFeedPayload['entries']) : [];
        return { ok: true, data: { format, raw: formatted, count: Number(parsed.count ?? entries?.length ?? 0), entries } };
      }
      const objects = Array.isArray(parsed.objects) ? parsed.objects : [];
      return { ok: true, data: { format, raw: formatted, count: objects.length } };
    } catch {
      return { ok: true, data: { format, raw: res.data, count: 0 } };
    }
  }

  async listBlocklistRules(signal?: AbortSignal): Promise<ApiOutcome<BlocklistRule[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.blocklistRules] };
    }
    return this.request<BlocklistRule[]>('/api/v1/threat-intel/rules', { signal });
  }

  async createBlocklistRule(input: BlocklistRuleCreateInput): Promise<ApiOutcome<BlocklistRule>> {
    const expires_at =
      input.ttl_hours && input.ttl_hours > 0
        ? new Date(Date.now() + input.ttl_hours * 3600_000).toISOString()
        : undefined;
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const rule: BlocklistRule = {
        rule_id: `rule-demo-${Date.now().toString(36)}`,
        tenant_id: demo.tenantId,
        rule_type: input.rule_type,
        cidr_or_ip: input.cidr_or_ip.trim(),
        reason: input.reason || null,
        expires_at: expires_at || null,
        created_at: new Date().toISOString(),
      };
      demo.blocklistRules.unshift(rule);
      return { ok: true, data: rule };
    }
    return this.request<BlocklistRule>('/api/v1/threat-intel/rules', {
      method: 'POST',
      body: {
        rule_type: input.rule_type,
        cidr_or_ip: input.cidr_or_ip.trim(),
        reason: input.reason || undefined,
        expires_at,
      },
    });
  }

  async deleteBlocklistRule(ruleId: string): Promise<ApiOutcome<{ rule_id: string }>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      demo.blocklistRules = demo.blocklistRules.filter((r) => r.rule_id !== ruleId);
      return { ok: true, data: { rule_id: ruleId } };
    }
    return this.request<{ rule_id: string }>(`/api/v1/threat-intel/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    });
  }

  async listFeedTokens(signal?: AbortSignal): Promise<ApiOutcome<FeedToken[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.feedTokens] };
    }
    return this.request<FeedToken[]>('/api/v1/threat-intel/feed-tokens', { signal });
  }

  async mintFeedToken(name: string, expiresInDays = 90): Promise<ApiOutcome<MintedTokenResult<FeedToken>>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ mintDemoFeedToken }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const minted = mintDemoFeedToken(name, demo.tenantId);
      demo.feedTokens.unshift(minted.meta);
      return { ok: true, data: minted };
    }
    const res = await this.request<FeedToken & { token: string }>('/api/v1/threat-intel/feed-tokens', {
      method: 'POST',
      body: { name, expires_in_days: expiresInDays },
    });
    if (!res.ok) return res;
    const { token, ...meta } = res.data;
    return { ok: true, data: { meta, rawSecret: token || '' } };
  }

  async revokeFeedToken(tokenId: string): Promise<ApiOutcome<FeedToken>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.feedTokens.find((t) => t.token_id === tokenId);
      if (!found) return { ok: false, status: 404, kind: 'not_found', message: 'Feed token not found.' };
      found.status = 'revoked';
      return { ok: true, data: { ...found } };
    }
    // Contract Gap: backend uses POST .../revoke (no DELETE route)
    return this.request<FeedToken>(`/api/v1/threat-intel/feed-tokens/${encodeURIComponent(tokenId)}/revoke`, {
      method: 'POST',
    });
  }

  async getSnippets(signal?: AbortSignal): Promise<ApiOutcome<ContainmentSnippets>> {
    if (this.ctx.getMode() === 'demo') {
      const { buildDemoSnippets } = await this.loadDemoMod();
      return { ok: true, data: buildDemoSnippets(this.ctx.getTenantId()) };
    }
    const res = await this.request<ContainmentSnippets>('/api/v1/threat-intel/snippets', { signal });
    if (!res.ok) return res;
    return {
      ok: true,
      data: {
        ...res.data,
        snippets: {
          ...res.data.snippets,
          dns_cname: STATIC_DNS_CNAME_SNIPPET,
        },
      },
    };
  }

  async generatePersonaBundle(
    persona: BuiltinPersona,
    environment: string,
    includeRlScopes: boolean,
  ): Promise<ApiOutcome<PersonaBundleResult>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ buildDemoBundle }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const bundle = buildDemoBundle(persona, environment, demo.tenantId, includeRlScopes);
      demo.ingestTokens.unshift(bundle.ingest_token);
      return { ok: true, data: bundle };
    }
    const res = await this.request<Omit<PersonaBundleResult, 'raw_ingest_token'>>(
      '/api/v1/deployments/generate-bundle',
      {
        method: 'POST',
        body: { persona, environment, include_rl_scopes: includeRlScopes },
      },
    );
    if (!res.ok) return res;
    const rawIngest = extractIngestTokenFromYaml(res.data.docker_compose_yaml || '');
    this.ctx.recordSessionIngestToken(res.data.ingest_token);
    return {
      ok: true,
      data: {
        ...res.data,
        raw_ingest_token: rawIngest,
      },
    };
  }

  async listIngestTokens(): Promise<ApiOutcome<{ items: IngestTokenMeta[]; gapNote?: string }>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: { items: [...demo.ingestTokens] } };
    }
    // Contract Gap: backend has no GET /api/v1/tokens/ingest list route
    return {
      ok: true,
      data: {
        items: this.ctx.getSessionIngestTokens(),
        gapNote:
          'Backend exposes POST /api/v1/tokens/ingest and POST .../revoke, with no GET list endpoint. Only tokens minted during this tab session appear here.',
      },
    };
  }

  async mintIngestToken(name: string, includeRlScopes = false): Promise<ApiOutcome<MintedTokenResult<IngestTokenMeta>>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ mintDemoIngestToken }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const minted = mintDemoIngestToken(name, demo.tenantId, includeRlScopes);
      demo.ingestTokens.unshift(minted.meta);
      return { ok: true, data: minted };
    }
    const res = await this.request<IngestTokenMeta & { token: string }>('/api/v1/tokens/ingest', {
      method: 'POST',
      body: { name, include_rl_scopes: includeRlScopes },
    });
    if (!res.ok) return res;
    const { token, ...meta } = res.data;
    this.ctx.recordSessionIngestToken({ ...meta, token_prefix: maskTokenPrefix(meta.token_prefix, 'drishti_ing_') });
    return { ok: true, data: { meta, rawSecret: token || '' } };
  }

  async revokeIngestToken(tokenId: string): Promise<ApiOutcome<IngestTokenMeta>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.ingestTokens.find((t) => t.id === tokenId);
      if (!found) return { ok: false, status: 404, kind: 'not_found', message: 'Ingest token not found.' };
      found.status = 'revoked';
      return { ok: true, data: { ...found } };
    }
    // Contract Gap: backend uses POST .../revoke (no DELETE route)
    const res = await this.request<IngestTokenMeta>(
      `/api/v1/tokens/ingest/${encodeURIComponent(tokenId)}/revoke`,
      { method: 'POST' },
    );
    if (res.ok) {
      this.ctx.recordSessionIngestToken(res.data);
    }
    return res;
  }

  // ---- View 5: Assets, Honeytokens & HMAC Webhooks ----

  async listAssets(signal?: AbortSignal): Promise<ApiOutcome<DecoyAssetView[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.assets] };
    }
    const [assetsRes, depRes] = await Promise.all([
      this.request<{ items: Array<Record<string, unknown>> }>('/api/assets?page_size=100', { signal }),
      this.request<{ items: Array<Record<string, unknown>> }>('/api/deployments?page_size=100', { signal }),
    ]);
    if (!assetsRes.ok) return assetsRes;
    const depsByAsset = new Map<string, Record<string, unknown>>();
    if (depRes.ok) {
      for (const dep of depRes.data.items || []) {
        if (typeof dep.asset_id === 'string') {
          depsByAsset.set(dep.asset_id, dep);
        }
      }
    }
    const items: DecoyAssetView[] = (assetsRes.data.items || []).map((a) => {
      const assetId = String(a.asset_id);
      const dep = depsByAsset.get(assetId);
      return {
        asset_id: assetId,
        tenant_id: String(a.tenant_id),
        name: String(a.name),
        asset_type: String(a.asset_type),
        service: normalizeServiceLabel(String(a.asset_type)),
        environment: String(a.environment || 'production'),
        status: String(a.status || 'active'),
        heartbeat_status: dep ? String(dep.status || 'registered') : String(a.status || 'inactive'),
        last_heartbeat_at: dep && typeof dep.last_heartbeat_at === 'string' ? dep.last_heartbeat_at : null,
        hostname: dep && typeof dep.hostname === 'string' ? dep.hostname : null,
        port: dep && typeof dep.port === 'number' ? dep.port : null,
        deployment_id: dep && typeof dep.deployment_id === 'string' ? dep.deployment_id : null,
      };
    });
    return { ok: true, data: items };
  }

  async listHoneytokens(signal?: AbortSignal): Promise<ApiOutcome<Honeytoken[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.honeytokens] };
    }
    const res = await this.request<{ items: Honeytoken[] }>('/api/honeytokens?page_size=100', { signal });
    if (!res.ok) return res;
    return { ok: true, data: res.data.items || [] };
  }

  async createHoneytoken(input: HoneytokenCreateInput): Promise<ApiOutcome<MintedTokenResult<Honeytoken>>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ mintDemoHoneytoken }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const minted = mintDemoHoneytoken(demo.tenantId, input.asset_id, input.token_type, input.name);
      demo.honeytokens.unshift(minted.meta);
      return { ok: true, data: minted };
    }
    const res = await this.request<Honeytoken & { generated_credentials?: Record<string, unknown> }>(
      '/api/honeytokens/generate',
      { method: 'POST', body: input },
    );
    if (!res.ok) return res;
    const { generated_credentials, ...meta } = res.data;
    const rawSecret = generated_credentials ? JSON.stringify(generated_credentials) : '';
    return { ok: true, data: { meta, rawSecret } };
  }

  async rotateHoneytoken(tokenId: string): Promise<ApiOutcome<MintedTokenResult<Honeytoken>>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ mintDemoHoneytoken }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const old = demo.honeytokens.find((h) => h.token_id === tokenId);
      if (!old) return { ok: false, status: 404, kind: 'not_found', message: 'Honeytoken not found.' };
      old.status = 'rotated';
      old.updated_at = new Date().toISOString();
      const minted = mintDemoHoneytoken(demo.tenantId, old.asset_id, old.token_type, `${old.name} (rotated)`);
      demo.honeytokens.unshift(minted.meta);
      return { ok: true, data: minted };
    }
    const res = await this.request<Honeytoken & { generated_credentials?: Record<string, unknown> }>(
      `/api/honeytokens/${encodeURIComponent(tokenId)}/rotate`,
      { method: 'POST' },
    );
    if (!res.ok) return res;
    const { generated_credentials, ...meta } = res.data;
    const rawSecret = generated_credentials ? JSON.stringify(generated_credentials) : '';
    return { ok: true, data: { meta, rawSecret } };
  }

  async revokeHoneytoken(tokenId: string): Promise<ApiOutcome<Honeytoken>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.honeytokens.find((h) => h.token_id === tokenId);
      if (!found) return { ok: false, status: 404, kind: 'not_found', message: 'Honeytoken not found.' };
      found.status = 'revoked';
      found.updated_at = new Date().toISOString();
      return { ok: true, data: { ...found } };
    }
    return this.request<Honeytoken>(`/api/honeytokens/${encodeURIComponent(tokenId)}/revoke`, {
      method: 'POST',
    });
  }

  async listIntegrations(signal?: AbortSignal): Promise<ApiOutcome<IntegrationEndpoint[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.integrations] };
    }
    const res = await this.request<{ items: Array<Record<string, unknown>> }>('/api/integrations?page_size=100', { signal });
    if (!res.ok) return res;
    const items: IntegrationEndpoint[] = (res.data.items || []).map((it) => {
      const meta = (it.config_metadata || {}) as Record<string, unknown>;
      const rawFilters = Array.isArray(meta.event_filters) ? meta.event_filters.map(String) : ['incident.created', 'incident.escalated'];
      return {
        integration_id: String(it.integration_id),
        tenant_id: String(it.tenant_id),
        name: String(it.name),
        integration_type: String(it.integration_type),
        enabled: Boolean(it.enabled),
        status: String(it.status),
        endpoint_url: typeof meta.url === 'string' ? meta.url : undefined,
        event_filters: rawFilters,
        has_secret: Boolean(it.has_secret),
        secret_masked: typeof it.secret_masked === 'string' ? it.secret_masked : null,
        hmac_scheme: 'HMAC-SHA256',
        last_validated_at: typeof it.last_validated_at === 'string' ? it.last_validated_at : null,
        config_metadata: meta,
      };
    });
    return { ok: true, data: items };
  }

  async listWebhookDeliveries(signal?: AbortSignal): Promise<ApiOutcome<WebhookDelivery[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return { ok: true, data: [...demo.deliveries] };
    }
    const res = await this.request<{ items: WebhookDelivery[] }>('/api/webhooks/deliveries?page_size=50', { signal });
    if (!res.ok) return res;
    return { ok: true, data: res.data.items || [] };
  }

  // ---- View 2: Threat Intelligence & Rule Detections (Person 3) ----

  async listAlerts(params: AlertListParams = {}, signal?: AbortSignal): Promise<ApiOutcome<PaginatedAlerts>> {
    const page = Math.max(1, Math.floor(params.page ?? 1));
    const pageSize = Math.min(200, Math.max(1, Math.floor(params.page_size ?? 10)));

    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const ipQuery = (params.source_ip || '').trim().toLowerCase();
      const filtered = demo.alerts.filter((a) => {
        if (params.severity && params.severity !== 'ALL' && a.severity.toLowerCase() !== params.severity.toLowerCase()) return false;
        if (params.threat_category && params.threat_category !== 'ALL' && a.threat_category !== params.threat_category) return false;
        if (params.status && params.status !== 'ALL' && a.status.toLowerCase() !== params.status.toLowerCase()) return false;
        if (params.asset_id && a.asset_id !== params.asset_id) return false;
        if (params.attacker_id && a.attacker_id !== params.attacker_id) return false;
        if (ipQuery && !(a.source_ip || '').toLowerCase().includes(ipQuery)) return false;
        return true;
      });
      const total = filtered.length;
      const totalPages = total > 0 ? Math.ceil(total / pageSize) : 1;
      const start = (page - 1) * pageSize;
      const items = filtered.slice(start, start + pageSize).map((a) => ({
        ...a,
        related_event_ids: [...a.related_event_ids],
        mitre_techniques: a.mitre_techniques.map((m) => ({ ...m })),
        recommended_actions: [...a.recommended_actions],
        evidence: { ...a.evidence },
      }));
      return {
        ok: true,
        data: { total, page, page_size: pageSize, total_pages: totalPages, limit: pageSize, items },
      };
    }

    const qs = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
    });
    if (params.severity && params.severity !== 'ALL') qs.set('severity', params.severity.toLowerCase());
    if (params.threat_category && params.threat_category !== 'ALL') qs.set('threat_category', params.threat_category);
    if (params.status && params.status !== 'ALL') qs.set('status', params.status.toLowerCase());
    if (params.source_ip && params.source_ip.trim()) qs.set('source_ip', params.source_ip.trim());
    if (params.asset_id && params.asset_id.trim()) qs.set('asset_id', params.asset_id.trim());
    if (params.attacker_id && params.attacker_id.trim()) qs.set('attacker_id', params.attacker_id.trim());

    return this.request<PaginatedAlerts>(`/api/alerts?${qs.toString()}`, {
      signal,
      skipAuthDrop: true,
    });
  }

  async getAlert(alertId: string, signal?: AbortSignal): Promise<ApiOutcome<SecurityAlert>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.alerts.find((a) => a.alert_id === alertId);
      if (!found) {
        return { ok: false, status: 404, kind: 'not_found', message: `Security alert '${alertId}' not found.` };
      }
      return {
        ok: true,
        data: {
          ...found,
          related_event_ids: [...found.related_event_ids],
          mitre_techniques: found.mitre_techniques.map((m) => ({ ...m })),
          recommended_actions: [...found.recommended_actions],
          evidence: { ...found.evidence },
        },
      };
    }
    return this.request<SecurityAlert>(`/api/alerts/${encodeURIComponent(alertId)}`, {
      signal,
      skipAuthDrop: true,
    });
  }

  async updateAlert(
    alertId: string,
    patch: AlertUpdatePatch,
    signal?: AbortSignal,
  ): Promise<ApiOutcome<SecurityAlert>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const found = demo.alerts.find((a) => a.alert_id === alertId);
      if (!found) {
        return { ok: false, status: 404, kind: 'not_found', message: `Security alert '${alertId}' not found.` };
      }
      if (patch.status !== undefined) found.status = patch.status;
      if (patch.summary !== undefined) found.summary = patch.summary;
      if (patch.recommended_actions !== undefined) found.recommended_actions = [...patch.recommended_actions];
      found.updated_at = new Date().toISOString();
      return {
        ok: true,
        data: {
          ...found,
          related_event_ids: [...found.related_event_ids],
          mitre_techniques: found.mitre_techniques.map((m) => ({ ...m })),
          recommended_actions: [...found.recommended_actions],
          evidence: { ...found.evidence },
        },
      };
    }
    return this.request<SecurityAlert>(`/api/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      body: patch,
      signal,
      skipAuthDrop: true,
    });
  }

  async getIntelligenceOverview(signal?: AbortSignal): Promise<ApiOutcome<ThreatOverview>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ computeDemoThreatOverview }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      return { ok: true, data: computeDemoThreatOverview(demo) };
    }
    return this.request<ThreatOverview>('/api/intelligence/overview', {
      signal,
      skipAuthDrop: true,
    });
  }

  async getMitreMatrix(signal?: AbortSignal): Promise<ApiOutcome<MitreMatrix>> {
    if (this.ctx.getMode() === 'demo') {
      const m = (await this.ctx.ensureDemoState()).mitreMatrix;
      const tactics: MitreMatrix['tactics'] = {};
      for (const [k, list] of Object.entries(m.tactics)) {
        tactics[k] = list.map((item) => ({ ...item }));
      }
      return { ok: true, data: { tactics, total_techniques_detected: m.total_techniques_detected } };
    }
    return this.request<MitreMatrix>('/api/intelligence/mitre-matrix', {
      signal,
      skipAuthDrop: true,
    });
  }

  async getCorrelationSequences(signal?: AbortSignal): Promise<ApiOutcome<CorrelatedSequencesResponse>> {
    if (this.ctx.getMode() === 'demo') {
      const seqs = (await this.ctx.ensureDemoState()).correlationSequences.map((s) => ({
        ...s,
        stages: [...s.stages],
        assets_involved: [...s.assets_involved],
      }));
      return { ok: true, data: { total_sequences: seqs.length, sequences: seqs } };
    }
    return this.request<CorrelatedSequencesResponse>('/api/intelligence/correlation/sequences', {
      signal,
      skipAuthDrop: true,
    });
  }

  async getAttackerNarrative(attackerId: string, signal?: AbortSignal): Promise<ApiOutcome<AttackerNarrative>> {
    if (this.ctx.getMode() === 'demo') {
      const found = (await this.ctx.ensureDemoState()).attackerNarratives[attackerId];
      if (!found) {
        return { ok: false, status: 404, kind: 'not_found', message: `No profile recorded for ${attackerId}.` };
      }
      return {
        ok: true,
        data: {
          ...found,
          stages_observed: [...found.stages_observed],
          targeted_assets: [...found.targeted_assets],
          recommendations: [...found.recommendations],
        },
      };
    }
    return this.request<AttackerNarrative>(
      `/api/intelligence/attackers/${encodeURIComponent(attackerId)}/narrative`,
      { signal, skipAuthDrop: true },
    );
  }

  async getAttackerTimeline(attackerId: string, signal?: AbortSignal): Promise<ApiOutcome<AttackerTimeline>> {
    if (this.ctx.getMode() === 'demo') {
      const found = (await this.ctx.ensureDemoState()).attackerTimelines[attackerId];
      if (!found) {
        return { ok: false, status: 404, kind: 'not_found', message: `No timeline recorded for ${attackerId}.` };
      }
      return {
        ok: true,
        data: {
          ...found,
          milestones: found.milestones.map((m) => ({ ...m })),
        },
      };
    }
    return this.request<AttackerTimeline>(
      `/api/intelligence/attackers/${encodeURIComponent(attackerId)}/timeline`,
      { signal, skipAuthDrop: true },
    );
  }

  async listWebsites(signal?: AbortSignal): Promise<ApiOutcome<MonitoredWebsite[]>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      return {
        ok: true,
        data: demo.websites.map((w) => ({ ...w, trap_paths: [...w.trap_paths] })),
      };
    }
    return this.request<MonitoredWebsite[]>('/api/v1/websites', { signal });
  }

  async createWebsite(input: WebsiteCreateInput): Promise<ApiOutcome<MonitoredWebsite>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const randHex = Array.from({ length: 24 }, (_, i) => ((Date.now() + i * 17) % 16).toString(16)).join('');
      const site: MonitoredWebsite = {
        id: demo.websites.length + 1,
        site_id: `drishti_site_${randHex}`,
        tenant_id: this.ctx.getTenantId(),
        name: input.name,
        origin: input.origin,
        trap_paths: input.trap_paths?.length
          ? [...input.trap_paths]
          : ['/.env', '/wp-login.php', '/admin/backup', '/api/internal/debug'],
        is_active: true,
        connection_status: 'waiting',
        last_event_at: null,
        created_at: new Date().toISOString(),
      };
      demo.websites.unshift(site);
      return { ok: true, data: { ...site, trap_paths: [...site.trap_paths] } };
    }
    return this.request<MonitoredWebsite>('/api/v1/websites', {
      method: 'POST',
      body: input,
    });
  }

  async deleteWebsite(siteId: string): Promise<ApiOutcome<{ status: string; site_id: string; action: string }>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      demo.websites = demo.websites.filter((w) => w.site_id !== siteId);
      return { ok: true, data: { status: 'success', site_id: siteId, action: 'deleted' } };
    }
    return this.request<{ status: string; site_id: string; action: string }>(
      `/api/v1/websites/${encodeURIComponent(siteId)}`,
      { method: 'DELETE' },
    );
  }

  async getWebsiteConnectors(siteId: string, signal?: AbortSignal): Promise<ApiOutcome<WebsiteConnectors>> {
    if (this.ctx.getMode() === 'demo') {
      const [{ buildDemoWebsiteConnectors }, demo] = await Promise.all([this.loadDemoMod(), this.ctx.ensureDemoState()]);
      const site = demo.websites.find((w) => w.site_id === siteId);
      if (!site) {
        return { ok: false, status: 404, kind: 'not_found', message: 'Website not found.' };
      }
      return { ok: true, data: buildDemoWebsiteConnectors(site) };
    }
    return this.request<WebsiteConnectors>(`/api/v1/websites/${encodeURIComponent(siteId)}/connectors`, { signal });
  }

  async sendWebsiteTestEvent(siteId: string): Promise<ApiOutcome<BeaconAccepted>> {
    if (this.ctx.getMode() === 'demo') {
      const demo = await this.ctx.ensureDemoState();
      const site = demo.websites.find((w) => w.site_id === siteId);
      if (!site) {
        return { ok: false, status: 404, kind: 'not_found', message: 'Website not found.' };
      }
      site.last_event_at = new Date().toISOString();
      site.connection_status = 'connected';
      return {
        ok: true,
        data: {
          status: 'accepted',
          site_id: site.site_id,
          trap_type: 'test_trap',
          persisted: 1,
          event_id: `demo-evt-${Date.now()}`,
        },
      };
    }
    return this.request<BeaconAccepted>(`/api/v1/websites/${encodeURIComponent(siteId)}/test-event`, {
      method: 'POST',
    });
  }
}
