/**
 * Central SOC dashboard state store, strict tenant-switch isolation sequence,
 * WebSocket event fan-out, and filtered toast queue.
 */

import {
  clearStoredApiKey,
  clearStoredSession,
  getStoredSessionMeta,
  setStoredSession,
} from '../lib/bridgeCore';
import { DashboardApiClient } from './api';
import type { DemoState } from './demoData';
import { redactIntelText } from './redaction';
import type { RouteId } from './router';
import { secretVault } from './secretVault';
import { ToastCoalescer, type ToastClock } from './toastCoalescer';
import type {
  IncidentSeverity,
  IngestTokenMeta,
  IntelligenceSubTab,
  LiveTelemetryItem,
  Mode,
  ToastMessage,
  WsEvent,
} from './types';
import { DashboardWsClient, parseDashboardWsFrame } from './wsClient';

export interface SessionState {
  mode: Mode;
  hostLabel: string;
  tenantId: string;
  epoch: number;
  openCriticalCount: number;
  unreadAlertCount: number;
  activeRoute: RouteId;
  intelligenceSubTab: IntelligenceSubTab;
}

const MAX_TELEMETRY_HISTORY = 40;
const MAX_TOASTS = 4;

export interface DashboardStoreOptions {
  clock?: ToastClock;
}

export class DashboardStore {
  private mode: Mode = 'demo';
  private hostLabel = 'demo';
  private tenantId: string;
  private epoch = 1;
  private openCriticalCount = 0;
  private unreadAlertCount = 0;
  private activeRoute: RouteId = 'overview';
  private intelligenceSubTab: IntelligenceSubTab = 'detections';
  private demoState: DemoState | null = null;
  private demoMod: typeof import('./demoData') | null = null;
  private demoModPromise: Promise<typeof import('./demoData')> | null = null;
  private sessionAbort = new AbortController();
  private sessionIngestTokens: IngestTokenMeta[] = [];
  private telemetryHistory: LiveTelemetryItem[] = [];
  private toasts: ToastMessage[] = [];
  private toastTimers = new Map<string, number>();

  private readonly stateListeners = new Set<(state: SessionState) => void>();
  private readonly wsListeners = new Set<(event: WsEvent) => void>();
  private readonly toastListeners = new Set<(toasts: ToastMessage[]) => void>();
  private readonly tenantResetListeners = new Set<() => void>();

  private readonly ws: DashboardWsClient;
  private readonly coalescer: ToastCoalescer;
  readonly api: DashboardApiClient;

  constructor(options: DashboardStoreOptions = {}) {
    const meta = getStoredSessionMeta();
    this.tenantId = meta.tenantId;

    this.coalescer = new ToastCoalescer({
      clock: options.clock,
      getActiveRoute: () => this.activeRoute,
      onEmit: (toast) => this.pushToast(toast),
    });
    this.ws = new DashboardWsClient(
      (ev) => this.handleWsEvent(ev),
      (code) => this.dropToDemoOnAuthError(code),
    );
    this.api = new DashboardApiClient({
      getMode: () => this.mode,
      getTenantId: () => this.tenantId,
      getEpoch: () => this.epoch,
      getSessionSignal: () => this.sessionAbort.signal,
      ensureDemoState: () => this.ensureDemoState(),
      getSessionIngestTokens: () => [...this.sessionIngestTokens],
      recordSessionIngestToken: (tok) => this.upsertSessionIngestToken(tok),
      onAuthFailure: (status) => {
        this.dropToDemoOnAuthError(status);
      },
    });
  }

  private loadDemoMod(): Promise<typeof import('./demoData')> {
    if (!this.demoModPromise) {
      this.demoModPromise = import('./demoData').then((mod) => {
        this.demoMod = mod;
        return mod;
      });
    }
    return this.demoModPromise;
  }

  private async ensureDemoState(): Promise<DemoState> {
    const expectedTenant = this.tenantId;
    if (this.demoState && this.demoState.tenantId === expectedTenant) {
      return this.demoState;
    }
    const mod = await this.loadDemoMod();
    if (!this.demoState || this.demoState.tenantId !== this.tenantId) {
      this.demoState = mod.createDemoState(this.tenantId);
    }
    return this.demoState;
  }

  private async hydrateDemoState(expectedEpoch: number): Promise<void> {
    const demo = await this.ensureDemoState();
    if (expectedEpoch !== this.epoch || this.mode !== 'demo') return;
    this.telemetryHistory = [...demo.telemetry];
    this.recomputeOpenCriticalFromDemo();
    this.emitState();
  }

  getState(): SessionState {
    return {
      mode: this.mode,
      hostLabel: this.hostLabel,
      tenantId: this.tenantId,
      epoch: this.epoch,
      openCriticalCount: this.openCriticalCount,
      unreadAlertCount: this.unreadAlertCount,
      activeRoute: this.activeRoute,
      intelligenceSubTab: this.intelligenceSubTab,
    };
  }

  setActiveRoute(route: RouteId): void {
    const changedRoute = this.activeRoute !== route;
    this.activeRoute = route;
    let changedBadge = false;
    if (route === 'intelligence' && this.unreadAlertCount > 0) {
      this.unreadAlertCount = 0;
      changedBadge = true;
    }
    if (changedRoute || changedBadge) {
      this.emitState();
    }
  }

  getIntelligenceSubTab(): IntelligenceSubTab {
    return this.intelligenceSubTab;
  }

  setIntelligenceSubTab(tab: IntelligenceSubTab): void {
    if (this.intelligenceSubTab === tab) return;
    this.intelligenceSubTab = tab;
    this.emitState();
  }

  ingestWsFrame(raw: string): boolean {
    const parsed = parseDashboardWsFrame(raw, this.tenantId);
    if (!parsed) return false;
    this.handleWsEvent(parsed);
    return true;
  }

  simulateDemoCoalescedPair(sourceIp = '203.0.113.50'): boolean {
    if (this.mode !== 'demo' || !this.demoMod) return false;
    const { alertFrame, incidentFrame } = this.demoMod.buildDemoCoalescedFrames(this.tenantId, sourceIp);
    this.ingestWsFrame(alertFrame);
    this.ingestWsFrame(incidentFrame);
    return true;
  }

  getTelemetryHistory(): LiveTelemetryItem[] {
    return [...this.telemetryHistory];
  }

  getSessionSignal(): AbortSignal {
    return this.sessionAbort.signal;
  }

  setOpenCriticalCount(count: number): void {
    const safe = Math.max(0, Math.floor(count));
    if (safe === this.openCriticalCount) return;
    this.openCriticalCount = safe;
    this.emitState();
  }

  recomputeOpenCriticalFromDemo(): void {
    if (this.mode !== 'demo' || !this.demoState) return;
    const count = this.demoState.incidents.filter(
      (i) =>
        (i.severity === 'CRITICAL' || i.severity === 'HIGH') &&
        (i.status === 'open' || i.status === 'investigating'),
    ).length;
    this.setOpenCriticalCount(count);
  }

  subscribeState(fn: (s: SessionState) => void): () => void {
    this.stateListeners.add(fn);
    fn(this.getState());
    return () => {
      this.stateListeners.delete(fn);
    };
  }

  subscribeWs(fn: (ev: WsEvent) => void): () => void {
    this.wsListeners.add(fn);
    return () => {
      this.wsListeners.delete(fn);
    };
  }

  subscribeToasts(fn: (toasts: ToastMessage[]) => void): () => void {
    this.toastListeners.add(fn);
    fn([...this.toasts]);
    return () => {
      this.toastListeners.delete(fn);
    };
  }

  subscribeTenantReset(fn: () => void): () => void {
    this.tenantResetListeners.add(fn);
    return () => {
      this.tenantResetListeners.delete(fn);
    };
  }

  pushToast(toast: Omit<ToastMessage, 'id'>): void {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const next: ToastMessage = { ...toast, id };
    this.toasts = [next, ...this.toasts].slice(0, MAX_TOASTS);
    this.emitToasts();
    const timer = window.setTimeout(() => this.dismissToast(id), 7000);
    this.toastTimers.set(id, timer);
  }

  dismissToast(id: string): void {
    const timer = this.toastTimers.get(id);
    if (timer) {
      window.clearTimeout(timer);
      this.toastTimers.delete(id);
    }
    this.toasts = this.toasts.filter((t) => t.id !== id);
    this.emitToasts();
  }

  clearToasts(): void {
    this.toastTimers.forEach((timer) => window.clearTimeout(timer));
    this.toastTimers.clear();
    if (this.toasts.length) {
      this.toasts = [];
      this.emitToasts();
    }
  }

  async boot(): Promise<void> {
    const meta = getStoredSessionMeta();
    const bootEpoch = this.epoch;
    const probe = await this.api.probeConnection(meta.tenantId);
    if (bootEpoch !== this.epoch) return;
    if (probe.status === 'live') {
      this.mode = 'live';
      this.hostLabel = probe.hostLabel;
      this.tenantId = probe.tenantId;
      this.demoState = null;
      this.telemetryHistory = [];
      this.emitState();
      this.ws.connect(probe.wsBase, probe.tenantId);
      void this.refreshLiveOpenCount();
      return;
    }
    if (probe.status === 'auth_error') {
      clearStoredApiKey();
    }
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.tenantId = meta.tenantId;
    await this.hydrateDemoState(bootEpoch);
  }

  /**
   * Strict tenant isolation sequence:
   * 1. Abort all in-flight requests (increment epoch, replace AbortController)
   * 2. Close WebSocket
   * 3. Clear every in-memory cache, demo state, view state, and secretVault
   * 4. Drop pending toasts
   * 5. Probe and reconnect under the new tenant (never persist a rejected key)
   */
  async connectWorkspace(
    newTenantId: string,
    candidateApiKey?: string,
  ): Promise<
    | { status: 'connected'; hostLabel: string; tenantId: string }
    | { status: 'auth_error'; httpStatus: 401 | 403 }
    | { status: 'unreachable'; hostLabel: string; staticHost: boolean }
  > {
    const cleanTenant = newTenantId.trim().toLowerCase();
    const cleanKey = candidateApiKey !== undefined ? candidateApiKey.trim() : '';

    this.isolateAndReset(cleanTenant);
    const reqEpoch = this.epoch;

    const probe = await this.api.probeConnection(cleanTenant, cleanKey || undefined, true);
    if (reqEpoch !== this.epoch) {
      return { status: 'unreachable', hostLabel: 'demo', staticHost: false };
    }

    if (probe.status === 'live') {
      setStoredSession(cleanTenant, cleanKey || undefined);
      this.mode = 'live';
      this.hostLabel = probe.hostLabel;
      this.tenantId = cleanTenant;
      this.demoState = null;
      this.telemetryHistory = [];
      this.emitState();
      this.ws.connect(probe.wsBase, cleanTenant, cleanKey || undefined);
      void this.refreshLiveOpenCount();
      return { status: 'connected', hostLabel: probe.hostLabel, tenantId: cleanTenant };
    }

    if (probe.status === 'auth_error') {
      // Never persist a key that returned 401/403
      clearStoredApiKey();
      this.mode = 'demo';
      this.hostLabel = 'demo';
      await this.hydrateDemoState(reqEpoch);
      return { status: 'auth_error', httpStatus: probe.httpStatus };
    }

    // Backend unreachable — store tenant preference only if key isn't rejected, keep DEMO
    setStoredSession(cleanTenant, undefined);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    await this.hydrateDemoState(reqEpoch);
    return { status: 'unreachable', hostLabel: probe.hostLabel, staticHost: probe.staticHost };
  }

  disconnectToDemo(): void {
    clearStoredSession();
    const fallbackTenant = getStoredSessionMeta().tenantId;
    this.isolateAndReset(fallbackTenant);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.emitState();
    void this.hydrateDemoState(this.epoch);
  }

  destroy(): void {
    this.epoch += 1;
    this.sessionAbort.abort();
    this.ws.close();
    this.coalescer.reset();
    secretVault.clearAll();
    this.clearToasts();
  }

  private isolateAndReset(nextTenantId: string): void {
    // 1. Abort all in-flight requests
    this.epoch += 1;
    this.sessionAbort.abort();
    this.sessionAbort = new AbortController();

    // 2. Close WebSocket & reset coalescing timers
    this.ws.close();
    this.coalescer.reset();

    // 3. Clear every in-memory cache, ephemeral secrets, intelligence state, and notify views
    secretVault.clearAll();
    this.tenantId = nextTenantId;
    this.sessionIngestTokens = [];
    this.telemetryHistory = [];
    this.openCriticalCount = 0;
    this.unreadAlertCount = 0;
    this.intelligenceSubTab = 'detections';
    this.demoState = null;

    // 4. Drop pending toasts
    this.clearToasts();

    this.tenantResetListeners.forEach((fn) => fn());
  }

  private dropToDemoOnAuthError(reasonCode?: number): void {
    clearStoredApiKey();
    if (this.mode === 'demo') return;
    this.isolateAndReset(this.tenantId);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.emitState();
    void this.hydrateDemoState(this.epoch);
    const label = reasonCode === 4401 || reasonCode === 4403 ? `WS ${reasonCode}` : `${reasonCode ?? '401/403'}`;
    this.pushToast({
      severity: 'HIGH',
      title: 'Session Expired',
      message: `API key rejected (${label}). Switched to DEMO MODE; rejected key was not saved.`,
    });
  }

  private upsertSessionIngestToken(meta: IngestTokenMeta): void {
    const idx = this.sessionIngestTokens.findIndex((t) => t.id === meta.id);
    if (idx >= 0) this.sessionIngestTokens[idx] = meta;
    else this.sessionIngestTokens.unshift(meta);
  }

  private async refreshLiveOpenCount(): Promise<void> {
    const res = await this.api.listIncidents({}, this.sessionAbort.signal);
    if (!res.ok) return;
    const count = res.data.filter(
      (i) =>
        (i.severity === 'CRITICAL' || i.severity === 'HIGH') &&
        (i.status === 'open' || i.status === 'investigating'),
    ).length;
    this.setOpenCriticalCount(count);
  }

  private handleWsEvent(event: WsEvent): void {
    this.telemetryHistory = [event.item, ...this.telemetryHistory].slice(0, MAX_TELEMETRY_HISTORY);

    // Coalesced toast policy for Incident + NEW_ALERT frames sharing (tenant_id, source_ip)
    if (event.type === 'incident.created' || event.type === 'incident.updated') {
      const qualifiesAlone = event.data.severity === 'CRITICAL' || event.data.severity === 'HIGH';
      this.coalescer.submit({
        kind: 'incident',
        tenantId: this.tenantId,
        sourceIp: event.data.attacker_ip,
        severity: event.data.severity,
        shouldToastAlone: qualifiesAlone,
        toast: {
          severity: event.data.severity,
          title: `${event.data.severity} Incident`,
          message: `${event.data.attacker_ip} — ${redactIntelText(event.data.summary, 'Incident updated', 140)}`,
          route: 'overview',
        },
      });
      if (this.mode === 'live' && qualifiesAlone) void this.refreshLiveOpenCount();
    } else if (event.type === 'NEW_ALERT') {
      if (this.activeRoute !== 'intelligence') {
        this.unreadAlertCount += 1;
        this.emitState();
      }
      const rawSev = event.data.severity.toLowerCase();
      const sev: IncidentSeverity =
        rawSev === 'critical' ? 'CRITICAL' : rawSev === 'high' ? 'HIGH' : rawSev === 'medium' ? 'SUSPICIOUS' : 'NOISE';
      this.coalescer.submit({
        kind: 'alert',
        tenantId: this.tenantId,
        sourceIp: event.data.source_ip,
        severity: sev,
        shouldToastAlone: true,
        toast: {
          severity: sev,
          title: `${sev} Rule Alert`,
          message: `${event.data.source_ip ? `${event.data.source_ip} — ` : ''}${redactIntelText(event.data.title, 'Rule detection triggered', 120)}`,
          route: 'intelligence',
        },
      });
    } else if (event.type === 'LATERAL_MOVEMENT_DETECTED') {
      const sev = event.item.severity;
      if (sev === 'CRITICAL' || sev === 'HIGH') {
        this.pushToast({
          severity: sev,
          title: 'Lateral Movement Detected',
          message: event.item.message,
          route: 'breadcrumbs',
        });
      }
    } else if (event.type === 'rl.action_selected') {
      this.pushToast({
        severity: event.data.execution_mode === 'active' ? 'HIGH' : 'SUSPICIOUS',
        title: `RL ${event.data.execution_mode.toUpperCase()}`,
        message: `${event.data.recommended_action} (${Math.round(event.data.confidence * 100)}%)`,
        route: 'rl',
      });
    }

    this.wsListeners.forEach((fn) => fn(event));
  }

  private emitState(): void {
    const snapshot = this.getState();
    this.stateListeners.forEach((fn) => fn(snapshot));
  }

  private emitToasts(): void {
    const snapshot = [...this.toasts];
    this.toastListeners.forEach((fn) => fn(snapshot));
  }
}
