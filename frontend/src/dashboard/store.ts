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
import { createDemoState, type DemoState } from './demoData';
import { secretVault } from './secretVault';
import type {
  IngestTokenMeta,
  LiveTelemetryItem,
  Mode,
  ToastMessage,
  WsEvent,
} from './types';
import { DashboardWsClient } from './wsClient';

export interface SessionState {
  mode: Mode;
  hostLabel: string;
  tenantId: string;
  epoch: number;
  openCriticalCount: number;
}

const MAX_TELEMETRY_HISTORY = 40;
const MAX_TOASTS = 4;

export class DashboardStore {
  private mode: Mode = 'demo';
  private hostLabel = 'demo';
  private tenantId: string;
  private epoch = 1;
  private openCriticalCount = 0;
  private demoState: DemoState;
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
  readonly api: DashboardApiClient;

  constructor() {
    const meta = getStoredSessionMeta();
    this.tenantId = meta.tenantId;
    this.demoState = createDemoState(this.tenantId);
    this.telemetryHistory = [...this.demoState.telemetry];
    this.recomputeOpenCriticalFromDemo();

    this.ws = new DashboardWsClient((ev) => this.handleWsEvent(ev));
    this.api = new DashboardApiClient({
      getMode: () => this.mode,
      getTenantId: () => this.tenantId,
      getEpoch: () => this.epoch,
      getSessionSignal: () => this.sessionAbort.signal,
      getDemoState: () => this.demoState,
      getSessionIngestTokens: () => [...this.sessionIngestTokens],
      recordSessionIngestToken: (tok) => this.upsertSessionIngestToken(tok),
      onAuthFailure: () => {
        this.dropToDemoOnAuthError();
      },
    });
  }

  getState(): SessionState {
    return {
      mode: this.mode,
      hostLabel: this.hostLabel,
      tenantId: this.tenantId,
      epoch: this.epoch,
      openCriticalCount: this.openCriticalCount,
    };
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
    if (this.mode !== 'demo') return;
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
    const probe = await this.api.probeConnection(meta.tenantId);
    if (probe.status === 'live') {
      this.mode = 'live';
      this.hostLabel = probe.hostLabel;
      this.tenantId = probe.tenantId;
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
    this.demoState = createDemoState(this.tenantId);
    this.telemetryHistory = [...this.demoState.telemetry];
    this.recomputeOpenCriticalFromDemo();
    this.emitState();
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

    const probe = await this.api.probeConnection(cleanTenant, cleanKey || undefined);

    if (probe.status === 'live') {
      setStoredSession(cleanTenant, cleanKey || undefined);
      this.mode = 'live';
      this.hostLabel = probe.hostLabel;
      this.tenantId = cleanTenant;
      this.telemetryHistory = [];
      this.emitState();
      this.ws.connect(probe.wsBase, cleanTenant);
      void this.refreshLiveOpenCount();
      return { status: 'connected', hostLabel: probe.hostLabel, tenantId: cleanTenant };
    }

    if (probe.status === 'auth_error') {
      // Never persist a key that returned 401/403
      clearStoredApiKey();
      this.mode = 'demo';
      this.hostLabel = 'demo';
      this.recomputeOpenCriticalFromDemo();
      this.emitState();
      return { status: 'auth_error', httpStatus: probe.httpStatus };
    }

    // Backend unreachable — store tenant preference only if key isn't rejected, keep DEMO
    setStoredSession(cleanTenant, undefined);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.recomputeOpenCriticalFromDemo();
    this.emitState();
    return { status: 'unreachable', hostLabel: probe.hostLabel, staticHost: probe.staticHost };
  }

  disconnectToDemo(): void {
    clearStoredSession();
    const fallbackTenant = getStoredSessionMeta().tenantId;
    this.isolateAndReset(fallbackTenant);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.recomputeOpenCriticalFromDemo();
    this.emitState();
  }

  destroy(): void {
    this.epoch += 1;
    this.sessionAbort.abort();
    this.ws.close();
    secretVault.clearAll();
    this.clearToasts();
  }

  private isolateAndReset(nextTenantId: string): void {
    // 1. Abort all in-flight requests
    this.epoch += 1;
    this.sessionAbort.abort();
    this.sessionAbort = new AbortController();

    // 2. Close WebSocket
    this.ws.close();

    // 3. Clear every in-memory cache, ephemeral secrets, and notify views
    secretVault.clearAll();
    this.tenantId = nextTenantId;
    this.sessionIngestTokens = [];
    this.telemetryHistory = [];
    this.openCriticalCount = 0;
    this.demoState = createDemoState(nextTenantId);
    this.telemetryHistory = [...this.demoState.telemetry];

    // 4. Drop pending toasts
    this.clearToasts();

    this.tenantResetListeners.forEach((fn) => fn());
  }

  private dropToDemoOnAuthError(): void {
    clearStoredApiKey();
    if (this.mode === 'demo') return;
    this.isolateAndReset(this.tenantId);
    this.mode = 'demo';
    this.hostLabel = 'demo';
    this.recomputeOpenCriticalFromDemo();
    this.emitState();
    this.pushToast({
      severity: 'HIGH',
      title: 'Session Expired',
      message: 'API key rejected (401/403). Switched to DEMO MODE; rejected key was not saved.',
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

    // Toast strictly for CRITICAL/HIGH incidents and rl.action_selected
    if (
      (event.type === 'incident.created' || event.type === 'incident.updated') &&
      (event.data.severity === 'CRITICAL' || event.data.severity === 'HIGH')
    ) {
      this.pushToast({
        severity: event.data.severity,
        title: `${event.data.severity} Incident`,
        message: `${event.data.attacker_ip} — ${event.data.summary}`,
        route: 'overview',
      });
      if (this.mode === 'live') void this.refreshLiveOpenCount();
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
