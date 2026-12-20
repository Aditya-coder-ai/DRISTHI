/**
 * Toast coalescing coordinator for overlapping Incident & Rule Alert WS frames.
 *
 * Policy:
 * - Key: `(tenant_id, source_ip)`. Events without a usable `source_ip` are never coalesced.
 * - Window: 3000 ms. Hold first qualifying event for 750 ms waiting for a peer event of the other kind.
 * - Paired arrival (`alert` + `incident` within window): emit exactly ONE toast:
 *   - Active view !== `intelligence` -> emit the Incident toast.
 *   - Active view === `intelligence` -> emit the Rule Alert toast.
 *   Suppress further toasts for that key until the 3000 ms window expires.
 * - Lone `NEW_ALERT` outside `#intelligence`: NO toast unless severity is `CRITICAL` (updates badge only).
 * - Injectable clock supports deterministic fake-timer testing.
 */

import type { RouteId } from './router';
import type { IncidentSeverity, ToastMessage } from './types';

export const COALESCE_WINDOW_MS = 3000;
export const COALESCE_HOLD_MS = 750;

export interface ToastClock {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
}

export const defaultToastClock: ToastClock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => window.setTimeout(fn, ms),
  clearTimeout: (id) => window.clearTimeout(id as number),
};

export interface CoalesceCandidate {
  kind: 'alert' | 'incident';
  tenantId: string;
  sourceIp?: string | null;
  severity: IncidentSeverity;
  toast: Omit<ToastMessage, 'id'>;
  shouldToastAlone: boolean;
}

interface PendingWindow {
  windowExpiresAt: number;
  holdTimer: unknown | null;
  emitted: boolean;
  alertCandidate: CoalesceCandidate | null;
  incidentCandidate: CoalesceCandidate | null;
}

function normalizeSourceIp(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '';
  const clean = raw.trim();
  if (!clean || clean === '—' || clean.toLowerCase() === 'unknown') return '';
  return clean;
}

export class ToastCoalescer {
  private readonly clock: ToastClock;
  private readonly getActiveRoute: () => RouteId;
  private readonly onEmit: (toast: Omit<ToastMessage, 'id'>) => void;
  private readonly windows = new Map<string, PendingWindow>();

  constructor(opts: {
    clock?: ToastClock;
    getActiveRoute: () => RouteId;
    onEmit: (toast: Omit<ToastMessage, 'id'>) => void;
  }) {
    this.clock = opts.clock ?? defaultToastClock;
    this.getActiveRoute = opts.getActiveRoute;
    this.onEmit = opts.onEmit;
  }

  submit(candidate: CoalesceCandidate): void {
    const ip = normalizeSourceIp(candidate.sourceIp);
    // Events without a source_ip are never coalesced.
    if (!ip) {
      if (this.shouldEmitCandidateAlone(candidate)) {
        this.onEmit(candidate.toast);
      }
      return;
    }

    const now = this.clock.now();
    const key = `${candidate.tenantId}::${ip}`;
    this.pruneExpired(now);

    const existing = this.windows.get(key);
    if (existing && now < existing.windowExpiresAt) {
      if (existing.emitted) {
        // Suppress further toasts for this key until window expires.
        return;
      }
      if (candidate.kind === 'alert' && !existing.alertCandidate) {
        existing.alertCandidate = candidate;
      } else if (candidate.kind === 'incident' && !existing.incidentCandidate) {
        existing.incidentCandidate = candidate;
      }

      if (existing.alertCandidate && existing.incidentCandidate) {
        this.flushWindow(key, existing, true);
      }
      return;
    }

    const entry: PendingWindow = {
      windowExpiresAt: now + COALESCE_WINDOW_MS,
      holdTimer: null,
      emitted: false,
      alertCandidate: candidate.kind === 'alert' ? candidate : null,
      incidentCandidate: candidate.kind === 'incident' ? candidate : null,
    };
    this.windows.set(key, entry);

    entry.holdTimer = this.clock.setTimeout(() => {
      entry.holdTimer = null;
      this.flushWindow(key, entry, false);
    }, COALESCE_HOLD_MS);
  }

  reset(): void {
    for (const entry of this.windows.values()) {
      if (entry.holdTimer !== null) {
        this.clock.clearTimeout(entry.holdTimer);
        entry.holdTimer = null;
      }
    }
    this.windows.clear();
  }

  private shouldEmitCandidateAlone(candidate: CoalesceCandidate): boolean {
    if (!candidate.shouldToastAlone) return false;
    if (candidate.kind === 'alert') {
      const route = this.getActiveRoute();
      if (route !== 'intelligence' && candidate.severity !== 'CRITICAL') {
        return false;
      }
    }
    return true;
  }

  private flushWindow(key: string, entry: PendingWindow, paired: boolean): void {
    if (this.windows.get(key) !== entry || entry.emitted) return;
    if (entry.holdTimer !== null) {
      this.clock.clearTimeout(entry.holdTimer);
      entry.holdTimer = null;
    }

    const route = this.getActiveRoute();
    if (paired && entry.alertCandidate && entry.incidentCandidate) {
      entry.emitted = true;
      const chosen = route === 'intelligence' ? entry.alertCandidate : entry.incidentCandidate;
      this.onEmit(chosen.toast);
      return;
    }

    const lone = entry.incidentCandidate ?? entry.alertCandidate;
    if (lone && this.shouldEmitCandidateAlone(lone)) {
      entry.emitted = true;
      this.onEmit(lone.toast);
    }
  }

  private pruneExpired(now: number): void {
    for (const [key, entry] of this.windows.entries()) {
      if (entry.holdTimer === null && now >= entry.windowExpiresAt) {
        this.windows.delete(key);
      }
    }
  }
}
