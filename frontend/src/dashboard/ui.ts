/**
 * Canonical SOC dashboard UI atoms, validators, WAI-ARIA tab helper,
 * and focus-trapped modal/drawer controller.
 */

import { handleFocusTrapTab } from '../lib/bridgeCore';
import { escHtml } from '../utils/dom';

export type BadgeVariant = 'critical' | 'high' | 'suspicious' | 'muted';

const CRITICAL_STATES = new Set(['critical', 'triggered']);
const HIGH_STATES = new Set(['high', 'investigating', 'active', 'delivered', 'verified']);
const SUSPICIOUS_STATES = new Set(['suspicious', 'shadow', 'open', 'pending', 'retrying']);
const MUTED_STATES = new Set([
  'noise',
  'resolved',
  'revoked',
  'disabled',
  'false_positive',
  'expired',
  'rotated',
  'inactive',
  'suspended',
  'decommissioned',
  'failed',
  'error',
  'configured',
  'low',
]);

export function classifyBadgeState(rawState: string): BadgeVariant {
  const key = rawState.trim().toLowerCase();
  if (CRITICAL_STATES.has(key)) return 'critical';
  if (HIGH_STATES.has(key)) return 'high';
  if (SUSPICIOUS_STATES.has(key)) return 'suspicious';
  if (MUTED_STATES.has(key)) return 'muted';
  if (key === 'medium') return 'suspicious';
  return 'muted';
}

/**
 * Single canonical severity/status badge renderer.
 * Never relies on color alone; always includes text label and accessible dot.
 */
export function badge(rawState: string, labelOverride?: string): string {
  const clean = (rawState || 'unknown').trim();
  const variant = classifyBadgeState(clean);
  const label = (labelOverride || clean).replace(/_/g, ' ');
  return `<span class="soc-badge soc-badge-${variant}" data-badge-variant="${variant}"><i class="soc-badge-dot" aria-hidden="true"></i><span>${escHtml(label)}</span></span>`;
}

export function serviceChip(service: string): string {
  const label = normalizeServiceLabel(service);
  return `<span class="soc-service-chip">${escHtml(label)}</span>`;
}

export function normalizeServiceLabel(service: string): string {
  const s = (service || '').toLowerCase();
  if (s.includes('ssh')) return 'SSH';
  if (s.includes('ftp')) return 'FTP';
  if (s.includes('web') || s.includes('http')) return 'Web';
  if (s.includes('postgres') || s.includes('mysql') || s.includes('db') || s.includes('database')) return 'DB';
  return (service || 'decoy').slice(0, 12).toUpperCase();
}

export function viewHeader(
  fig: string,
  eyebrow: string,
  titleHtml: string,
  subtitle: string,
  actionsHtml = '',
): string {
  return `
    <header class="soc-view-head">
      <div class="soc-view-head-copy">
        <div class="soc-view-eyebrow">
          <span>${escHtml(eyebrow)}</span>
          <span class="soc-fig">${escHtml(fig)}</span>
        </div>
        <h1 class="soc-view-title">${titleHtml}</h1>
        <p class="soc-view-sub">${escHtml(subtitle)}</p>
      </div>
      ${actionsHtml ? `<div class="soc-view-actions">${actionsHtml}</div>` : ''}
    </header>
  `;
}

export function skeleton(rows = 3): string {
  return Array.from({ length: rows })
    .map(() => '<div class="soc-skeleton" aria-hidden="true"></div>')
    .join('');
}

export function emptyState(message: string, actionHtml = ''): string {
  return `<div class="soc-empty"><p>${escHtml(message)}</p>${actionHtml}</div>`;
}

export function errorState(message: string, retryAttr = 'data-retry'): string {
  return `<div class="soc-error" role="alert"><p>${escHtml(message)}</p><button class="soc-btn-sm is-primary" type="button" ${retryAttr}>Retry</button></div>`;
}

export function formatTimestamp(raw: string | null | undefined): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`;
}

export function formatRelativeAge(raw: string | null | undefined): string {
  if (!raw) return '—';
  const ts = new Date(raw).getTime();
  if (Number.isNaN(ts)) return '—';
  const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

/**
 * Strict IPv4 or IPv4/CIDR validator (octet range 0-255, prefix 0-32).
 */
export function isValidIpv4OrCidr(raw: string): boolean {
  const value = raw.trim();
  if (!value) return false;
  const parts = value.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  const octets = ip.split('.');
  if (octets.length !== 4) return false;
  for (const oct of octets) {
    if (!/^\d{1,3}$/.test(oct)) return false;
    if (oct.length > 1 && oct.startsWith('0')) return false;
    const n = Number.parseInt(oct, 10);
    if (n < 0 || n > 255) return false;
  }
  if (parts.length === 2) {
    const prefix = parts[1];
    if (!/^\d{1,2}$/.test(prefix)) return false;
    if (prefix.length > 1 && prefix.startsWith('0')) return false;
    const p = Number.parseInt(prefix, 10);
    if (p < 0 || p > 32) return false;
  }
  return true;
}

export function isAbsolutePath(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.length > 256) return false;
  if (!value.startsWith('/')) return false;
  if (/[\u0000-\u001f\u007f]/.test(value)) return false;
  return true;
}

export function validateBreadcrumbInput(input: {
  sourceAssetId: string;
  targetAssetId: string;
  honeytokenId: string;
  placementPath: string;
  mode?: 'existing' | 'generate';
  newTokenName?: string;
}): Record<string, string> {
  const errors: Record<string, string> = {};
  if (!input.sourceAssetId.trim()) errors.source_asset_id = 'Select a source decoy asset.';
  if (!input.targetAssetId.trim()) errors.target_asset_id = 'Select a target decoy asset.';
  if (
    input.sourceAssetId.trim() &&
    input.targetAssetId.trim() &&
    input.sourceAssetId.trim() === input.targetAssetId.trim()
  ) {
    errors.target_asset_id = 'Source and target assets must be different.';
  }
  if (input.mode === 'generate') {
    if (!input.newTokenName || input.newTokenName.trim().length < 2) {
      errors.honeytoken_id = 'Enter a honeytoken label (at least 2 characters).';
    }
  } else if (!input.honeytokenId.trim()) {
    errors.honeytoken_id = 'Select a honeytoken to plant.';
  }
  if (!input.placementPath.trim()) {
    errors.placement_path = 'Placement path is required.';
  } else if (!isAbsolutePath(input.placementPath)) {
    errors.placement_path = 'Use an absolute path starting with / (e.g. /home/admin/.env).';
  }
  return errors;
}

export function bindWaiAriaTabs(
  container: HTMLElement,
  tabAttr: string,
  panelAttr: string,
  onSelect?: (id: string) => void,
): () => void {
  const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>(`[${tabAttr}]`));
  const panels = Array.from(container.querySelectorAll<HTMLElement>(`[${panelAttr}]`));
  const cleanups: Array<() => void> = [];

  const activate = (id: string, focusTab = false) => {
    tabs.forEach((t) => {
      const active = t.getAttribute(tabAttr) === id;
      t.setAttribute('aria-selected', active ? 'true' : 'false');
      t.setAttribute('tabindex', active ? '0' : '-1');
      if (active && focusTab) t.focus();
    });
    panels.forEach((p) => {
      p.hidden = p.getAttribute(panelAttr) !== id;
    });
    onSelect?.(id);
  };

  tabs.forEach((tab, idx) => {
    const onClick = () => {
      const id = tab.getAttribute(tabAttr);
      if (id) activate(id);
    };
    const onKeydown = (e: KeyboardEvent) => {
      let nextIdx = -1;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        const nextId = tabs[nextIdx].getAttribute(tabAttr);
        if (nextId) activate(nextId, true);
      }
    };
    tab.addEventListener('click', onClick);
    tab.addEventListener('keydown', onKeydown);
    cleanups.push(() => {
      tab.removeEventListener('click', onClick);
      tab.removeEventListener('keydown', onKeydown);
    });
  });

  return () => {
    cleanups.forEach((fn) => fn());
  };
}

export interface OverlayController {
  open(opts: {
    kicker: string;
    title: string;
    bodyHtml: string;
    wide?: boolean;
    onClose?: () => void;
    onMount?: (body: HTMLElement) => void;
  }): void;
  close(): void;
  isOpen(): boolean;
  getBody(): HTMLElement;
}

export function createOverlayController(selectors: {
  backdrop: string;
  dialog: string;
  kicker: string;
  title: string;
  body: string;
  closeBtn: string;
}): OverlayController {
  const backdrop = document.querySelector<HTMLElement>(selectors.backdrop)!;
  const dialog = document.querySelector<HTMLElement>(selectors.dialog)!;
  const kickerEl = document.querySelector<HTMLElement>(selectors.kicker)!;
  const titleEl = document.querySelector<HTMLElement>(selectors.title)!;
  const bodyEl = document.querySelector<HTMLElement>(selectors.body)!;
  const closeBtn = document.querySelector<HTMLButtonElement>(selectors.closeBtn)!;

  let lastFocus: HTMLElement | null = null;
  let onCloseHook: (() => void) | null = null;

  const close = () => {
    if (backdrop.hidden) return;
    backdrop.hidden = true;
    dialog.classList.remove('modal-wide');
    document.body.classList.remove('modal-open');
    const hook = onCloseHook;
    onCloseHook = null;
    hook?.();
    bodyEl.innerHTML = '';
    const restore = lastFocus;
    lastFocus = null;
    restore?.focus();
  };

  closeBtn.addEventListener('click', close);
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) close();
  });
  document.addEventListener('keydown', (e) => {
    if (backdrop.hidden) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      return;
    }
    if (e.key === 'Tab') {
      handleFocusTrapTab(e, dialog);
    }
  });

  return {
    open({ kicker, title, bodyHtml, wide = false, onClose, onMount }) {
      const wasClosed = backdrop.hidden;
      if (!wasClosed && onCloseHook) {
        const prev = onCloseHook;
        onCloseHook = null;
        prev();
      }
      if (wasClosed) {
        lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      }
      kickerEl.textContent = kicker;
      titleEl.textContent = title;
      dialog.classList.toggle('modal-wide', wide);
      bodyEl.innerHTML = bodyHtml;
      onCloseHook = onClose ?? null;
      backdrop.hidden = false;
      document.body.classList.add('modal-open');
      onMount?.(bodyEl);
      dialog.focus();
    },
    close,
    isOpen: () => !backdrop.hidden,
    getBody: () => bodyEl,
  };
}
