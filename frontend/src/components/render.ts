import type { BridgeState } from '../lib/liveBridge';
import { qs } from '../utils/dom';

export function updateModeStatus(state: BridgeState) {
  const pill = qs<HTMLElement>('[data-mode-pill]');
  const label = qs<HTMLElement>('[data-mode-label]');
  if (!pill || !label) return;

  const isLive = state.mode === 'live';
  pill.classList.toggle('is-live', isLive);
  pill.classList.toggle('is-demo', !isLive);
  const text = isLive ? `LIVE · ${state.hostLabel}` : 'DEMO MODE';
  const desc = isLive
    ? `Connected to DRISHTI backend at ${state.hostLabel} (tenant ${state.tenantId})`
    : 'Showing simulated demo telemetry. Click to connect workspace.';
  label.textContent = text;
  pill.setAttribute('aria-label', desc);
  pill.setAttribute('title', desc);
}

export function initMobileMenu() {
  const btn = qs<HTMLButtonElement>('[data-mobile-menu-btn]');
  const drawer = qs<HTMLElement>('[data-mobile-nav]');
  if (!btn || !drawer) return;

  const setOpen = (open: boolean) => {
    drawer.hidden = !open;
    btn.setAttribute('aria-expanded', String(open));
    btn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
  };

  btn.addEventListener('click', () => {
    setOpen(drawer.hidden);
  });

  drawer.addEventListener('click', (e) => {
    if ((e.target as HTMLElement).closest('a, button')) {
      setOpen(false);
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !drawer.hidden) {
      setOpen(false);
      btn.focus();
    }
  });

  window.addEventListener(
    'resize',
    () => {
      if (window.innerWidth > 1100 && !drawer.hidden) setOpen(false);
    },
    { passive: true },
  );
}
