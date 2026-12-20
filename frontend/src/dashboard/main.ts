/**
 * DRISHTI Phase 4 Operator SOC Dashboard entrypoint.
 * Zero landing-page dependencies (no GSAP, Lenis, or WebGL imported here).
 */

import '../styles/tokens.css';
import '../styles/main.css';
import '../styles/dashboard.css';

import { TENANT_RE, getStoredSessionMeta } from '../lib/bridgeCore';
import { escHtml, qs, renderEyeGlyph } from '../utils/dom';
import { DashboardRouter, VALID_ROUTES, type RouteId } from './router';
import { DashboardStore } from './store';
import { badge, createOverlayController } from './ui';

function initDashboard() {
  const viewRoot = qs<HTMLElement>('[data-soc-view-root]');
  const announcer = qs<HTMLElement>('[data-soc-announcer]');
  const modePill = qs<HTMLElement>('[data-mode-pill]');
  const modeLabel = qs<HTMLElement>('[data-mode-label]');
  const tenantLabel = qs<HTMLElement>('[data-tenant-label]');
  const demoBanner = qs<HTMLElement>('[data-demo-banner]');
  const openCountEl = qs<HTMLElement>('[data-open-critical-count]');
  const intelUnreadEl = qs<HTMLElement>('[data-intel-unread-count]');
  const toastStack = qs<HTMLElement>('[data-soc-toasts]');
  const rail = qs<HTMLElement>('[data-soc-rail]');
  const railBackdrop = qs<HTMLElement>('[data-soc-rail-backdrop]');
  const navToggle = qs<HTMLButtonElement>('[data-soc-nav-toggle]');
  const railClose = qs<HTMLButtonElement>('[data-soc-rail-close]');

  if (!viewRoot) return;

  document.querySelectorAll<HTMLElement>('[data-glyph]').forEach((el) => {
    const size = Number.parseInt(el.dataset.glyph || '20', 10);
    el.innerHTML = renderEyeGlyph(size);
  });

  const store = new DashboardStore();
  let pendingDeployFocus = false;
  let lastUnreadCount = 0;

  const announce = (msg: string) => {
    if (!announcer) return;
    announcer.textContent = '';
    window.setTimeout(() => {
      if (announcer) announcer.textContent = msg;
    }, 10);
  };

  const drawer = createOverlayController({
    backdrop: '[data-soc-drawer-backdrop]',
    dialog: '[data-soc-drawer]',
    kicker: '[data-soc-drawer-kicker]',
    title: '[data-soc-drawer-title]',
    body: '[data-soc-drawer-body]',
    closeBtn: '[data-soc-drawer-close]',
  });

  const modal = createOverlayController({
    backdrop: '[data-soc-modal-backdrop]',
    dialog: '[data-soc-modal]',
    kicker: '[data-soc-modal-kicker]',
    title: '[data-soc-modal-title]',
    body: '[data-soc-modal-body]',
    closeBtn: '[data-soc-modal-close]',
  });

  const setRailOpen = (open: boolean) => {
    rail?.classList.toggle('is-open', open);
    if (railBackdrop) railBackdrop.hidden = !open;
    navToggle?.setAttribute('aria-expanded', String(open));
    navToggle?.setAttribute('aria-label', open ? 'Close navigation menu' : 'Open navigation menu');
    if (open) railClose?.focus();
  };

  navToggle?.addEventListener('click', () => setRailOpen(!rail?.classList.contains('is-open')));
  railClose?.addEventListener('click', () => {
    setRailOpen(false);
    navToggle?.focus();
  });
  railBackdrop?.addEventListener('click', () => setRailOpen(false));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && rail?.classList.contains('is-open')) {
      setRailOpen(false);
      navToggle?.focus();
    }
  });

  const viewPrefetchers: Record<RouteId, () => Promise<unknown>> = {
    overview: () => import('./views/overview'),
    intelligence: () => import('./views/intelligence'),
    breadcrumbs: () => import('./views/breadcrumbs'),
    rl: () => import('./views/rl'),
    containment: () => import('./views/containment'),
    assets: () => import('./views/assets'),
  };

  const router = new DashboardRouter(
    viewRoot,
    {
      overview: async () => {
        const { createOverviewView } = await import('./views/overview');
        return createOverviewView({ store, drawer, announce });
      },
      intelligence: async () => {
        const { createIntelligenceView } = await import('./views/intelligence');
        return createIntelligenceView({
          store,
          drawer,
          announce,
          navigate: (route) => router.navigate(route),
        });
      },
      breadcrumbs: async () => {
        const { createBreadcrumbsView } = await import('./views/breadcrumbs');
        return createBreadcrumbsView({ store, modal, announce });
      },
      rl: async () => {
        const { createRLView } = await import('./views/rl');
        return createRLView({ store, announce });
      },
      containment: async () => {
        const { createContainmentView } = await import('./views/containment');
        return createContainmentView({
          store,
          modal,
          announce,
          shouldFocusDeploy: () => {
            const flag = pendingDeployFocus;
            pendingDeployFocus = false;
            return flag;
          },
        });
      },
      assets: async () => {
        const { createAssetsView } = await import('./views/assets');
        return createAssetsView({ store, modal, announce });
      },
    },
    (route: RouteId) => {
      store.setActiveRoute(route);
      document.querySelectorAll<HTMLAnchorElement>('[data-route-link]').forEach((a) => {
        if (a.dataset.routeLink === route) a.setAttribute('aria-current', 'page');
        else a.removeAttribute('aria-current');
      });
      setRailOpen(false);
    },
    viewPrefetchers,
  );

  // Prefetch lazy view chunks on sidebar hover/focus for instant route transitions
  document.querySelectorAll<HTMLAnchorElement>('[data-route-link]').forEach((a) => {
    const rawRoute = a.dataset.routeLink;
    if (!rawRoute || !(VALID_ROUTES as readonly string[]).includes(rawRoute)) return;
    const route = rawRoute as RouteId;
    const prefetch = () => router.prefetch(route);
    a.addEventListener('pointerenter', prefetch, { passive: true, once: true });
    a.addEventListener('focus', prefetch, { once: true });
  });

  // Deploy Decoy CTA -> navigate to #containment and focus persona launcher
  document.querySelector('[data-deploy-decoy]')?.addEventListener('click', () => {
    if (router.getActiveRoute() === 'containment') {
      document.getElementById('persona-launcher')?.focus();
      document.getElementById('persona-launcher')?.scrollIntoView({ behavior: 'auto', block: 'start' });
      return;
    }
    pendingDeployFocus = true;
    router.navigate('containment');
  });

  // Connect Workspace / Tenant Switcher modal
  const openWorkspaceModal = () => {
    const s = store.getState();
    const meta = getStoredSessionMeta();
    const isLive = s.mode === 'live';

    modal.open({
      kicker: 'Workspace Access',
      title: 'Connect DRISHTI Workspace',
      bodyHtml: `
        <div class="m-status ${isLive ? 'm-status-live' : 'm-status-demo'}" role="status">
          <i class="m-status-dot" aria-hidden="true"></i>
          <span>${isLive ? `LIVE · ${escHtml(s.hostLabel)} (<code>${escHtml(s.tenantId)}</code>)` : 'DEMO MODE · Simulated telemetry active'}</span>
        </div>
        <p class="modal-note">
          Switching tenants aborts in-flight requests, closes WebSockets, clears cached state, and reconnects cleanly.
          Credentials remain in <code>sessionStorage</code> only. Rejected keys (<code>401</code>/<code>403</code>) are never stored.
        </p>
        <form class="m-form" novalidate data-ws-form>
          <div class="m-field">
            <label for="ws-tenant">Tenant ID</label>
            <input class="m-input mono" id="ws-tenant" type="text" autocomplete="off" value="${escHtml(s.tenantId)}" placeholder="tenant-apex-001" required />
            <p class="m-err" role="alert" data-ws-tenant-err></p>
          </div>
          <div class="m-field">
            <label for="ws-key">Workspace API Key (X-API-Key)</label>
            <input class="m-input" id="ws-key" type="password" autocomplete="off" placeholder="${meta.hasApiKey ? 'Stored in session — paste key to keep/switch (blank clears)' : '<DRISHTI_API_KEY>'}" />
            <p class="m-err" role="alert" data-ws-err></p>
          </div>
          <div class="m-actions">
            <button class="pill solid small" type="submit" data-ws-submit>${isLive ? 'Reconnect / Switch Tenant' : 'Connect Workspace'}</button>
            <button class="pill ghost-dark small" type="button" data-ws-demo>Disconnect to Demo</button>
          </div>
        </form>
      `,
      onMount(body) {
        const form = body.querySelector<HTMLFormElement>('[data-ws-form]')!;
        const tenantInput = body.querySelector<HTMLInputElement>('#ws-tenant')!;
        const keyInput = body.querySelector<HTMLInputElement>('#ws-key')!;
        const tenantErr = body.querySelector<HTMLElement>('[data-ws-tenant-err]')!;
        const errEl = body.querySelector<HTMLElement>('[data-ws-err]')!;
        const submitBtn = body.querySelector<HTMLButtonElement>('[data-ws-submit]')!;

        body.querySelector('[data-ws-demo]')?.addEventListener('click', () => {
          store.disconnectToDemo();
          announce('Disconnected to DEMO MODE.');
          modal.close();
        });

        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          tenantErr.textContent = '';
          errEl.textContent = '';
          const tenant = tenantInput.value.trim().toLowerCase();
          if (!TENANT_RE.test(tenant)) {
            tenantErr.textContent = 'Use 3–32 lowercase letters, digits, or hyphens (e.g. tenant-apex-001).';
            tenantInput.focus();
            return;
          }
          submitBtn.disabled = true;
          const res = await store.connectWorkspace(tenant, keyInput.value.trim());
          submitBtn.disabled = false;
          if (res.status === 'connected') {
            announce(`Connected live to ${res.hostLabel} as ${res.tenantId}.`);
            modal.close();
            return;
          }
          if (res.status === 'auth_error') {
            keyInput.value = '';
            keyInput.focus();
            errEl.textContent = `Rejected (${res.httpStatus}). API key was NOT persisted. DEMO MODE remains active.`;
            return;
          }
          errEl.textContent = `Backend (${res.hostLabel}) unreachable. DEMO MODE remains active for tenant ${tenant}.`;
        });
      },
    });
  };

  document.querySelectorAll('[data-open-workspace]').forEach((el) => {
    el.addEventListener('click', openWorkspaceModal);
  });

  // Subscribe UI shell to store state
  store.subscribeState((state) => {
    const isLive = state.mode === 'live';
    if (modePill && modeLabel) {
      modePill.classList.toggle('is-live', isLive);
      modePill.classList.toggle('is-demo', !isLive);
      modeLabel.textContent = isLive ? `LIVE · ${state.hostLabel}` : 'DEMO MODE';
      const desc = isLive
        ? `Connected to ${state.hostLabel} (tenant ${state.tenantId})`
        : 'Showing simulated demo telemetry';
      modePill.setAttribute('aria-label', desc);
      modePill.setAttribute('title', desc);
    }
    if (tenantLabel) tenantLabel.textContent = state.tenantId;
    if (demoBanner) demoBanner.hidden = isLive;
    if (openCountEl) {
      openCountEl.textContent = String(state.openCriticalCount);
      openCountEl.classList.toggle('is-zero', state.openCriticalCount === 0);
    }
    if (intelUnreadEl) {
      intelUnreadEl.textContent = String(state.unreadAlertCount);
      intelUnreadEl.classList.toggle('is-zero', state.unreadAlertCount === 0);
      intelUnreadEl.setAttribute(
        'aria-label',
        `${state.unreadAlertCount} unread rule alert${state.unreadAlertCount === 1 ? '' : 's'}`,
      );
      if (state.unreadAlertCount > lastUnreadCount) {
        announce(`${state.unreadAlertCount} unread rule alert${state.unreadAlertCount === 1 ? '' : 's'} in Threat Intel.`);
      }
      lastUnreadCount = state.unreadAlertCount;
    }
  });

  // Render toast stack
  store.subscribeToasts((toasts) => {
    if (!toastStack) return;
    toastStack.innerHTML = toasts
      .map(
        (t) => `
        <div class="soc-toast" role="status">
          <div class="soc-toast-head">
            <div class="soc-inline-actions">
              ${badge(t.severity)}
              <span class="soc-toast-title">${escHtml(t.title)}</span>
            </div>
            <button class="soc-toast-x" type="button" aria-label="Dismiss notification" data-toast-dismiss="${escHtml(t.id)}">&times;</button>
          </div>
          <p class="soc-toast-msg">${escHtml(t.message)}</p>
        </div>`,
      )
      .join('');
    toastStack.querySelectorAll<HTMLButtonElement>('[data-toast-dismiss]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.toastDismiss) store.dismissToast(btn.dataset.toastDismiss);
      });
    });
  });

  router.start();
  void store.boot();

  window.addEventListener(
    'beforeunload',
    () => {
      router.stop();
      store.destroy();
    },
    { once: true },
  );
}

initDashboard();
