/**
 * Hash-based router for the DRISHTI Operator SOC Dashboard.
 * Unknown hashes deterministically fall back to #overview.
 */

export type RouteId = 'overview' | 'intelligence' | 'breadcrumbs' | 'rl' | 'containment' | 'assets';

export const VALID_ROUTES: readonly RouteId[] = [
  'overview',
  'intelligence',
  'breadcrumbs',
  'rl',
  'containment',
  'assets',
] as const;

export interface ViewHandle {
  mount(container: HTMLElement): void;
  unmount(): void;
}

export function parseRoute(hash: string): RouteId {
  const cleaned = hash.replace(/^#/, '').split('?')[0].trim().toLowerCase();
  if ((VALID_ROUTES as readonly string[]).includes(cleaned)) {
    return cleaned as RouteId;
  }
  return 'overview';
}

export class DashboardRouter {
  private readonly root: HTMLElement;
  private readonly factories: Record<RouteId, () => ViewHandle>;
  private readonly onRouteChange?: (route: RouteId) => void;
  private activeRoute: RouteId | null = null;
  private activeView: ViewHandle | null = null;
  private started = false;

  constructor(
    root: HTMLElement,
    factories: Record<RouteId, () => ViewHandle>,
    onRouteChange?: (route: RouteId) => void,
  ) {
    this.root = root;
    this.factories = factories;
    this.onRouteChange = onRouteChange;
  }

  getActiveRoute(): RouteId | null {
    return this.activeRoute;
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    window.addEventListener('hashchange', this.handleHashChange);
    this.applyHash(window.location.hash || '#overview');
  }

  navigate(route: RouteId): void {
    const targetHash = `#${route}`;
    if (window.location.hash === targetHash) {
      this.applyRoute(route);
      return;
    }
    window.location.hash = targetHash;
  }

  stop(): void {
    if (!this.started) return;
    this.started = false;
    window.removeEventListener('hashchange', this.handleHashChange);
    if (this.activeView) {
      this.activeView.unmount();
      this.activeView = null;
    }
    this.activeRoute = null;
  }

  private readonly handleHashChange = (): void => {
    this.applyHash(window.location.hash);
  };

  private applyHash(hash: string): void {
    const route = parseRoute(hash);
    if (window.location.hash !== `#${route}`) {
      try {
        window.history.replaceState(null, '', `#${route}`);
      } catch {
        // Ignore history restriction in non-standard contexts.
      }
    }
    this.applyRoute(route);
  }

  private applyRoute(route: RouteId): void {
    if (this.activeRoute === route && this.activeView) {
      this.onRouteChange?.(route);
      return;
    }
    if (this.activeView) {
      this.activeView.unmount();
      this.activeView = null;
    }
    this.root.innerHTML = '';
    this.activeRoute = route;
    const nextView = this.factories[route]();
    this.activeView = nextView;
    nextView.mount(this.root);
    this.onRouteChange?.(route);
  }
}
