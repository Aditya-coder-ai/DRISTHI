/**
 * Hash-based async router for the DRISHTI Operator SOC Dashboard.
 * Unknown hashes deterministically fall back to #overview.
 * Sequence guard prevents stale lazy-loaded views from mounting after rapid route changes.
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

export type ViewLoader = () => Promise<ViewHandle>;

export function parseRoute(hash: string): RouteId {
  const cleaned = hash.replace(/^#/, '').split('?')[0].trim().toLowerCase();
  if ((VALID_ROUTES as readonly string[]).includes(cleaned)) {
    return cleaned as RouteId;
  }
  return 'overview';
}

export class DashboardRouter {
  private readonly root: HTMLElement;
  private readonly loaders: Record<RouteId, ViewLoader>;
  private readonly prefetchers: Partial<Record<RouteId, () => Promise<unknown>>>;
  private readonly onRouteChange?: (route: RouteId) => void;
  private activeRoute: RouteId | null = null;
  private activeView: ViewHandle | null = null;
  private started = false;
  private navSeq = 0;

  constructor(
    root: HTMLElement,
    loaders: Record<RouteId, ViewLoader>,
    onRouteChange?: (route: RouteId) => void,
    prefetchers: Partial<Record<RouteId, () => Promise<unknown>>> = {},
  ) {
    this.root = root;
    this.loaders = loaders;
    this.onRouteChange = onRouteChange;
    this.prefetchers = prefetchers;
  }

  getActiveRoute(): RouteId | null {
    return this.activeRoute;
  }

  prefetch(route: RouteId): void {
    const fn = this.prefetchers[route];
    if (fn) void fn().catch(() => undefined);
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
    this.navSeq += 1;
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
    this.onRouteChange?.(route);

    const seq = ++this.navSeq;
    void this.loaders[route]()
      .then((nextView) => {
        if (!this.started || seq !== this.navSeq) {
          return;
        }
        this.activeView = nextView;
        nextView.mount(this.root);
      })
      .catch(() => {
        if (!this.started || seq !== this.navSeq) return;
        this.root.innerHTML = '<div class="soc-error" role="alert"><p>Failed to load view module. Refresh to retry.</p></div>';
      });
  }
}
