import './styles/tokens.css';
import './styles/main.css';
import { initCodeCard } from './components/codeCard';
import type { ModalKind } from './components/modals';
import {
  initAnchorLinks,
  initCounters,
  initHeroIntro,
  initKillChainLogStream,
  initLiveCounters,
  initScrollReveals,
  initSmoothScroll,
  initVizTriggers,
} from './components/motion';
import { initMobileMenu, renderPageContent, updateModeStatus } from './components/render';
import { LiveBridge } from './lib/liveBridge';
import { initVideoStages } from './webgl/stage';

// 1. Render DRISHTI copy and semantic structure into locked visual layout
renderPageContent();
initMobileMenu();

// 2. Smooth scroll & in-page anchor delegation
const lenis = initSmoothScroll();
initAnchorLinks(lenis);

// 3. Above-the-fold code card & secondary quickstart card (sync target for #alert-email)
const heroCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="hero"]'), 'hero');
const quickstartCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="send"]'), 'send');

// 4. Simulated counters, log stream, and visual triggers (controller-backed for live mode)
const counters = initLiveCounters();
const logStream = initKillChainLogStream();
initVizTriggers();

// 5. Automatic live-backend detection & zero-friction demo fallback (non-blocking)
const bridge = new LiveBridge({
  onStateChange(state) {
    updateModeStatus(state);
    if (state.mode === 'live') {
      counters.pauseSimulation();
      logStream.pauseSimulation();
    } else {
      counters.resumeSimulation();
      logStream.resumeSimulation();
    }
  },
  onStats(stats) {
    counters.setLiveCounter(stats.total_events);
  },
  onLiveEvent(row, increment) {
    logStream.pushLiveLogRow(row);
    if (increment > 0) {
      counters.incrementLiveCounter(increment);
    }
  },
});

const scheduleIdle = (fn: () => void, timeout = 1200) => {
  const ric = (
    window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
    }
  ).requestIdleCallback;
  if (typeof ric === 'function') {
    ric(fn, { timeout });
  } else {
    window.setTimeout(fn, 180);
  }
};

// 6. Lazily load modals on first trigger click (plus idle prefetch after window load)
let modalsPromise: Promise<(kind: ModalKind) => void> | null = null;
const ensureModals = (): Promise<(kind: ModalKind) => void> => {
  if (!modalsPromise) {
    modalsPromise = import('./components/modals').then(({ initModals }) => {
      document.removeEventListener('click', onBootstrapModalClick);
      return initModals(bridge);
    });
  }
  return modalsPromise;
};

const onBootstrapModalClick = (e: Event) => {
  const target = e.target as HTMLElement | null;
  const trigger = target?.closest<HTMLElement>('[data-open-modal]');
  if (!trigger) return;
  const kind = trigger.dataset.openModal as ModalKind | undefined;
  if (!kind) return;
  e.preventDefault();
  void ensureModals().then((openModal) => {
    if (document.activeElement !== trigger) trigger.focus();
    openModal(kind);
  });
};
document.addEventListener('click', onBootstrapModalClick);

// 7. Defer below-the-fold interactive modules (plans slider + quickstart form) until near viewport or idle
let plansInitPromise: Promise<void> | null = null;
const ensurePlans = (): Promise<void> => {
  if (!plansInitPromise) {
    plansInitPromise = import('./components/plans').then(({ initPlansSlider }) => {
      initPlansSlider();
    });
  }
  return plansInitPromise;
};

let quickstartInitPromise: Promise<void> | null = null;
const ensureQuickstart = (): Promise<void> => {
  if (!quickstartInitPromise) {
    quickstartInitPromise = import('./components/quickstart').then(({ initQuickstartForm }) => {
      initQuickstartForm([heroCode, quickstartCode]);
    });
  }
  return quickstartInitPromise;
};

const observeDeferredSection = (selector: string, load: () => Promise<void>) => {
  const el = document.querySelector<HTMLElement>(selector);
  if (!el) return;
  const onInteract = () => {
    void load();
  };
  el.addEventListener('pointerenter', onInteract, { once: true, passive: true });
  el.addEventListener('focusin', onInteract, { once: true });
  if (typeof IntersectionObserver === 'function') {
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          io.disconnect();
          void load();
        }
      },
      { rootMargin: '400px 0px 400px 0px' },
    );
    io.observe(el);
  } else {
    void load();
  }
};

observeDeferredSection('#plans', ensurePlans);
observeDeferredSection('#quickstart', ensureQuickstart);

// Ensure #alert-email or anchor clicks initialize quickstart/plans immediately even if jumped before scroll
document.addEventListener('click', (e) => {
  const anchor = (e.target as HTMLElement | null)?.closest<HTMLAnchorElement>('a[href]');
  const href = anchor?.getAttribute('href');
  if (href === '#plans') void ensurePlans();
  if (href === '#quickstart' || href === '#send') void ensureQuickstart();
});

const prefetchBelowFold = () => {
  scheduleIdle(() => {
    void ensureModals();
    void ensurePlans();
    void ensureQuickstart();
  }, 1500);
};
if (document.readyState === 'complete') {
  prefetchBelowFold();
} else {
  window.addEventListener('load', prefetchBelowFold, { once: true });
}

bridge.start();
window.addEventListener('beforeunload', () => bridge.stop(), { once: true });

// 8. WebGL2 bird videos, grain, halation, and halftone cursor lens (deferred off first-paint turn)
initVideoStages();

// 9. Motion choreography (respects prefers-reduced-motion)
initHeroIntro();
initScrollReveals();
initCounters();
