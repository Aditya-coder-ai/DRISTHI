import './styles/main.css';
import { initCodeCard } from './components/codeCard';
import type { ModalKind } from './components/modals';
import {
  initAnchorLinks,
  initCounters,
  initDesktopSmoothScroll,
  initKillChainLogStream,
  initLiveCounters,
  initScrollReveals,
  initVizTriggers,
} from './components/motion';
import { initMobileMenu, updateModeStatus } from './components/render';
import type { LiveBridge } from './lib/liveBridge';

// 1. Lightweight binders on pre-rendered static HTML (zero DOM reconstruction, hero stays opacity: 1)
initMobileMenu();
const getLenis = initDesktopSmoothScroll();
initAnchorLinks(getLenis);

// 2. Above-the-fold CodeCard binder + lazy below-the-fold Quickstart CodeCard
const heroCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="hero"]'), 'hero');
const quickstartCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="send"]'), 'send');

// 3. Counters, viz triggers, and below-the-fold reveals (never hides above-the-fold content)
const counters = initLiveCounters();
const logStream = initKillChainLogStream();
initVizTriggers();
initScrollReveals();
initCounters();

// Helper for idle scheduling off the critical boot window
const scheduleIdle = (fn: () => void, timeout = 2800) => {
  const win = window as Window & {
    requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
  };
  if (typeof win.requestIdleCallback === 'function') {
    win.requestIdleCallback(fn, { timeout });
  } else {
    window.setTimeout(fn, timeout);
  }
};

const onAfterLoad = (fn: () => void) => {
  if (document.readyState === 'complete') {
    fn();
  } else {
    window.addEventListener('load', fn, { once: true });
  }
};

// 4. Defer LiveBridge import & bridge.start() off critical startup chain
// (LiveBridge.start() itself stays synchronous for test-integration.mjs compatibility.)
let bridgeInstance: LiveBridge | null = null;
let bridgePromise: Promise<LiveBridge> | null = null;

const ensureBridge = (): Promise<LiveBridge> => {
  if (!bridgePromise) {
    bridgePromise = import('./lib/liveBridge').then(({ LiveBridge: BridgeCtor }) => {
      const bridge = new BridgeCtor({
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
      bridgeInstance = bridge;
      bridge.start();
      window.addEventListener('beforeunload', () => bridge.stop(), { once: true });
      return bridge;
    });
  }
  return bridgePromise;
};

onAfterLoad(() => {
  scheduleIdle(() => {
    void ensureBridge();
  }, 2800);
});

// 5. Lazy-load modals strictly on user click (no eager boot prefetch)
let modalsPromise: Promise<(kind: ModalKind) => void> | null = null;
const ensureModals = async (): Promise<(kind: ModalKind) => void> => {
  if (!modalsPromise) {
    const [mod, bridge] = await Promise.all([import('./components/modals'), ensureBridge()]);
    modalsPromise = Promise.resolve().then(() => {
      document.removeEventListener('click', onBootstrapModalClick);
      return mod.initModals(bridge);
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

// Clicking the DEMO MODE pill immediately probes backend & opens Sign in workspace dialog
document.querySelector<HTMLElement>('[data-mode-pill]')?.addEventListener('click', () => {
  if (!bridgeInstance) void ensureBridge();
  void ensureModals().then((openModal) => openModal('signin'));
});

// 6. Defer below-the-fold Plans calculator & Quickstart demo binders until near viewport/interaction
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

document.addEventListener('click', (e) => {
  const anchor = (e.target as HTMLElement | null)?.closest<HTMLAnchorElement>('a[href]');
  const href = anchor?.getAttribute('href');
  if (href === '#plans') void ensurePlans();
  if (href === '#quickstart' || href === '#send') void ensureQuickstart();
});

// 7. Defer WebGL2 stage & single-video loader off startup:
//    - Fine-pointer desktop: load after window.load + idle
//    - Touch/mobile: load strictly on first pointerdown or scroll (never auto-stream video on boot)
let stageStarted = false;
const loadVideoStages = () => {
  if (stageStarted) return;
  stageStarted = true;
  void import('./webgl/stage').then(({ initVideoStages }) => {
    initVideoStages();
  });
};

const isFineDesktop = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
if (isFineDesktop) {
  onAfterLoad(() => {
    scheduleIdle(loadVideoStages, 1800);
  });
} else {
  const onFirstGesture = () => {
    window.removeEventListener('pointerdown', onFirstGesture);
    window.removeEventListener('scroll', onFirstGesture);
    loadVideoStages();
  };
  window.addEventListener('pointerdown', onFirstGesture, { once: true, passive: true });
  window.addEventListener('scroll', onFirstGesture, { once: true, passive: true });
}
