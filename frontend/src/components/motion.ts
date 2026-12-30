import type Lenis from 'lenis';
import { KILL_CHAIN_LOG_ROWS } from '../config/landingData';
import { escHtml, prefersReducedMotion } from '../utils/dom';

function hasFinePointer(): boolean {
  return window.matchMedia('(hover: hover) and (pointer: fine)').matches;
}

export function initDesktopSmoothScroll(onReady?: (lenis: Lenis) => void): () => Promise<Lenis | null> {
  if (prefersReducedMotion() || !hasFinePointer()) {
    return async () => null;
  }

  let instancePromise: Promise<Lenis | null> | null = null;
  let instance: Lenis | null = null;
  let raf = 0;

  const tick = (time: number) => {
    if (!instance || document.hidden) {
      raf = 0;
      return;
    }
    instance.raf(time);
    raf = requestAnimationFrame(tick);
  };

  const startLoop = () => {
    if (instance && !document.hidden && !raf) {
      raf = requestAnimationFrame(tick);
    }
  };

  const ensureLenis = (): Promise<Lenis | null> => {
    if (!instancePromise) {
      instancePromise = import('lenis').then(({ default: LenisCtor }) => {
        const lenis = new LenisCtor({ lerp: 0.1, wheelMultiplier: 1 });
        instance = lenis;
        document.addEventListener('visibilitychange', () => {
          if (document.hidden && raf) {
            cancelAnimationFrame(raf);
            raf = 0;
          } else {
            startLoop();
          }
        });
        startLoop();
        onReady?.(lenis);
        return lenis;
      });
    }
    return instancePromise;
  };

  // Lazy-load Lenis strictly on desktop after first wheel gesture or post-load idle
  window.addEventListener(
    'wheel',
    () => {
      void ensureLenis();
    },
    { once: true, passive: true },
  );

  return ensureLenis;
}

export function initAnchorLinks(getLenis: () => Promise<Lenis | null>): void {
  document.addEventListener('click', (e) => {
    const anchor = (e.target as HTMLElement | null)?.closest<HTMLAnchorElement>('a[href^="#"]');
    if (!anchor || anchor.hasAttribute('data-open-modal')) return;
    const href = anchor.getAttribute('href') || '';
    if (href.length < 2) return;
    const target = document.getElementById(href.slice(1));
    if (!target) return;
    e.preventDefault();
    void getLenis().then((lenis) => {
      if (lenis) {
        lenis.scrollTo(target, { offset: -20 });
      } else {
        target.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
      }
      if (window.location.hash !== href) {
        window.history.pushState(null, '', href);
      }
    });
  });
}

export function initScrollReveals() {
  const targets = Array.from(document.querySelectorAll<HTMLElement>('[data-reveal]'));
  if (!targets.length || prefersReducedMotion()) return;

  // Use IntersectionObserver's async entry geometry (zero synchronous getBoundingClientRect() forced reflows).
  // Elements already in/above the initial viewport are never hidden.
  const initIo = new IntersectionObserver((entries) => {
    initIo.disconnect();
    const toReveal: HTMLElement[] = [];
    for (const entry of entries) {
      const el = entry.target as HTMLElement;
      const limit = entry.rootBounds ? entry.rootBounds.bottom : window.innerHeight;
      if (!entry.isIntersecting && entry.boundingClientRect.top > limit) {
        toReveal.push(el);
      }
    }
    if (!toReveal.length) return;
    for (const el of toReveal) {
      const delay = el.dataset.revealDelay;
      if (delay) el.style.setProperty('--reveal-delay', `${delay}s`);
      el.classList.add('reveal-pending');
    }
    const revealIo = new IntersectionObserver(
      (revealEntries) => {
        for (const entry of revealEntries) {
          if (!entry.isIntersecting) continue;
          const el = entry.target as HTMLElement;
          el.classList.remove('reveal-pending');
          el.classList.add('is-revealed');
          revealIo.unobserve(el);
        }
      },
      { threshold: 0.12, rootMargin: '0px 0px -6% 0px' },
    );
    for (const el of toReveal) revealIo.observe(el);
  });
  for (const el of targets) initIo.observe(el);
}

export function initCounters() {
  const nodes = Array.from(document.querySelectorAll<HTMLElement>('[data-count]'));
  if (!nodes.length) return;

  const format = (n: number, decimals: number) =>
    n.toLocaleString('en-US', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });

  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const el = entry.target as HTMLElement;
        const target = Number.parseFloat(el.dataset.count || '0');
        const decimals = Number.parseInt(el.dataset.decimals || '0', 10);
        const prefix = el.dataset.prefix || '';
        const suffix = el.dataset.suffix || '';
        io.unobserve(el);

        if (prefersReducedMotion()) {
          el.textContent = `${prefix}${format(target, decimals)}${suffix}`;
          continue;
        }

        const start = performance.now();
        const duration = 1200;
        const step = (now: number) => {
          const p = Math.min(1, (now - start) / duration);
          const eased = 1 - Math.pow(1 - p, 3);
          el.textContent = `${prefix}${format(target * eased, decimals)}${suffix}`;
          if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      }
    },
    { threshold: 0.35 },
  );
  for (const el of nodes) io.observe(el);
}

export function initVizTriggers() {
  const nodes = document.querySelectorAll('[data-run]');
  if (!nodes.length) return;
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        entry.target.classList.toggle('run', entry.isIntersecting);
      }
    },
    { threshold: 0.3 },
  );
  nodes.forEach((el) => io.observe(el));
}

export type LogSeverity =
  | 'probed'
  | 'canary'
  | 'alert'
  | 'pivot'
  | 'blocked'
  | 'adapted'
  | 'mitre'
  | 'webhook';

export interface KillChainLogRow {
  t: string;
  s: LogSeverity;
  m: string;
}

export interface LiveCounterController {
  setLiveCounter: (count: number) => void;
  incrementLiveCounter: (delta?: number) => void;
  pauseSimulation: () => void;
  resumeSimulation: () => void;
}

export interface KillChainLogController {
  pushLiveLogRow: (row: KillChainLogRow) => void;
  pauseSimulation: () => void;
  resumeSimulation: () => void;
}

export function initLiveCounters(): LiveCounterController {
  const liveEl = document.querySelector<HTMLElement>('[data-live]');
  const dwellEl = document.querySelector<HTMLElement>('[data-dwell]');
  const reduced = prefersReducedMotion();
  const nowDate = new Date();
  let demoCount =
    184200 + (nowDate.getHours() * 3600 + nowDate.getMinutes() * 60 + nowDate.getSeconds()) * 14;
  let currentCount = demoCount;
  let dwell = 287.0;
  let isLive = false;
  let simPaused = false;
  let timer = 0;
  let last = performance.now();

  const render = () => {
    if (liveEl) liveEl.textContent = currentCount.toLocaleString('en-US');
  };

  const stopTimer = () => {
    if (timer) {
      window.clearInterval(timer);
      timer = 0;
    }
  };

  const startTimer = () => {
    if (reduced || simPaused || timer) return;
    last = performance.now();
    timer = window.setInterval(() => {
      if (document.hidden || simPaused) {
        last = performance.now();
        return;
      }
      const now = performance.now();
      const dt = (now - last) / 1000;
      last = now;
      demoCount += Math.max(1, Math.round(dt * (18 + Math.random() * 14)));
      currentCount = demoCount;
      render();
      if (dwellEl) {
        dwell += (Math.random() - 0.5) * 0.8;
        dwell = Math.min(291.5, Math.max(282.5, dwell));
        dwellEl.textContent = `${dwell.toFixed(1)} s`;
      }
    }, 1400);
  };

  render();
  startTimer();

  return {
    setLiveCounter(count: number) {
      isLive = true;
      currentCount = Math.max(0, Math.floor(count));
      render();
    },
    incrementLiveCounter(delta = 1) {
      if (!isLive) return;
      currentCount += Math.max(0, Math.floor(delta));
      render();
    },
    pauseSimulation() {
      simPaused = true;
      stopTimer();
    },
    resumeSimulation() {
      simPaused = false;
      if (isLive) {
        isLive = false;
        currentCount = demoCount;
        render();
      }
      startTimer();
    },
  };
}

export function initKillChainLogStream(): KillChainLogController {
  const host = document.querySelector<HTMLElement>('[data-log]');
  const noop: KillChainLogController = {
    pushLiveLogRow() {},
    pauseSimulation() {},
    resumeSimulation() {},
  };
  if (!host) return noop;
  const list = host.querySelector('ul');
  const source = KILL_CHAIN_LOG_ROWS;
  if (!list || !source.length) return noop;

  const rowHtml = (entry: KillChainLogRow) =>
    `<li class="s-${entry.s}"><time>${escHtml(entry.t)}</time><em>${escHtml(entry.s)}</em><span>${escHtml(entry.m)}</span></li>`;

  const appendRow = (entry: KillChainLogRow) => {
    list.insertAdjacentHTML('beforeend', rowHtml(entry));
    while (list.children.length > 5) {
      list.firstElementChild?.remove();
    }
  };

  let idx = list.children.length;
  while (idx < 4) {
    list.insertAdjacentHTML('beforeend', rowHtml(source[idx]));
    idx++;
  }

  const reduced = prefersReducedMotion();
  let timer = 0;
  let inView = false;
  let simPaused = false;

  const stopTimer = () => {
    if (timer) {
      window.clearInterval(timer);
      timer = 0;
    }
  };

  const syncTimer = () => {
    if (reduced || simPaused || !inView) {
      stopTimer();
      return;
    }
    if (!timer) {
      timer = window.setInterval(() => {
        if (document.hidden || simPaused) return;
        appendRow(source[idx % source.length]);
        idx++;
      }, 1450);
    }
  };

  const io = new IntersectionObserver(
    (entries) => {
      inView = Boolean(entries[entries.length - 1]?.isIntersecting);
      syncTimer();
    },
    { threshold: 0.2 },
  );
  io.observe(host);

  return {
    pushLiveLogRow(row: KillChainLogRow) {
      appendRow(row);
    },
    pauseSimulation() {
      simPaused = true;
      stopTimer();
    },
    resumeSimulation() {
      simPaused = false;
      syncTimer();
    },
  };
}
