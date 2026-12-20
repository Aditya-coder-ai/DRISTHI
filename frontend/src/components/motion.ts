import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import Lenis from 'lenis';
import { SITE } from '../config/content';
import { escHtml, prefersReducedMotion } from '../utils/dom';

gsap.registerPlugin(ScrollTrigger);

export function initSmoothScroll(): Lenis | null {
  if (prefersReducedMotion()) return null;
  const lenis = new Lenis({ lerp: 0.1, wheelMultiplier: 1 });
  lenis.on('scroll', ScrollTrigger.update);
  gsap.ticker.add((time) => lenis.raf(time * 1000));
  gsap.ticker.lagSmoothing(0);
  return lenis;
}

export function initAnchorLinks(lenis: Lenis | null): void {
  if (!lenis) return;
  document.addEventListener('click', (e) => {
    const anchor = (e.target as HTMLElement | null)?.closest<HTMLAnchorElement>('a[href^="#"]');
    if (!anchor || anchor.hasAttribute('data-open-modal')) return;
    const href = anchor.getAttribute('href') || '';
    if (href.length < 2) return;
    const target = document.getElementById(href.slice(1));
    if (!target) return;
    e.preventDefault();
    lenis.scrollTo(target, { offset: -20 });
    if (window.location.hash !== href) {
      window.history.pushState(null, '', href);
    }
  });
}

function splitWordMasks(heading: HTMLElement): HTMLElement[] {
  const plain = heading.textContent || '';
  const frag = document.createDocumentFragment();

  const walk = (src: Node, dst: Node) => {
    src.childNodes.forEach((node) => {
      if (node.nodeType === Node.TEXT_NODE) {
        (node.textContent || '').split(/(\s+)/).forEach((part) => {
          if (!part) return;
          if (/^\s+$/.test(part)) {
            dst.appendChild(document.createTextNode(' '));
            return;
          }
          const mask = document.createElement('span');
          mask.className = 'w-mask';
          mask.style.cssText =
            'display:inline-block;overflow:hidden;vertical-align:top;padding-bottom:.12em;margin-bottom:-.12em';
          const word = document.createElement('span');
          word.className = 'w';
          word.style.display = 'inline-block';
          word.textContent = part;
          mask.appendChild(word);
          dst.appendChild(mask);
        });
      } else if (node.nodeName === 'BR') {
        dst.appendChild(node.cloneNode());
      } else if (node instanceof HTMLElement) {
        const clone = node.cloneNode(false);
        dst.appendChild(clone);
        walk(node, clone);
      }
    });
  };

  walk(heading, frag);
  heading.setAttribute('aria-label', plain.replace(/\s+/g, ' ').trim());
  heading.innerHTML = '';
  heading.appendChild(frag);
  return Array.from(heading.querySelectorAll<HTMLElement>('.w'));
}

export function initHeroIntro() {
  const heading = document.querySelector<HTMLElement>('[data-hero-headline]');
  const words = heading ? splitWordMasks(heading) : [];
  if (prefersReducedMotion()) {
    gsap.set(['[data-intro]', ...words], { clearProps: 'all' });
    return;
  }
  const tl = gsap.timeline({ defaults: { ease: 'power3.out' } });
  gsap.set('[data-intro]', { opacity: 0, y: 14 });
  gsap.set(words, { yPercent: 110, opacity: 0 });
  tl.to('[data-intro="nav"]', { opacity: 1, y: 0, duration: 0.9 }, 0.08)
    .to('[data-intro="eyebrow"]', { opacity: 1, y: 0, duration: 0.8 }, 0.25)
    .to(words, { yPercent: 0, opacity: 1, duration: 1, stagger: 0.07 }, 0.38)
    .to('[data-intro="sub"]', { opacity: 1, y: 0, duration: 0.9 }, 0.92)
    .to('[data-intro="cta"]', { opacity: 1, y: 0, duration: 0.8, stagger: 0.1 }, 1.15)
    .to('[data-intro="proof"]', { opacity: 1, y: 0, duration: 0.9 }, 1.42);
}

export function initScrollReveals() {
  const targets = Array.from(document.querySelectorAll<HTMLElement>('[data-reveal]'));
  if (prefersReducedMotion()) return;
  gsap.set(targets, { opacity: 0, y: 28 });

  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        const el = entry.target as HTMLElement;
        const delay = Number.parseFloat(el.dataset.revealDelay || '0');
        if (entry.isIntersecting) {
          gsap.to(el, { opacity: 1, y: 0, duration: 0.9, delay, ease: 'power3.out', overwrite: 'auto' });
        } else if (entry.boundingClientRect.top > 0) {
          gsap.set(el, { opacity: 0, y: 28 });
        }
      });
    },
    { threshold: 0.12, rootMargin: '0px 0px -6% 0px' },
  );
  targets.forEach((el) => io.observe(el));
}

export function initCounters() {
  const nodes = Array.from(document.querySelectorAll<HTMLElement>('[data-count]'));
  const format = (n: number, decimals: number) =>
    n.toLocaleString('en-US', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });

  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const el = entry.target as HTMLElement;
        const target = Number.parseFloat(el.dataset.count || '0');
        const decimals = Number.parseInt(el.dataset.decimals || '0', 10);
        const prefix = el.dataset.prefix || '';
        const suffix = el.dataset.suffix || '';
        if (prefersReducedMotion()) {
          el.textContent = `${prefix}${format(target, decimals)}${suffix}`;
          io.unobserve(el);
          return;
        }
        const state = { v: 0 };
        gsap.to(state, {
          v: target,
          duration: 1.6,
          ease: 'power2.out',
          onUpdate: () => {
            el.textContent = `${prefix}${format(state.v, decimals)}${suffix}`;
          },
        });
        io.unobserve(el);
      });
    },
    { threshold: 0.35 },
  );
  nodes.forEach((el) => io.observe(el));
}

export function initVizTriggers() {
  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        entry.target.classList.toggle('run', entry.isIntersecting);
      });
    },
    { threshold: 0.3 },
  );
  document.querySelectorAll('[data-run]').forEach((el) => io.observe(el));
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
  const source = SITE.reasons.items.find((item) => item.key === 'logs')?.log;
  if (!list || !source?.length) return noop;

  const rowHtml = (entry: KillChainLogRow) =>
    `<li class="s-${entry.s}"><time>${escHtml(entry.t)}</time><em>${escHtml(entry.s)}</em><span>${escHtml(entry.m)}</span></li>`;

  const appendRow = (entry: KillChainLogRow) => {
    list.insertAdjacentHTML('beforeend', rowHtml(entry));
    while (list.children.length > 5) {
      list.firstElementChild?.remove();
    }
  };

  let idx = 0;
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
