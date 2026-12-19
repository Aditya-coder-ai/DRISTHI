import { SITE, type PillarItem } from '../config/content';
import type { BridgeState } from '../lib/liveBridge';
import { escHtml, mdInline, qs, renderEyeGlyph } from '../utils/dom';
import type { ModalKind } from './modals';

function setText(selector: string, value: string) {
  const el = qs(selector);
  if (el) el.textContent = value;
}

function setHtml(selector: string, value: string) {
  const el = qs(selector);
  if (el) el.innerHTML = value;
}

function renderPillarViz(item: PillarItem): string {
  if (item.key === 'breadcrumbs') {
    return `
      <div class="viz viz-ring" data-run>
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle class="trk" cx="60" cy="60" r="50" />
          <circle class="arc" cx="60" cy="60" r="50" pathLength="100" />
        </svg>
        <div class="ring-n">
          <b data-count="${item.stat.count}" data-decimals="${item.stat.decimals}"></b><small>${escHtml(item.stat.suffix)}</small>
        </div>
        <ul class="checks">
          ${(item.checks || []).map((label) => `<li><i aria-hidden="true">&#10003;</i>${escHtml(label)}</li>`).join('')}
        </ul>
      </div>
    `;
  }

  if (item.key === 'tiering') {
    return `
      <div class="viz viz-lanes" data-run>
        ${(item.lanes || [])
          .map(
            (lane, i) => `
            <div class="lane ${i ? 'fast' : ''}">
              <div class="lane-top">
                <span>${escHtml(lane.label)}</span>
                <b>${escHtml(lane.value)}</b>
              </div>
              <div class="bar"><i style="--w:${lane.pct / 100}"></i></div>
            </div>`,
          )
          .join('')}
        <div class="lane-note">${escHtml(item.laneNote || '')}</div>
      </div>
    `;
  }

  return '<div class="viz viz-log" data-run data-log aria-hidden="true"><ul></ul></div>';
}

export function renderPageContent() {
  document.title = SITE.title;
  document.querySelector('meta[name="description"]')?.setAttribute('content', SITE.description);

  // Pixel eye glyphs
  document.querySelectorAll<HTMLElement>('[data-glyph]').forEach((el) => {
    const size = Number.parseInt(el.dataset.glyph || '22', 10);
    el.innerHTML = renderEyeGlyph(size);
  });

  // Nav links (desktop + mobile)
  const navHtml = SITE.nav.links
    .map((link) => `<a href="${link.href}">${escHtml(link.label)}</a>`)
    .join('');
  setHtml('[data-nav-links]', navHtml);
  setHtml('[data-mobile-nav-links]', navHtml);

  // Hero copy & telemetry
  setText('[data-hero-eyebrow]', SITE.hero.eyebrow);
  setHtml('[data-hero-headline]', mdInline(SITE.hero.headline));
  setText('[data-hero-sub]', SITE.hero.sub);
  setText('[data-hero-cta1]', SITE.hero.cta1);
  setText('[data-hero-cta2]', SITE.hero.cta2);
  setText('[data-hero-proof]', SITE.hero.proof);
  setText('[data-hero-live]', SITE.hero.live);
  setHtml(
    '[data-telemetry]',
    SITE.hero.telemetry
      .map(
        (t) =>
          `<div><dt>${escHtml(t.k)}</dt><dd${t.live ? ' data-dwell' : ''}>${escHtml(t.v)}</dd></div>`,
      )
      .join(''),
  );

  // Section 2 — Three Pillars
  setText('[data-reasons-kicker]', SITE.reasons.kicker);
  setHtml('[data-reasons-title]', mdInline(SITE.reasons.title));
  setHtml(
    '[data-cards]',
    SITE.reasons.items
      .map(
        (item, idx) => `
        <li class="cell" data-reveal data-reveal-delay="${(idx * 0.08).toFixed(2)}">
          <article class="card">
            <header>
              <span class="idx">0${idx + 1}</span>
              <span class="tag">${escHtml(item.label)}</span>
            </header>
            ${renderPillarViz(item)}
            <h3>${escHtml(item.title)}</h3>
            <p>${mdInline(item.body)}</p>
            <footer>
              <b>${item.stat.count}${escHtml(item.stat.suffix)}</b>
              <span>${escHtml(item.stat.caption)}</span>
            </footer>
          </article>
        </li>`,
      )
      .join(''),
  );

  // Section 3 — Adaptive RL & Containment Band
  setText('[data-band-kicker]', SITE.band.kicker);
  setHtml('[data-band-title]', mdInline(SITE.band.title));
  setText('[data-band-sub]', SITE.band.sub);
  setText('[data-band-giant]', SITE.band.giant);
  setHtml(
    '[data-stats]',
    SITE.band.stats
      .map(
        (stat, idx) => `
        <div class="stat" data-reveal data-reveal-delay="${(idx * 0.07).toFixed(2)}">
          <dt>
            <span data-count="${stat.count}" data-decimals="${stat.decimals}" data-prefix="${escHtml(stat.prefix || '')}"></span>
            <small>${escHtml(stat.unit)}</small>
          </dt>
          <dd>${escHtml(stat.label)}</dd>
        </div>`,
      )
      .join(''),
  );

  // Section 4 — Plans & Footprint Slider labels
  setText('[data-plans-kicker]', SITE.plans.kicker);
  setHtml('[data-plans-title]', mdInline(SITE.plans.title));
  setText('[data-plans-sub]', SITE.plans.sub);
  setText('[data-plans-vol-label]', SITE.plans.volumeLabel);
  setText('[data-plans-cta]', SITE.plans.cta);
  setText('[data-plans-foot]', SITE.plans.foot);
  setHtml(
    '[data-includes]',
    SITE.plans.includes.map((inc) => `<li><i aria-hidden="true">&#10003;</i>${escHtml(inc)}</li>`).join(''),
  );

  // Section 5 — Quickstart / Demo
  setText('[data-send-kicker]', SITE.send.kicker);
  setHtml('[data-send-title]', mdInline(SITE.send.title));
  setText('[data-send-sub]', SITE.send.sub);
  setText('[data-send-label]', SITE.send.label);
  setText('[data-send-button]', SITE.send.button);
  setHtml(
    '[data-steps]',
    SITE.send.steps
      .map(
        (step, idx) => `
        <li data-reveal data-reveal-delay="${(0.1 + idx * 0.06).toFixed(2)}">
          <span class="n">${escHtml(step.n)}</span>
          <div><b>${escHtml(step.t)}</b><span>${escHtml(step.d)}</span></div>
        </li>`,
      )
      .join(''),
  );

  // Section 6 — Docs CTA
  setText('[data-docs-kicker]', SITE.docs.kicker);
  setHtml('[data-docs-title]', mdInline(SITE.docs.title));
  setText('[data-docs-sub]', SITE.docs.sub);
  setText('[data-docs-cta1]', SITE.docs.cta1);
  setText('[data-docs-cta2]', SITE.docs.cta2);
  setHtml('[data-chips]', SITE.docs.chips.map((c) => `<li>${escHtml(c)}</li>`).join(''));

  // Footer
  setText('[data-footer-blurb]', SITE.footer.blurb);
  setText('[data-footer-legal]', SITE.footer.legal);
  setHtml(
    '[data-foot-cols]',
    SITE.footer.cols
      .map(
        (col) => `
        <div>
          <h4>${escHtml(col.title)}</h4>
          <ul>
            ${col.links
              .map((link) =>
                link.action === 'modal'
                  ? `<li><button type="button" data-open-modal="${link.target as ModalKind}">${escHtml(link.label)}</button></li>`
                  : `<li><a href="${link.target}">${escHtml(link.label)}</a></li>`,
              )
              .join('')}
          </ul>
        </div>`,
      )
      .join(''),
  );
}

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
    : 'Showing simulated demo telemetry';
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

  window.addEventListener('resize', () => {
    if (window.innerWidth > 1100 && !drawer.hidden) setOpen(false);
  });
}
