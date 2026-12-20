import { SITE, type PlanTier } from '../config/content';
import { escHtml, prefersReducedMotion, qs } from '../utils/dom';

let currentTier: PlanTier = SITE.plans.tiers[2];

export function getSelectedTier(): PlanTier {
  return currentTier;
}

const fmtInt = (n: number): string => Math.round(n).toLocaleString('en-US');

function posToFootprint(pos: number): number {
  const { min, max } = SITE.plans;
  const lo = Math.log10(min);
  const hi = Math.log10(max);
  const raw = Math.pow(10, lo + (hi - lo) * (pos / 100));
  const step = raw < 50 ? 1 : raw < 250 ? 5 : raw < 1000 ? 25 : 100;
  return Math.min(max, Math.max(min, Math.round(raw / step) * step));
}

function footprintToPos(val: number): number {
  const { min, max } = SITE.plans;
  const lo = Math.log10(min);
  const hi = Math.log10(max);
  return ((Math.log10(Math.min(max, Math.max(min, val))) - lo) / (hi - lo)) * 100;
}

function calcPrice(footprint: number): number | null {
  if (footprint <= 25) return 0;
  if (footprint <= 150) return 49;
  if (footprint <= 1000) {
    return Math.round(199 + (footprint - 150) * 0.28);
  }
  return null;
}

function tierFor(footprint: number): PlanTier {
  return SITE.plans.tiers.find((t) => footprint <= t.upTo) ?? SITE.plans.tiers[SITE.plans.tiers.length - 1];
}

function formatPreset(val: number): string {
  return val >= 1000 ? `${val / 1000}k` : String(val);
}

export function initPlansSlider() {
  const slider = qs<HTMLInputElement>('#vol');
  const volOut = qs<HTMLOutputElement>('[data-vol-out]');
  const flockEl = qs<HTMLElement>('[data-flock]');
  const presetsEl = qs<HTMLElement>('[data-presets]');
  const plansEl = qs<HTMLElement>('[data-plans]');
  const planNameEl = qs<HTMLElement>('[data-plan-name]');
  const priceCurEl = qs<HTMLElement>('[data-price-cur]');
  const priceEl = qs<HTMLElement>('[data-price]');
  const pricePerEl = qs<HTMLElement>('[data-price-per]');
  const effEl = qs<HTMLElement>('[data-eff]');
  const featEl = qs<HTMLElement>('[data-feat]');
  const ctaLabelEl = qs<HTMLElement>('[data-plans-cta]');

  if (
    !slider ||
    !volOut ||
    !flockEl ||
    !presetsEl ||
    !plansEl ||
    !planNameEl ||
    !priceCurEl ||
    !priceEl ||
    !pricePerEl ||
    !effEl ||
    !featEl
  ) {
    return;
  }

  const cells = 48;
  flockEl.innerHTML = Array.from({ length: cells }, () => '<i></i>').join('');
  const cellNodes = Array.from(flockEl.children);

  presetsEl.innerHTML = SITE.plans.presets
    .map((v) => `<button type="button" data-preset="${v}" aria-pressed="false">${formatPreset(v)}</button>`)
    .join('');
  const presetBtns = Array.from(presetsEl.querySelectorAll<HTMLButtonElement>('button[data-preset]'));

  plansEl.innerHTML = SITE.plans.tiers
    .map(
      (tier, i) =>
        `<li data-tier-index="${i}"><button type="button" data-jump="${tier.targetFootprint}"><b>${escHtml(tier.name)}</b><span>${escHtml(tier.rangeLabel)}</span></button></li>`,
    )
    .join('');
  const planItems = Array.from(plansEl.children);

  let renderedTierIdx = -1;
  let raf = 0;
  let settleTimer = 0;

  const animatePrice = (target: number) => {
    window.cancelAnimationFrame(raf);
    window.clearTimeout(settleTimer);
    const startVal = Number.parseFloat(priceEl.dataset.v || '0');
    const started = performance.now();
    const reduced = prefersReducedMotion();

    const step = (now: number) => {
      const p = reduced ? 1 : Math.min(1, (now - started) / 260);
      const val = startVal + (target - startVal) * (1 - Math.pow(1 - p, 3));
      priceEl.dataset.v = String(val);
      priceEl.textContent = fmtInt(p === 1 ? target : val);
      if (p < 1) raf = window.requestAnimationFrame(step);
    };
    raf = window.requestAnimationFrame(step);
    settleTimer = window.setTimeout(() => {
      window.cancelAnimationFrame(raf);
      priceEl.dataset.v = String(target);
      priceEl.textContent = fmtInt(target);
    }, 340);
  };

  const update = () => {
    const pos = Number.parseFloat(slider.value);
    const footprint = posToFootprint(pos);
    const price = calcPrice(footprint);
    const tier = tierFor(footprint);
    const tierIdx = SITE.plans.tiers.indexOf(tier);
    currentTier = tier;

    volOut.textContent = `${fmtInt(footprint)}${footprint >= SITE.plans.max ? '+' : ''}`;
    slider.setAttribute(
      'aria-valuetext',
      `${fmtInt(footprint)} active decoys and tokens, ${tier.name} plan, ${price === null ? 'custom pricing' : price === 0 ? 'free' : `$${price} per month`}`,
    );
    slider.style.setProperty('--p', `${pos}%`);

    const litCount = Math.max(1, Math.round((pos / 100) * cells));
    cellNodes.forEach((node, i) => node.classList.toggle('on', i < litCount));

    presetBtns.forEach((btn) => {
      const pv = Number.parseInt(btn.dataset.preset || '0', 10);
      btn.setAttribute('aria-pressed', String(Math.abs(pv - footprint) <= Math.max(2, pv * 0.04)));
    });

    planItems.forEach((item, i) => item.classList.toggle('on', i === tierIdx));
    planNameEl.textContent = tier.name;

    if (price === null) {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(settleTimer);
      priceCurEl.hidden = true;
      pricePerEl.textContent = 'annual SLA';
      priceEl.dataset.v = '0';
      priceEl.textContent = 'Custom';
      effEl.textContent = 'Dedicated multi-region deployment & active LinUCB v2.';
      if (ctaLabelEl) ctaLabelEl.textContent = 'Configure Enterprise';
    } else {
      priceCurEl.hidden = false;
      pricePerEl.textContent = '/ month';
      effEl.textContent =
        price === 0
          ? 'Free forever. No card, zero hardware.'
          : `$${(price / footprint).toFixed(2)} per active decoy/token, all in`;
      animatePrice(price);
      if (ctaLabelEl) ctaLabelEl.textContent = price === 0 ? 'Deploy free' : `Deploy ${tier.name}`;
    }

    if (renderedTierIdx !== tierIdx) {
      featEl.innerHTML =
        `<li class="blurb">${escHtml(tier.blurb)}</li>` +
        tier.features.map((f) => `<li><i aria-hidden="true">&#10003;</i>${escHtml(f)}</li>`).join('');
      renderedTierIdx = tierIdx;
    }
  };

  slider.addEventListener('input', update);
  presetsEl.addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('button[data-preset]');
    if (!btn) return;
    slider.value = String(footprintToPos(Number.parseFloat(btn.dataset.preset || '150')));
    update();
  });
  plansEl.addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('button[data-jump]');
    if (!btn) return;
    slider.value = String(footprintToPos(Number.parseFloat(btn.dataset.jump || '500')));
    update();
  });

  // Start on Fabric (500 active decoys & tokens)
  slider.value = String(footprintToPos(500));
  priceEl.dataset.v = '0';
  update();
}
