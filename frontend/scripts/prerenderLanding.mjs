import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(scriptsDir, '..');
const req = createRequire(import.meta.url);
const esbuild = req(path.join(frontendRoot, 'node_modules/esbuild'));

const escHtml = (s) =>
  String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const mdInline = (s) =>
  escHtml(s).replace(/\*([^*]+)\*/g, '<em>$1</em>').replace(/\n/g, '<br />');

const TOKEN_RE =
  /(#.*$|\/\/.*$)|("[^"\n]*"(?=\s*:))|("[^"\n]*"|'[^'\n]*')|(\b(?:import|from|const|await|new|curl|docker|python|compose|up|raise_for_status)\b)|(\s-[A-Za-z]\b|\s--[a-z-]+)|(\b[A-Za-z_]+(?=:))/g;

function highlightCode(code) {
  return code
    .split('\n')
    .map((line) =>
      escHtml(line).replace(TOKEN_RE, (match, comment, jsonKey, str, kw, flag, key) => {
        if (comment) return `<span class="t-c">${match}</span>`;
        if (jsonKey) return `<span class="t-k">${match}</span>`;
        if (str) return `<span class="t-s">${match}</span>`;
        if (kw) return `<span class="t-kw">${match}</span>`;
        if (flag) return `<span class="t-f">${match}</span>`;
        if (key) return `<span class="t-k">${match}</span>`;
        return match;
      }),
    )
    .map((line, i) => `<span class="ln" data-n="${i + 1}">${line || ' '}</span>`)
    .join('');
}

const EYE_MATRIX = [
  '...XXXXX...',
  '.XX.....XX.',
  'X...XXX...X',
  'X...XXX...X',
  '.XX.....XX.',
  '...XXXXX...',
];

function renderEyeGlyph(width = 22) {
  const cell = width / 11;
  let rects = '';
  EYE_MATRIX.forEach((row, r) => {
    [...row].forEach((ch, c) => {
      if (ch === 'X') {
        rects += `<rect x="${(c * cell).toFixed(2)}" y="${(r * cell).toFixed(2)}" width="${(cell * 0.86).toFixed(2)}" height="${(cell * 0.86).toFixed(2)}" rx="${(cell * 0.14).toFixed(2)}"/>`;
      }
    });
  });
  return `<svg width="${width}" height="${(cell * 6).toFixed(1)}" viewBox="0 0 ${width} ${(cell * 6).toFixed(1)}" fill="currentColor" aria-hidden="true">${rects}</svg>`;
}

function renderCodeCardHtml(site, idPrefix) {
  const snippets = site.code.snippets;
  const firstCode = snippets[0].code.replace(/\{\{(\w+)\}\}/g, (_, key) =>
    key === 'email' ? site.code.defaultEmail : '',
  );
  return `
    <div class="code-bar">
      <div class="tabs" role="tablist" aria-label="Code language">
        ${snippets
          .map(
            (s, i) =>
              `<button role="tab" type="button" id="${idPrefix}-tab-${s.id}" aria-controls="${idPrefix}-panel" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}" data-tab-index="${i}">${escHtml(s.label)}</button>`,
          )
          .join('')}
      </div>
      <button class="copy" type="button" aria-label="Copy code to clipboard">
        <span class="copy-i" aria-hidden="true"></span>
        <span class="copy-t">Copy</span>
      </button>
    </div>
    <div class="code-body" role="tabpanel" id="${idPrefix}-panel" aria-labelledby="${idPrefix}-tab-${snippets[0].id}" tabindex="0">
      <pre><code>${highlightCode(firstCode)}</code></pre>
    </div>
    <div class="code-foot">
      <i class="ok" aria-hidden="true"></i>
      <span>${escHtml(site.code.status)}</span>
    </div>
  `.trim();
}

function renderPillarViz(item) {
  if (item.key === 'breadcrumbs') {
    return `
      <div class="viz viz-ring" data-run>
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle class="trk" cx="60" cy="60" r="50" />
          <circle class="arc" cx="60" cy="60" r="50" pathLength="100" />
        </svg>
        <div class="ring-n">
          <b data-count="${item.stat.count}" data-decimals="${item.stat.decimals}">${item.stat.count.toLocaleString('en-US', { minimumFractionDigits: item.stat.decimals, maximumFractionDigits: item.stat.decimals })}</b><small>${escHtml(item.stat.suffix)}</small>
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

  const initialRows = (item.log || [])
    .slice(0, 4)
    .map(
      (entry) =>
        `<li class="s-${entry.s}"><time>${escHtml(entry.t)}</time><em>${escHtml(entry.s)}</em><span>${escHtml(entry.m)}</span></li>`,
    )
    .join('');
  return `<div class="viz viz-log" data-run data-log aria-hidden="true"><ul>${initialRows}</ul></div>`;
}

async function loadLandingContent() {
  const out = esbuild.buildSync({
    entryPoints: [path.join(frontendRoot, 'src/config/content.ts')],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    write: false,
  });
  const encoded = Buffer.from(out.outputFiles[0].text).toString('base64');
  const mod = await import(`data:text/javascript;base64,${encoded}`);
  return { SITE: mod.SITE, MEDIA: mod.MEDIA };
}

function buildCriticalStyleBlock() {
  const tokensCss = fs.readFileSync(path.join(frontendRoot, 'src/styles/tokens.css'), 'utf8');
  const criticalCss = fs.readFileSync(path.join(frontendRoot, 'src/styles/critical.css'), 'utf8');
  const minified = esbuild.transformSync(`${tokensCss}\n${criticalCss}`, {
    loader: 'css',
    minify: true,
  });
  return `<style id="drishti-critical">${minified.code}</style>`;
}

function formatPreset(val) {
  return val >= 1000 ? `${val / 1000}k` : String(val);
}

function isIndexHtml(filename) {
  return filename.replace(/\\/g, '/').endsWith('/index.html') || filename === 'index.html';
}

export function prerenderLandingPlugin() {
  return [
    {
      name: 'drishti-prerender-landing',
      transformIndexHtml: {
        order: 'pre',
        async handler(html, ctx) {
          if (!isIndexHtml(ctx.filename)) return html;

          const { SITE, MEDIA } = await loadLandingContent();
          const criticalStyle = buildCriticalStyleBlock();
          const eye22 = renderEyeGlyph(22);

          const navHtml = SITE.nav.links
            .map((link) => `<a href="${link.href}">${escHtml(link.label)}</a>`)
            .join('');

          const telemetryHtml = SITE.hero.telemetry
            .map(
              (t) =>
                `<div><dt>${escHtml(t.k)}</dt><dd${t.live ? ' data-dwell' : ''}>${escHtml(t.v)}</dd></div>`,
            )
            .join('');

          const cardsHtml = SITE.reasons.items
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
            .join('');

          const statsHtml = SITE.band.stats
            .map(
              (stat, idx) => `
              <div class="stat" data-reveal data-reveal-delay="${(idx * 0.07).toFixed(2)}">
                <dt>
                  <span data-count="${stat.count}" data-decimals="${stat.decimals}" data-prefix="${escHtml(stat.prefix || '')}">${escHtml(stat.prefix || '')}${stat.count.toLocaleString('en-US', { minimumFractionDigits: stat.decimals, maximumFractionDigits: stat.decimals })}</span>
                  <small>${escHtml(stat.unit)}</small>
                </dt>
                <dd>${escHtml(stat.label)}</dd>
              </div>`,
            )
            .join('');

          // Initial Plans Fabric state (500 active decoys/tokens, $297/month)
          const initialFootprint = 500;
          const lo = Math.log10(SITE.plans.min);
          const hi = Math.log10(SITE.plans.max);
          const initialPos = ((Math.log10(initialFootprint) - lo) / (hi - lo)) * 100;
          const initialCells = 48;
          const initialLit = Math.max(1, Math.round((initialPos / 100) * initialCells));
          const initialTier = SITE.plans.tiers[2];
          const initialPrice = Math.round(199 + (initialFootprint - 150) * 0.28);

          const flockHtml = Array.from(
            { length: initialCells },
            (_, i) => `<i${i < initialLit ? ' class="on"' : ''}></i>`,
          ).join('');
          const presetsHtml = SITE.plans.presets
            .map(
              (v) =>
                `<button type="button" data-preset="${v}" aria-pressed="${v === initialFootprint}">${formatPreset(v)}</button>`,
            )
            .join('');
          const planListHtml = SITE.plans.tiers
            .map(
              (tier, i) =>
                `<li data-tier-index="${i}"${i === 2 ? ' class="on"' : ''}><button type="button" data-jump="${tier.targetFootprint}"><b>${escHtml(tier.name)}</b><span>${escHtml(tier.rangeLabel)}</span></button></li>`,
            )
            .join('');
          const featHtml =
            `<li class="blurb">${escHtml(initialTier.blurb)}</li>` +
            initialTier.features.map((f) => `<li><i aria-hidden="true">&#10003;</i>${escHtml(f)}</li>`).join('');
          const includesHtml = SITE.plans.includes
            .map((inc) => `<li><i aria-hidden="true">&#10003;</i>${escHtml(inc)}</li>`)
            .join('');

          const stepsHtml = SITE.send.steps
            .map(
              (step, idx) => `
              <li data-reveal data-reveal-delay="${(0.1 + idx * 0.06).toFixed(2)}">
                <span class="n">${escHtml(step.n)}</span>
                <div><b>${escHtml(step.t)}</b><span>${escHtml(step.d)}</span></div>
              </li>`,
            )
            .join('');

          const chipsHtml = SITE.docs.chips.map((c) => `<li>${escHtml(c)}</li>`).join('');
          const footColsHtml = SITE.footer.cols
            .map(
              (col) => `
              <div>
                <h4>${escHtml(col.title)}</h4>
                <ul>
                  ${col.links
                    .map((link) =>
                      link.action === 'modal'
                        ? `<li><button type="button" data-open-modal="${link.target}">${escHtml(link.label)}</button></li>`
                        : `<li><a href="${link.target}">${escHtml(link.label)}</a></li>`,
                    )
                    .join('')}
                </ul>
              </div>`,
            )
            .join('');

          const replacements = {
            '<!-- @prerender:critical-css -->': criticalStyle,
            '<!-- @prerender:hero-slot -->': `<img class="stage-poster" src="${escHtml(MEDIA.heroPoster)}" alt="" width="1600" height="900" fetchpriority="high" decoding="sync" aria-hidden="true" />`,
            '<!-- @prerender:band-slot -->': '',
            '<!-- @prerender:docs-slot -->': '',
            '<!-- @prerender:hero-video-src -->': escHtml(MEDIA.heroVideo),
            '<!-- @prerender:hero-poster-src -->': escHtml(MEDIA.heroPoster),
            '<!-- @prerender:band-video-src -->': escHtml(MEDIA.bandVideo),
            '<!-- @prerender:band-poster-src -->': escHtml(MEDIA.bandPoster),
            '<!-- @prerender:docs-video-src -->': escHtml(MEDIA.docsVideo),
            '<!-- @prerender:docs-poster-src -->': escHtml(MEDIA.docsPoster),
            '<!-- @prerender:glyph -->': eye22,
            '<!-- @prerender:nav-links -->': navHtml,
            '<!-- @prerender:hero-eyebrow -->': escHtml(SITE.hero.eyebrow),
            '<!-- @prerender:hero-headline -->': mdInline(SITE.hero.headline),
            '<!-- @prerender:hero-sub -->': escHtml(SITE.hero.sub),
            '<!-- @prerender:hero-cta1 -->': escHtml(SITE.hero.cta1),
            '<!-- @prerender:hero-cta2 -->': escHtml(SITE.hero.cta2),
            '<!-- @prerender:hero-proof -->': escHtml(SITE.hero.proof),
            '<!-- @prerender:hero-live -->': escHtml(SITE.hero.live),
            '<!-- @prerender:telemetry -->': telemetryHtml,
            '<!-- @prerender:code-hero -->': renderCodeCardHtml(SITE, 'hero'),
            '<!-- @prerender:code-send -->': renderCodeCardHtml(SITE, 'send'),
            '<!-- @prerender:reasons-kicker -->': escHtml(SITE.reasons.kicker),
            '<!-- @prerender:reasons-title -->': mdInline(SITE.reasons.title),
            '<!-- @prerender:cards -->': cardsHtml,
            '<!-- @prerender:band-kicker -->': escHtml(SITE.band.kicker),
            '<!-- @prerender:band-title -->': mdInline(SITE.band.title),
            '<!-- @prerender:band-sub -->': escHtml(SITE.band.sub),
            '<!-- @prerender:band-giant -->': escHtml(SITE.band.giant),
            '<!-- @prerender:stats -->': statsHtml,
            '<!-- @prerender:plans-kicker -->': escHtml(SITE.plans.kicker),
            '<!-- @prerender:plans-title -->': mdInline(SITE.plans.title),
            '<!-- @prerender:plans-sub -->': escHtml(SITE.plans.sub),
            '<!-- @prerender:plans-vol-label -->': escHtml(SITE.plans.volumeLabel),
            '<!-- @prerender:plans-vol-out -->': String(initialFootprint),
            '<!-- @prerender:plans-pos -->': initialPos.toFixed(2),
            '<!-- @prerender:flock -->': flockHtml,
            '<!-- @prerender:presets -->': presetsHtml,
            '<!-- @prerender:plan-list -->': planListHtml,
            '<!-- @prerender:plan-name -->': escHtml(initialTier.name),
            '<!-- @prerender:plan-price -->': String(initialPrice),
            '<!-- @prerender:plan-eff -->': `$${(initialPrice / initialFootprint).toFixed(2)} per active decoy/token, all in`,
            '<!-- @prerender:plan-feat -->': featHtml,
            '<!-- @prerender:plans-cta -->': `Deploy ${escHtml(initialTier.name)}`,
            '<!-- @prerender:plans-foot -->': escHtml(SITE.plans.foot),
            '<!-- @prerender:includes -->': includesHtml,
            '<!-- @prerender:send-kicker -->': escHtml(SITE.send.kicker),
            '<!-- @prerender:send-title -->': mdInline(SITE.send.title),
            '<!-- @prerender:send-sub -->': escHtml(SITE.send.sub),
            '<!-- @prerender:send-label -->': escHtml(SITE.send.label),
            '<!-- @prerender:send-placeholder -->': escHtml(SITE.send.placeholder),
            '<!-- @prerender:send-button -->': escHtml(SITE.send.button),
            '<!-- @prerender:steps -->': stepsHtml,
            '<!-- @prerender:docs-kicker -->': escHtml(SITE.docs.kicker),
            '<!-- @prerender:docs-title -->': mdInline(SITE.docs.title),
            '<!-- @prerender:docs-sub -->': escHtml(SITE.docs.sub),
            '<!-- @prerender:docs-cta1 -->': escHtml(SITE.docs.cta1),
            '<!-- @prerender:docs-cta2 -->': escHtml(SITE.docs.cta2),
            '<!-- @prerender:chips -->': chipsHtml,
            '<!-- @prerender:footer-blurb -->': escHtml(SITE.footer.blurb),
            '<!-- @prerender:foot-cols -->': footColsHtml,
            '<!-- @prerender:footer-legal -->': escHtml(SITE.footer.legal),
          };

          let out = html;
          for (const [marker, value] of Object.entries(replacements)) {
            out = out.replaceAll(marker, value);
          }
          return out;
        },
      },
    },
    {
      name: 'drishti-async-below-fold-css',
      apply: 'build',
      transformIndexHtml: {
        order: 'post',
        handler(html, ctx) {
          if (!isIndexHtml(ctx.filename)) return html;
          return html.replace(
            /<link\s+rel="stylesheet"\s+([^>]*href="[^"]+\.css"[^>]*)>/gi,
            (_match, attrs) =>
              `<link rel="preload" as="style" ${attrs} onload="this.onload=null;this.rel='stylesheet'" /><noscript><link rel="stylesheet" ${attrs} /></noscript>`,
          );
        },
      },
    },
  ];
}
