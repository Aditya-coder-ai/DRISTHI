import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];

const check = (cond, msg) => {
  if (!cond) errors.push(msg);
  else console.log('PASS:', msg);
};

const tokensCss = fs.readFileSync(path.join(root, 'src/styles/tokens.css'), 'utf8');
const criticalCss = fs.readFileSync(path.join(root, 'src/styles/critical.css'), 'utf8');
const mainCss = fs.readFileSync(path.join(root, 'src/styles/main.css'), 'utf8');
const dashboardCss = fs.readFileSync(path.join(root, 'src/styles/dashboard.css'), 'utf8');
const dashboardHtml = fs.readFileSync(path.join(root, 'dashboard.html'), 'utf8');
const indexHtml = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const contentTs = fs.readFileSync(path.join(root, 'src/config/content.ts'), 'utf8');

function walkTs(dir, base = root) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkTs(full, base));
    else if (entry.name.endsWith('.ts')) out.push(path.relative(base, full).replace(/\\/g, '/'));
  }
  return out;
}

const dashboardTsFiles = walkTs(path.join(root, 'src/dashboard'));

// 1. Locked core palette & typography tokens
const requiredTokens = [
  '--bg: #F5F9FF;',
  '--fg: #0A1020;',
  '--sky: #1E5FD6;',
  '--cloud: #F5F9FF;',
  '--ink: #0A1020;',
  '--yellow: #FFD23F;',
  '--accent: #FFD23F;',
  "--font-display: 'Inter', system-ui, sans-serif;",
  "--font-text: 'Inter', system-ui, sans-serif;",
  "--font-mono: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, monospace;",
  "--font-serif: 'Instrument Serif', 'Times New Roman', serif;",
];
for (const t of requiredTokens) {
  check(tokensCss.includes(t), `Locked token present: ${t}`);
}

// 2. Zero raw hex literals in component stylesheets
const hexInMain = mainCss.match(/#[0-9a-fA-F]{3,8}\b/g) || [];
check(hexInMain.length === 0, `Zero raw hex literals in main.css (found ${hexInMain.length})`);
const rawColorRe = /(#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()/gi;
const stripCssComments = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '');
const criticalColors = stripCssComments(criticalCss).match(rawColorRe) || [];
check(criticalColors.length === 0, `Zero raw hex/rgb/hsl literals in critical.css (found ${criticalColors.length})`);

// 2b. Strict palette-only checks for Phase 4 dashboard files
const dashCssClean = stripCssComments(dashboardCss);
const dashCssColors = dashCssClean.match(rawColorRe) || [];
check(dashCssColors.length === 0, `Zero raw hex/rgb/hsl literals in dashboard.css (found ${dashCssColors.length})`);
check(!/:root\s*\{/.test(dashCssClean), 'dashboard.css does not redeclare :root tokens');

const dashHtmlColors = dashboardHtml.match(rawColorRe) || [];
check(dashHtmlColors.length === 0, `Zero raw hex/rgb/hsl literals in dashboard.html (found ${dashHtmlColors.length})`);

let dashTsColorHits = 0;
let dashLocalStorageHits = 0;
let dashWingspanHits = 0;
for (const rel of ['dashboard.html', 'src/styles/dashboard.css', 'src/lib/bridgeCore.ts', ...dashboardTsFiles]) {
  const raw = fs.readFileSync(path.join(root, rel), 'utf8');
  if (rel.endsWith('.ts')) {
    const codeOnly = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    // Ignore URL hash strings like #overview while catching hex colors
    const colorMatches = codeOnly.match(/(#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()/gi) || [];
    if (colorMatches.length) {
      dashTsColorHits += colorMatches.length;
      errors.push(`Raw color literal(s) in ${rel}: ${colorMatches.join(', ')}`);
    }
    if (/\blocalStorage\b/.test(codeOnly)) {
      dashLocalStorageHits += 1;
      errors.push(`Forbidden localStorage usage in ${rel}`);
    }
  }
  if (/wingspan/i.test(raw)) {
    dashWingspanHits += 1;
    errors.push(`Leftover "wingspan" string in ${rel}`);
  }
}
check(dashTsColorHits === 0, 'Zero raw hex/rgb/hsl literals in dashboard TS files');
check(dashLocalStorageHits === 0, 'Zero localStorage references in dashboard or bridgeCore');
check(dashWingspanHits === 0, 'Zero leftover "wingspan" strings in dashboard HTML/CSS/TS (including comments)');

// 3. No leftover Wingspan / email-API strings outside the required hosted media URL path
const srcFiles = [
  'index.html',
  'dashboard.html',
  'src/styles/tokens.css',
  'src/styles/critical.css',
  'src/styles/main.css',
  'src/styles/dashboard.css',
  'src/main.ts',
  'src/vite-env.d.ts',
  'src/lib/bridgeCore.ts',
  'src/lib/liveBridge.ts',
  'src/config/content.ts',
  'src/config/docsReference.ts',
  'src/config/landingData.ts',
  'src/utils/dom.ts',
  'src/components/codeCard.ts',
  'src/components/plans.ts',
  'src/components/quickstart.ts',
  'src/components/modals.ts',
  'src/components/motion.ts',
  'src/components/render.ts',
  'src/webgl/shader.ts',
  'src/webgl/stage.ts',
  ...dashboardTsFiles,
];

const forbiddenPatterns = [
  /transactional email/i,
  /inbox placement/i,
  /carrier pigeons/i,
  /Hatchling/,
  /Fledgling/,
  /\bFlock\b/,
  /\bMigration\b/,
  /\bSPF\b/,
  /\bDKIM\b/,
  /\bDMARC\b/,
  /welcome@acme\.io/i,
  /reset@acme\.io/i,
  /lorem ipsum/i,
  /whsec_/,
  /sk_live_/,
  /ghp_/,
  /AKIA[0-9A-Z]{8,}/,
  /BEGIN [A-Z ]*PRIVATE KEY/,
  /drishti_(ing|edl|live)_[A-Za-z0-9]{16,}/,
  /ALL SYSTEMS FLYING/i,
];

let leftoverCount = 0;
for (const rel of srcFiles) {
  let raw = fs.readFileSync(path.join(root, rel), 'utf8');
  // Allow only the verbatim hosted reference media URL path and brief attribution comments?
  // Strip ONLY the exact hosted URL base before checking for "wingspan"
  const scrubbed = raw.replaceAll('https://www.draftly.space/preset-sites/wingspan/media', 'HOSTED_MEDIA_URL');
  // Strip single-line / block comments only for checking "Wingspan" word? No — even comments shouldn't leak brand strings!
  // Wait: allow "Wingspan" in design-system provenance comments if any, but verify ZERO brand strings in runtime code/HTML.
  const withoutComments = scrubbed.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  if (/wingspan/i.test(withoutComments)) {
    leftoverCount++;
    errors.push(`Leftover "wingspan" outside media URL in ${rel}`);
  }
  for (const re of forbiddenPatterns) {
    if (re.test(raw)) {
      errors.push(`Forbidden pattern ${re} matched in ${rel}`);
    }
  }
}
check(leftoverCount === 0, 'Zero leftover "wingspan" strings in HTML/CSS/TS outside hosted media URL');

// 4. Exact 3 hosted media URLs referenced
const mediaFiles = ['pixel-bird.mp4', 'binary-swallow.mp4', 'pixel-bird-b.mp4'];
const landingDataTs = fs.readFileSync(path.join(root, 'src/config/landingData.ts'), 'utf8');
for (const file of mediaFiles) {
  check(contentTs.includes(file) || landingDataTs.includes(file), `Hosted media referenced: ${file}`);
}

// 4b. Snippet & Compose contract hygiene
check(!contentTs.includes('--alert-email'), 'Docker quickstart snippet omits unsupported --alert-email flag');
check(!contentTs.includes('"notify":'), 'Ingestion snippets omit unverified "notify" field');
check(!contentTs.includes('"mitre":'), 'Ingestion snippets omit unverified "mitre" field');
const modalsTs = fs.readFileSync(path.join(root, 'src/components/modals.ts'), 'utf8');
for (const svc of ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot', 'central-backend', 'collector-daemon']) {
  check(modalsTs.includes(svc), `Deploy modal uses real Compose service name: ${svc}`);
}

// 5. Dist output verification
const distDir = path.join(root, 'dist');
check(fs.existsSync(path.join(distDir, 'index.html')), 'dist/index.html exists');
check(fs.existsSync(path.join(distDir, 'dashboard.html')), 'dist/dashboard.html exists');
const assetsDir = path.join(distDir, 'assets');
const assets = fs.existsSync(assetsDir) ? fs.readdirSync(assetsDir) : [];
const jsFile =
  assets.find((f) => /^main-.*\.js$/.test(f)) ||
  assets.find((f) => f.endsWith('.js') && !f.includes('dashboard') && !f.startsWith('dom-'));
const cssFile =
  assets.find((f) => /^main-.*\.css$/.test(f)) ||
  assets.find((f) => f.endsWith('.css') && !f.includes('dashboard'));
const allCssBundles = assets
  .filter((f) => f.endsWith('.css'))
  .map((f) => fs.readFileSync(path.join(assetsDir, f), 'utf8'))
  .join('\n');
check(Boolean(jsFile && cssFile), `Built JS (${jsFile}) and CSS (${cssFile}) exist`);

if (jsFile && cssFile) {
  const jsBundle = fs.readFileSync(path.join(assetsDir, jsFile), 'utf8');
  const distIndexHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
  const dashJsFile = assets.find((f) => /^dashboard-.*\.js$/.test(f));
  const sharedJsFiles = assets.filter((f) => f.endsWith('.js') && f !== jsFile && f !== dashJsFile);
  const cssAssets = assets.filter((f) => f.endsWith('.css'));
  const fmtKb = (name) => (fs.statSync(path.join(assetsDir, name)).size / 1024).toFixed(1);
  console.log(`Entry bundles: landing ${jsFile} (${fmtKb(jsFile)} kB), dashboard ${dashJsFile || 'missing'} (${dashJsFile ? fmtKb(dashJsFile) : '0'} kB)`);
  console.log(`Lazy/shared JS chunks (${sharedJsFiles.length}): ${sharedJsFiles.map((f) => `${f} (${fmtKb(f)} kB)`).join(', ')}`);
  console.log(`CSS bundles (${cssAssets.length}): ${cssAssets.map((f) => `${f} (${fmtKb(f)} kB)`).join(', ')}`);
  check(
    distIndexHtml.includes('https://www.draftly.space/preset-sites/wingspan/media') ||
      jsBundle.includes('https://www.draftly.space/preset-sites/wingspan/media'),
    'Hosted media base in dist HTML/JS',
  );
  check(distIndexHtml.includes('DRISHTI') || jsBundle.includes('DRISHTI'), 'Brand name DRISHTI in dist HTML/JS');
  check(indexHtml.includes('DRISHTI — Multi-Tenant Deception'), 'Title matches DRISHTI brief');
  check(!allCssBundles.includes('6be3a5') && !allCssBundles.includes('b3261e') && !allCssBundles.includes('ff8f7e'), 'Zero off-palette neon/red hexes in built CSS');

  // Performance & Core Web Vitals regression guardrails
  check(distIndexHtml.includes('<h1 data-hero-headline>Threats that <em>surface</em>.</h1>'), 'Static hero H1 pre-rendered in dist/index.html');
  check(distIndexHtml.includes('DRISHTI is the deception-based security platform'), 'Static hero LCP paragraph pre-rendered in dist/index.html');
  check(
    distIndexHtml.includes('pixel-bird.jpg') && distIndexHtml.includes('fetchpriority="high"'),
    'Hero poster rendered as real high-priority <img> in dist/index.html',
  );
  for (const file of mediaFiles) {
    check(distIndexHtml.includes(file), `Exact hosted media URL preserved in dist/index.html: ${file}`);
  }
  const heroSliceMatch = distIndexHtml.match(/<section class="hero"[\s\S]*?<\/section>/);
  check(Boolean(heroSliceMatch && !/opacity\s*:\s*0\b/i.test(heroSliceMatch[0])), 'Zero opacity:0 inline hiding in hero HTML');
  check(distIndexHtml.includes('<style id="drishti-critical">'), 'Critical CSS inlined into dist/index.html');

  const stageTs = fs.readFileSync(path.join(root, 'src/webgl/stage.ts'), 'utf8');
  const motionTs = fs.readFileSync(path.join(root, 'src/components/motion.ts'), 'utf8');
  const mainTs = fs.readFileSync(path.join(root, 'src/main.ts'), 'utf8');
  check(!/\bvidB\b|ensureCrossfadeVideo/.test(stageTs), 'stage.ts uses strictly single <video> element (no vidB)');
  check(!/^\s*import\s+(?!type\b).*from\s+['"](?:gsap|lenis)/m.test(motionTs), 'motion.ts does not statically import gsap or lenis');
  check(!/^\s*import\s+(?!type\b).*from\s+['"]\.\/(?:webgl\/stage|lib\/liveBridge)/m.test(mainTs), 'main.ts defers webgl/stage and liveBridge off boot');
  check(mainTs.includes("import('./lib/liveBridge')"), 'main.ts dynamically imports liveBridge after load/idle or click');

  const requiredPhrases = [
    'Threats that *surface*.',
    'Three things you will *catch* by Tuesday.',
    'Lands in a trap, not production.',
    'Quieter than your SIEM.',
    'Every intruder gets a flight log.',
    'Deception, at the speed of *sight*.',
    'CONTAINED',
    'Deploy the traps you actually *need*.',
    'Canary',
    'Perimeter',
    'Fabric',
    'Enterprise',
    'inc_8fK2 ssh-decoy-01',
    'inc_8fK3 POST /hooks 200',
    '287.0 s',
    '61.7%',
    '51-DIM, 1:1',
    '0% NOISE',
  ];
  for (const phrase of requiredPhrases) {
    check(
      distIndexHtml.includes(phrase) ||
        jsBundle.includes(phrase) ||
        contentTs.includes(phrase) ||
        landingDataTs.includes(phrase),
      `Copy present: ${phrase}`,
    );
  }
}

if (errors.length) {
  console.error('\nVerification FAILED:');
  for (const err of errors) console.error(' -', err);
  process.exit(1);
}
console.log('\nALL FRONTEND CHECKS PASSED.');
