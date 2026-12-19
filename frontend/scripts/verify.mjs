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
const mainCss = fs.readFileSync(path.join(root, 'src/styles/main.css'), 'utf8');
const indexHtml = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const contentTs = fs.readFileSync(path.join(root, 'src/config/content.ts'), 'utf8');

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

// 2. Zero raw hex literals in component stylesheet
const hexInMain = mainCss.match(/#[0-9a-fA-F]{3,8}\b/g) || [];
check(hexInMain.length === 0, `Zero raw hex literals in main.css (found ${hexInMain.length})`);

// 3. No leftover Wingspan / email-API strings outside the required hosted media URL path
const srcFiles = [
  'index.html',
  'src/styles/tokens.css',
  'src/styles/main.css',
  'src/main.ts',
  'src/vite-env.d.ts',
  'src/lib/liveBridge.ts',
  'src/config/content.ts',
  'src/utils/dom.ts',
  'src/components/codeCard.ts',
  'src/components/plans.ts',
  'src/components/quickstart.ts',
  'src/components/modals.ts',
  'src/components/motion.ts',
  'src/components/render.ts',
  'src/webgl/shader.ts',
  'src/webgl/stage.ts',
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
for (const file of mediaFiles) {
  check(contentTs.includes(file), `Hosted media referenced: ${file}`);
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
const assetsDir = path.join(distDir, 'assets');
const assets = fs.existsSync(assetsDir) ? fs.readdirSync(assetsDir) : [];
const jsFile = assets.find((f) => f.endsWith('.js'));
const cssFile = assets.find((f) => f.endsWith('.css'));
check(Boolean(jsFile && cssFile), `Built JS (${jsFile}) and CSS (${cssFile}) exist`);

if (jsFile && cssFile) {
  const jsBundle = fs.readFileSync(path.join(assetsDir, jsFile), 'utf8');
  const cssBundle = fs.readFileSync(path.join(assetsDir, cssFile), 'utf8');
  console.log(`Bundle sizes: JS ${(jsBundle.length / 1024).toFixed(1)} kB, CSS ${(cssBundle.length / 1024).toFixed(1)} kB`);
  check(jsBundle.includes('https://www.draftly.space/preset-sites/wingspan/media'), 'Hosted media base in dist JS');
  check(jsBundle.includes('DRISHTI'), 'Brand name DRISHTI in dist JS');
  check(indexHtml.includes('DRISHTI — Multi-Tenant Deception'), 'Title matches DRISHTI brief');
  check(!cssBundle.includes('6be3a5') && !cssBundle.includes('b3261e') && !cssBundle.includes('ff8f7e'), 'Zero off-palette neon/red hexes in built CSS');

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
    check(jsBundle.includes(phrase) || contentTs.includes(phrase), `Copy present: ${phrase}`);
  }
}

if (errors.length) {
  console.error('\nVerification FAILED:');
  for (const err of errors) console.error(' -', err);
  process.exit(1);
}
console.log('\nALL FRONTEND CHECKS PASSED.');
