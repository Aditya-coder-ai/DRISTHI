import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(frontendDir, '..');

const VITE_PORT = 5173;
const API_PORT = 8000;
const VITE_URL = `http://localhost:${VITE_PORT}`;
const API_URL = `http://127.0.0.1:${API_PORT}`;
const TENANT_ID = 'tenant-apex-001';

// Ephemeral runtime-only secret for testing (never logged or persisted)
const EPHEMERAL_KEY = `e2e-local-${crypto.randomBytes(8).toString('hex')}`;
const WRONG_KEY = `wrong-local-${crypto.randomBytes(6).toString('hex')}`;
const SYNTHETIC_CRED = `demo-cred-${crypto.randomBytes(4).toString('hex')}`;

const results = [];
const record = (suite, name, ok, detail = '') => {
  results.push({ suite, name, ok, detail });
  const icon = ok ? 'PASS' : 'FAIL';
  console.log(`[${icon}] [${suite}] ${name}${detail ? ` — ${detail}` : ''}`);
};

async function runCheck(suite, name, fn) {
  try {
    const detail = await fn();
    record(suite, name, true, typeof detail === 'string' ? detail : '');
  } catch (err) {
    record(suite, name, false, err instanceof Error ? err.message : String(err));
  }
}

function findChromeExecutable() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  // Allow Playwright to fall back to its own bundled Chromium binary
  return undefined;
}

async function loadPlaywright() {
  if (process.env.PLAYWRIGHT_CORE_PATH) {
    return import(process.env.PLAYWRIGHT_CORE_PATH);
  }
  try {
    return await import('playwright-core');
  } catch {
    const req = createRequire(import.meta.url);
    try {
      return req('playwright-core');
    } catch {
      // Fall back to npx cache search
      const cacheRoot =
        process.platform === 'win32'
          ? path.join(process.env.LOCALAPPDATA || '', 'npm-cache', '_npx')
          : path.join(os.homedir(), '.npm', '_npx');
      if (cacheRoot && fs.existsSync(cacheRoot)) {
        for (const entry of fs.readdirSync(cacheRoot)) {
          const candidate = path.join(cacheRoot, entry, 'node_modules', 'playwright-core', 'index.js');
          if (fs.existsSync(candidate)) {
            return req(candidate);
          }
        }
      }
      throw new Error('playwright-core not found. Set PLAYWRIGHT_CORE_PATH or install via npx.');
    }
  }
}

function waitForPort(host, port, timeoutMs = 20000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const sock = net.createConnection({ host, port });
      sock.once('connect', () => {
        sock.destroy();
        resolve();
      });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() - start > timeoutMs) {
          reject(new Error(`Timed out waiting for ${host}:${port}`));
        } else {
          setTimeout(attempt, 200);
        }
      });
    };
    attempt();
  });
}

async function assertPortClosed(host, port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    sock.setTimeout(300);
    sock.once('connect', () => {
      sock.destroy();
      reject(new Error(`Port ${host}:${port} is already open — stop it before running Suite 1.`));
    });
    sock.once('timeout', () => {
      sock.destroy();
      resolve();
    });
    sock.once('error', () => {
      sock.destroy();
      resolve();
    });
  });
}

async function waitForHealth(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/api/health`);
      if (res.ok) {
        const body = await res.json();
        if (body.status === 'healthy') return;
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Backend at ${url}/api/health did not become healthy in time`);
}

function killTree(child) {
  if (!child || child.killed) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    } else {
      child.kill('SIGTERM');
    }
  } catch {
    // ignore
  }
}

async function main() {
  const { chromium } = await loadPlaywright();
  const chromePath = findChromeExecutable();
  console.log(`Using browser: ${chromePath || 'Playwright bundled Chromium'}`);

  await assertPortClosed('127.0.0.1', API_PORT);

  const viteLogs = [];
  const viteProc = spawn(
    process.platform === 'win32' ? 'cmd.exe' : 'npx',
    process.platform === 'win32'
      ? ['/c', 'npx', 'vite', '--port', String(VITE_PORT), '--strictPort']
      : ['vite', '--port', String(VITE_PORT), '--strictPort'],
    {
      cwd: frontendDir,
      env: { ...process.env, VITE_DEV_PROXY_TARGET: API_URL },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  viteProc.stdout.on('data', (chunk) => viteLogs.push(chunk.toString()));
  viteProc.stderr.on('data', (chunk) => viteLogs.push(chunk.toString()));

  let backendProc = null;
  let browser = null;
  const tmpDbPath = path.join(os.tmpdir(), `drishti-e2e-${process.pid}-${crypto.randomBytes(4).toString('hex')}.db`);

  try {
    await waitForPort('127.0.0.1', VITE_PORT, 20000);
    browser = await chromium.launch({
      ...(chromePath ? { executablePath: chromePath } : {}),
      headless: true,
      args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
    });

    // =========================================================================
    // SUITE 1: Offline / DEMO MODE & Proxy Hygiene (Port 8000 Closed)
    // =========================================================================
    {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: VITE_URL });
      const page = await context.newPage();

      const pageErrors = [];
      const consoleErrors = [];
      const badResponses = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text());
      });
      page.on('response', (res) => {
        if (res.status() >= 500) badResponses.push(`${res.status()} ${res.url()}`);
      });

      await page.goto(VITE_URL, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(1800);

      await runCheck('Suite 1', 'DEMO MODE badge with zero page/console/500 errors', async () => {
        const modeText = (await page.locator('[data-mode-pill]').textContent()) || '';
        assert.ok(modeText.includes('DEMO MODE'), `Expected DEMO MODE, got: ${modeText}`);
        assert.equal(pageErrors.length, 0, `pageerrors: ${pageErrors.join('; ')}`);
        assert.equal(badResponses.length, 0, `5xx responses: ${badResponses.join('; ')}`);
        const filteredConsole = consoleErrors.filter((e) => !/fonts\.g|draftly\.space/i.test(e));
        assert.equal(filteredConsole.length, 0, `console.error: ${filteredConsole.join('; ')}`);
        return modeText.trim();
      });

      await runCheck('Suite 1', 'Vite terminal has zero proxy ECONNREFUSED/AggregateError spam', async () => {
        const combined = viteLogs.join('');
        assert.ok(!combined.includes('http proxy error'), 'Found "[vite] http proxy error" in Vite logs');
        assert.ok(!combined.includes('AggregateError'), 'Found AggregateError in Vite logs');
        assert.ok(!combined.includes('ECONNREFUSED'), 'Found ECONNREFUSED in Vite logs');
      });

      await runCheck('Suite 1', 'Hero event counter ticks and Pillar 03 cycles static log rows', async () => {
        const c1 = (await page.locator('[data-live]').textContent()) || '0';
        await page.locator('#reasons').scrollIntoViewIfNeeded();
        await page.waitForTimeout(2600);
        const logCount = await page.locator('[data-log] li').count();
        assert.ok(logCount >= 1, `Expected Pillar 03 log rows >= 1, got ${logCount}`);
        const c2 = (await page.locator('[data-live]').textContent()) || '0';
        assert.ok(Number(c2.replace(/,/g, '')) >= Number(c1.replace(/,/g, '')), 'Counter should remain valid/monotone');
        return `counter ${c1} -> ${c2}, logRows=${logCount}`;
      });

      await runCheck('Suite 1', 'Deploy modal persona presets, custom switch, runnable Compose cmd (0 failed net)', async () => {
        const failedReq = [];
        const onFail = (req) => {
          if (req.url().includes('/api/')) failedReq.push(req.url());
        };
        page.on('requestfailed', onFail);

        await page.locator('header [data-open-modal="deploy"]').click();
        await page.waitForSelector('[data-persona-card="legacy-staging-server"]');

        await page.locator('[data-persona-card="corporate-file-drop"]').click();
        assert.equal(await page.locator('input[name="svc"][value="ftp-honeypot"]').isChecked(), true);
        assert.equal(await page.locator('input[name="svc"][value="web-honeypot"]').isChecked(), true);
        assert.equal(await page.locator('input[name="svc"][value="ssh-honeypot"]').isChecked(), false);

        await page.locator('[data-persona-card="full-decoy-stack"]').click();
        for (const svc of ['ssh-honeypot', 'ftp-honeypot', 'web-honeypot', 'db-honeypot']) {
          assert.equal(await page.locator(`input[name="svc"][value="${svc}"]`).isChecked(), true);
        }

        // Toggle off one checkbox -> switches automatically to custom
        await page.locator('input[name="svc"][value="ftp-honeypot"]').uncheck();
        assert.equal(
          await page.locator('[data-persona-card="custom"]').getAttribute('aria-checked'),
          'true',
          'Unchecking a service off a preset must switch to custom',
        );

        // Switch back to full-decoy-stack so all 6 Compose service names appear in output
        await page.locator('[data-persona-card="full-decoy-stack"]').click();
        await page.locator('[data-deploy-submit]').click();
        await page.waitForSelector('[data-deploy-result]:not([hidden]) .m-cmd');
        const cmdText = (await page.locator('[data-deploy-result] .m-cmd').textContent()) || '';
        for (const svc of [
          'central-backend',
          'collector-daemon',
          'ssh-honeypot',
          'ftp-honeypot',
          'web-honeypot',
          'db-honeypot',
        ]) {
          assert.ok(cmdText.includes(svc), `Missing Compose service name: ${svc}`);
        }
        assert.equal(failedReq.length, 0, `Unexpected failed API calls: ${failedReq.join(', ')}`);
        await page.keyboard.press('Escape');
        page.off('requestfailed', onFail);
      });

      await runCheck('Suite 1', 'Docs modal keyboard tablist (ArrowRight/Left/Home/End) & Copy buttons', async () => {
        await page.locator('[data-open-modal="docs"]').first().click();
        const t0 = page.locator('#docs-tab-core');
        await t0.focus();
        assert.equal(await t0.getAttribute('aria-selected'), 'true');

        await page.keyboard.press('ArrowRight');
        assert.equal(await page.locator('#docs-tab-incidents').getAttribute('aria-selected'), 'true');
        assert.equal(await page.locator('#docs-panel-incidents').isVisible(), true);

        await page.keyboard.press('End');
        assert.equal(await page.locator('#docs-tab-containment').getAttribute('aria-selected'), 'true');
        assert.equal(await page.locator('#docs-panel-containment').isVisible(), true);

        await page.keyboard.press('ArrowLeft');
        assert.equal(await page.locator('#docs-tab-rl').getAttribute('aria-selected'), 'true');

        await page.keyboard.press('Home');
        assert.equal(await page.locator('#docs-tab-core').getAttribute('aria-selected'), 'true');

        await page.locator('[data-copy-env]').click();
        await page.waitForFunction(
          () => document.querySelector('[data-copy-env]')?.textContent?.trim() === 'Copied!',
          null,
          { timeout: 3000 },
        );

        await page.locator('[data-copy-edl]').click();
        await page.waitForFunction(
          () => document.querySelector('[data-copy-edl]')?.textContent?.trim() === 'Copied!',
          null,
          { timeout: 3000 },
        );

        await page.keyboard.press('Escape');
      });

      await context.close();
    }

    // =========================================================================
    // SUITE 2: Live Backend Integration (Real FastAPI :8000 + Real Browser)
    // =========================================================================
    const tempVenvPy =
      process.platform === 'win32'
        ? path.join(os.tmpdir(), 'drishti-e2e-venv', 'Scripts', 'python.exe')
        : path.join(os.tmpdir(), 'drishti-e2e-venv', 'bin', 'python');
    const pythonBin = process.env.PYTHON_BIN || (fs.existsSync(tempVenvPy) ? tempVenvPy : 'python');
    const sqliteUrl = `sqlite:///${tmpDbPath.replace(/\\/g, '/')}`;
    backendProc = spawn(
      pythonBin,
      ['-m', 'uvicorn', 'backend.app.main:app', '--host', '127.0.0.1', '--port', String(API_PORT)],
      {
        cwd: repoRoot,
        env: {
          ...process.env,
          DATABASE_URL: sqliteUrl,
          BACKEND_API_KEY: EPHEMERAL_KEY,
          DEFAULT_TENANT_ID: TENANT_ID,
          FRONTEND_ORIGINS: `http://localhost:${VITE_PORT},http://127.0.0.1:${VITE_PORT}`,
          DISABLE_SQLALCHEMY_CEXT: '1',
          PYTHONUNBUFFERED: '1',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    const backendLogs = [];
    backendProc.stdout.on('data', (c) => backendLogs.push(c.toString()));
    backendProc.stderr.on('data', (c) => backendLogs.push(c.toString()));

    try {
      await waitForHealth(API_URL, 60000);
    } catch (err) {
      console.error('---BACKEND_LOGS---\n' + backendLogs.join('').slice(-3000));
      throw err;
    }

    {
      const context = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        acceptDownloads: true,
      });
      await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: VITE_URL });
      const page = await context.newPage();

      const wsUrls = [];
      const wsErrors = [];
      const pageErrors = [];
      page.on('pageerror', (e) => pageErrors.push(e.message));
      page.on('websocket', (ws) => {
        wsUrls.push(ws.url());
        ws.on('socketerror', (err) => wsErrors.push(String(err)));
      });

      await page.goto(VITE_URL, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(1000);

      await runCheck('Suite 2', 'Auth failure (401) shows inline error, clears sessionStorage key, keeps focus & DEMO MODE', async () => {
        await page.locator('header [data-open-modal="signin"]').click();
        await page.locator('#signin-tenant').fill(TENANT_ID);
        await page.locator('#signin-api-key').fill(WRONG_KEY);
        await page.locator('[data-signin-submit]').click();

        await page.waitForFunction(() => {
          const el = document.querySelector('[data-signin-err]');
          return el && el.textContent && el.textContent.trim().length > 0;
        }, null, { timeout: 6000 });

        const errMsg = (await page.locator('[data-signin-err]').textContent()) || '';
        const storedKey = await page.evaluate(() => window.sessionStorage.getItem('drishti_api_key'));
        const focusedId = await page.evaluate(() => document.activeElement?.id || '');
        const modeText = (await page.locator('[data-mode-pill]').textContent()) || '';

        assert.equal(storedKey, null, 'Rejected API key must be cleared from sessionStorage');
        assert.equal(focusedId, 'signin-api-key', 'Focus must remain on #signin-api-key');
        assert.ok(modeText.includes('DEMO MODE'), `Expected DEMO MODE after 401, got ${modeText}`);
        return `err="${errMsg.trim()}"`;
      });

      await runCheck('Suite 2', 'Live connect (200) switches badge to LIVE, hydrates stats & opens WS', async () => {
        await page.locator('#signin-tenant').fill(TENANT_ID);
        await page.locator('#signin-api-key').fill(EPHEMERAL_KEY);
        await page.locator('[data-signin-submit]').click();
        await page.waitForSelector('[data-signin-result]:not([hidden]) .m-success', { timeout: 8000 });

        const modeText = (await page.locator('[data-mode-pill]').textContent()) || '';
        assert.ok(/LIVE\s*·\s*(localhost|127\.0\.0\.1):8000/i.test(modeText), `Unexpected mode badge: ${modeText}`);
        await page.waitForTimeout(600);
        assert.ok(
          wsUrls.some((u) => u.includes(`/ws/events?tenant_id=${TENANT_ID}`)),
          `Expected WS /ws/events?tenant_id=${TENANT_ID}, saw: ${wsUrls.join(', ')}`,
        );
        assert.equal(wsErrors.length, 0, `WS errors: ${wsErrors.join('; ')}`);
        await page.locator('[data-modal-done]').click();
        return modeText.trim();
      });

      await runCheck('Suite 2', 'Live WS streaming updates Pillar 03 (<=5 rows), increments counter & redacts secrets/IP', async () => {
        await page.locator('#reasons').scrollIntoViewIfNeeded();
        const beforeText = (await page.locator('[data-live]').textContent()) || '0';
        const beforeCount = Number(beforeText.replace(/,/g, ''));

        const ingestPayload = [
          {
            event_id: `evt-e2e-${Date.now()}-1`,
            tenant_id: TENANT_ID,
            source_ip: '203.0.113.50',
            source_service: 'ssh',
            asset_id: 'ssh-e2e-01',
            event_type: 'canary_triggered',
            username: 'secret_user_should_hide',
            severity: 'critical',
            status: 'attempt',
            timestamp: new Date().toISOString(),
            metadata: { password: SYNTHETIC_CRED, path: '/home/admin/.env' },
          },
          {
            event_id: `evt-e2e-${Date.now()}-2`,
            tenant_id: TENANT_ID,
            source_ip: '203.0.113.50',
            source_service: 'web',
            asset_id: 'web-e2e-01',
            event_type: 'bearer_token_attempt',
            severity: 'high',
            status: 'attempt',
            timestamp: new Date().toISOString(),
            metadata: { authorization: SYNTHETIC_CRED },
          },
        ];

        const ingestRes = await fetch(`${API_URL}/api/v1/events/ingest`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-API-Key': EPHEMERAL_KEY,
            'X-Tenant-ID': TENANT_ID,
          },
          body: JSON.stringify(ingestPayload),
        });
        assert.equal(ingestRes.status, 201, `Ingest HTTP ${ingestRes.status}`);

        await page.waitForFunction(() => {
          const text = document.querySelector('[data-log]')?.textContent || '';
          return text.includes('203.0.113.x') || text.includes('[redacted]');
        }, null, { timeout: 6000 });

        await page.waitForTimeout(300);
        const rowsCount = await page.locator('[data-log] li').count();
        const logText = (await page.locator('[data-log]').textContent()) || '';
        const bodyText = await page.evaluate(() => document.body.innerText);
        const afterText = (await page.locator('[data-live]').textContent()) || '0';
        const afterCount = Number(afterText.replace(/,/g, ''));

        assert.ok(rowsCount <= 5, `Pillar 03 must cap at <= 5 rows, got ${rowsCount}`);
        assert.ok(afterCount > beforeCount, `Counter should increment (${beforeCount} -> ${afterCount})`);
        assert.ok(logText.includes('203.0.113.x'), `Expected masked IP 203.0.113.x in log: ${logText}`);
        assert.ok(!bodyText.includes('secret_user_should_hide'), 'Leaked username in DOM');
        assert.ok(!bodyText.includes(SYNTHETIC_CRED), 'Leaked synthetic credential in DOM');
        return `counter ${beforeCount} -> ${afterCount}, rows=${rowsCount}`;
      });

      await runCheck('Suite 2', 'Docs modal loads live EDL snippets (4 vendors, tenant + placeholder, 0 secrets)', async () => {
        await page.locator('[data-open-modal="docs"]').first().click();
        await page.waitForSelector('[data-load-snippets]');
        await page.locator('[data-load-snippets]').click();
        await page.waitForSelector('[data-live-snippets]:not([hidden]) [data-snippet-select]', { timeout: 8000 });

        const options = await page.locator('[data-snippet-select] option').evaluateAll((els) =>
          els.map((e) => e.value),
        );
        for (const k of ['palo_alto_edl', 'cloudflare_ip_list', 'aws_waf_ip_set', 'nginx_deny_sync']) {
          assert.ok(options.includes(k), `Missing snippet option: ${k}`);
        }
        const snippetCode = (await page.locator('[data-snippet-code]').textContent()) || '';
        assert.ok(snippetCode.includes('<DRISHTI_FEED_TOKEN>'), 'Expected <DRISHTI_FEED_TOKEN> placeholder');
        assert.ok(!snippetCode.includes(EPHEMERAL_KEY), 'API key leaked in snippet');
        const heading = (await page.locator('[data-live-snippets] .m-success-title').textContent()) || '';
        assert.ok(heading.includes(TENANT_ID), `Expected tenant ${TENANT_ID} in snippet heading`);
        await page.keyboard.press('Escape');
      });

      await runCheck('Suite 2', 'Deploy modal live bundle masks token, reveals once, downloads real YAML & wipes on Escape', async () => {
        await page.locator('header [data-open-modal="deploy"]').click();
        await page.waitForSelector('[data-persona-card="legacy-staging-server"]');
        await page.locator('[data-persona-card="legacy-staging-server"]').click();
        await page.locator('#deploy-env').fill('local-docker');
        await page.locator('[data-deploy-submit]').click();
        await page.waitForSelector('[data-deploy-result]:not([hidden]) [data-token-value]', { timeout: 10000 });

        // Intercept real download BEFORE asserting raw token is absent from DOM
        const downloadPromise = page.waitForEvent('download');
        await page.locator('[data-download-compose]').click();
        const download = await downloadPromise;
        const dlPath = await download.path();
        assert.ok(dlPath, 'Download path must exist');
        const yamlContent = fs.readFileSync(dlPath, 'utf8');
        const tokenMatch = /DRISHTI_INGEST_TOKEN=([^\s#"']+)/.exec(yamlContent);
        assert.ok(tokenMatch && tokenMatch[1].length > 10, 'Downloaded YAML missing unmasked DRISHTI_INGEST_TOKEN');
        const mintedToken = tokenMatch[1];

        assert.ok(yamlContent.includes('ssh-honeypot'), 'YAML missing ssh-honeypot');
        assert.ok(yamlContent.includes('db-honeypot'), 'YAML missing db-honeypot');

        // Default DOM must mask the minted token
        const bodyBeforeReveal = await page.evaluate(() => document.body.innerText);
        assert.ok(!bodyBeforeReveal.includes(mintedToken), 'Raw minted ingest token MUST NOT appear in DOM before Reveal once');
        assert.ok(bodyBeforeReveal.includes('drishti_ing_••••••••'), 'Expected masked token placeholder');

        // Reveal once shows raw token
        await page.locator('[data-toggle-token]').click();
        const revealedVal = (await page.locator('[data-token-value]').textContent()) || '';
        assert.equal(revealedVal, mintedToken, 'Reveal once must display minted token');

        // Escape wipes DOM & storage never stores it
        await page.keyboard.press('Escape');
        const bodyAfterClose = await page.evaluate(() => document.body.innerText);
        assert.ok(!bodyAfterClose.includes(mintedToken), 'Minted token must be wiped from DOM on Escape');
        const storageDump = await page.evaluate(() => ({
          local: JSON.stringify(window.localStorage),
          session: JSON.stringify(window.sessionStorage),
        }));
        assert.ok(!storageDump.local.includes(mintedToken), 'Minted token must never touch localStorage');
        assert.ok(!storageDump.session.includes(mintedToken), 'Minted token must never touch sessionStorage');
        return `downloaded ${download.suggestedFilename()}`;
      });

      await runCheck('Suite 2', 'Disconnect clears sessionStorage and returns cleanly to DEMO MODE', async () => {
        await page.locator('header [data-open-modal="signin"]').click();
        await page.locator('[data-signin-disconnect]').click();
        await page.waitForTimeout(200);
        const modeText = (await page.locator('[data-mode-pill]').textContent()) || '';
        const sessionMeta = await page.evaluate(() => ({
          key: window.sessionStorage.getItem('drishti_api_key'),
          tenant: window.sessionStorage.getItem('drishti_tenant_id'),
        }));
        assert.ok(modeText.includes('DEMO MODE'), `Expected DEMO MODE after disconnect, got ${modeText}`);
        assert.equal(sessionMeta.key, null);
        assert.equal(sessionMeta.tenant, null);
        assert.equal(pageErrors.length, 0, `pageerrors: ${pageErrors.join('; ')}`);
        await page.keyboard.press('Escape');
      });

      // =========================================================================
      // SUITE 3: Modal Focus Restoration, Race Safety & Quickstart Sync
      // =========================================================================
      await runCheck('Suite 3', 'Focus restores to original header Sign in trigger across Sign in -> Deploy -> Docs -> Escape', async () => {
        const trigger = page.locator('header [data-open-modal="signin"]');
        await trigger.focus();
        await trigger.click();
        await page.locator('[data-switch-modal="deploy"]').click();
        await page.locator('[data-switch-modal="docs"]').click();
        await page.keyboard.press('Escape');
        const returned = await page.evaluate(() => {
          const el = document.activeElement;
          return {
            tag: el?.tagName,
            modal: el?.getAttribute('data-open-modal'),
            inHeader: Boolean(el?.closest('header')),
          };
        });
        assert.equal(returned.modal, 'signin', `Expected focus on signin trigger, got ${JSON.stringify(returned)}`);
        assert.equal(returned.inHeader, true);
      });

      await runCheck('Suite 3', 'Quickstart email syncs hero & quickstart code cards and omits --alert-email', async () => {
        await page.locator('#alert-email').scrollIntoViewIfNeeded();
        await page.locator('#alert-email').fill('soc@example.com');
        await page.locator('[data-code="send"] .tabs button', { hasText: 'cURL' }).click();
        const sendCurl = (await page.locator('[data-code="send"] pre').textContent()) || '';
        await page.locator('[data-code="send"] .tabs button', { hasText: 'Docker' }).click();
        const sendDocker = (await page.locator('[data-code="send"] pre').textContent()) || '';
        await page.locator('[data-code="hero"] .tabs button', { hasText: 'Docker' }).click();
        const heroDocker = (await page.locator('[data-code="hero"] pre').textContent()) || '';

        assert.ok(sendCurl.includes('soc@example.com'), 'Quickstart cURL snippet did not sync email');
        assert.ok(sendDocker.includes('soc@example.com'), 'Quickstart Docker snippet did not sync email');
        assert.ok(heroDocker.includes('soc@example.com'), 'Hero Docker snippet did not sync email');
        assert.ok(!sendDocker.includes('--alert-email'), 'Docker snippet must omit --alert-email');
      });

      await runCheck('Suite 3', 'Quickstart form validates invalid email and displays/dismisses 4-stage toast', async () => {
        await page.locator('#alert-email').fill('not-an-email');
        await page.locator('[data-send-submit]').click();
        const errText = (await page.locator('[data-err]').textContent()) || '';
        assert.ok(errText.length > 0, 'Expected validation error for invalid email');
        const focusedId = await page.evaluate(() => document.activeElement?.id || '');
        assert.equal(focusedId, 'alert-email');

        await page.locator('#alert-email').fill('soc@example.com');
        await page.locator('[data-send-submit]').click();
        await page.waitForSelector('[data-toast].in', { timeout: 3000 });
        const stepCount = await page.locator('[data-toast] .toast-steps li').count();
        assert.equal(stepCount, 4, `Expected 4 toast stages, got ${stepCount}`);
        await page.locator('[data-toast] .toast-x').click();
        await page.waitForTimeout(100);
        const hidden = await page.locator('[data-toast]').getAttribute('aria-hidden');
        assert.equal(hidden, 'true');
      });

      await context.close();
    }

    // =========================================================================
    // SUITE 4: Responsive Layout (1440x900 & 375x812) & Reduced Motion
    // =========================================================================
    for (const vp of [
      { width: 1440, height: 900, label: '1440x900' },
      { width: 375, height: 812, label: '375x812' },
    ]) {
      const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
      const page = await context.newPage();
      await page.goto(VITE_URL, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(600);

      await runCheck('Suite 4', `Zero horizontal overflow at ${vp.label} (landing + Docs/Deploy/Sign in)`, async () => {
        const checkOverflow = async (label) => {
          const metrics = await page.evaluate(() => ({
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
          }));
          assert.ok(
            metrics.scrollWidth <= metrics.innerWidth,
            `${label} overflow at ${vp.label}: ${metrics.scrollWidth} > ${metrics.innerWidth}`,
          );
        };

        await checkOverflow('landing');

        // Docs (all 4 tabs)
        await page.locator('[data-open-modal="docs"]').first().click();
        for (const tabId of ['core', 'incidents', 'rl', 'containment']) {
          await page.locator(`#docs-tab-${tabId}`).click();
          await checkOverflow(`docs-${tabId}`);
        }

        // Deploy (preset + generated state)
        await page.locator('[data-switch-modal="deploy"]').click();
        await checkOverflow('deploy-form');
        await page.locator('[data-deploy-submit]').click();
        await page.waitForSelector('[data-deploy-result]:not([hidden])');
        await checkOverflow('deploy-result');

        // Sign in
        await page.keyboard.press('Escape');
        if (vp.width <= 720) {
          await page.locator('[data-mobile-menu-btn]').click();
          await page.locator('#mobile-nav [data-open-modal="signin"]').click();
        } else {
          await page.locator('header [data-open-modal="signin"]').click();
        }
        await checkOverflow('signin');

        if (vp.width === 375) {
          // Verify touch-target minimums (>= 44px height) inside modals
          await page.locator('[data-switch-modal="docs"]').first().click().catch(async () => {
            await page.locator('[data-switch-modal="deploy"]').click();
            await page.locator('[data-switch-modal="docs"]').click();
          });
          const smallTargets = await page.evaluate(() => {
            const sels = ['.docs-tab', '.modal-x', '.m-actions .pill'];
            const bad = [];
            for (const s of sels) {
              for (const el of document.querySelectorAll(s)) {
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                if (r.height < 43.5) bad.push(`${s}(${Math.round(r.width)}x${Math.round(r.height)})`);
              }
            }
            return bad;
          });
          assert.equal(smallTargets.length, 0, `Touch targets < 44px: ${smallTargets.join(', ')}`);
          await page.locator('[data-switch-modal="deploy"]').click();
          const smallDeploy = await page.evaluate(() => {
            const sels = ['.persona-card', '.m-check', '.m-input', '.m-select', '.m-actions .pill', '.modal-x'];
            const bad = [];
            for (const s of sels) {
              for (const el of document.querySelectorAll(s)) {
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                if (r.height < 43.5) bad.push(`${s}(${Math.round(r.width)}x${Math.round(r.height)})`);
              }
            }
            return bad;
          });
          assert.equal(smallDeploy.length, 0, `Deploy touch targets < 44px: ${smallDeploy.join(', ')}`);
        }
        await page.keyboard.press('Escape');
      });

      await context.close();
    }

    // Reduced motion check
    {
      const context = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        reducedMotion: 'reduce',
      });
      const page = await context.newPage();
      await page.goto(VITE_URL, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(500);

      await runCheck('Suite 4', 'prefers-reduced-motion: headings/sections opacity 1 & mode dot static', async () => {
        const info = await page.evaluate(() => {
          const nodes = [...document.querySelectorAll('h1, h2, .card, .stat')];
          const hidden = nodes.filter((el) => Number.parseFloat(getComputedStyle(el).opacity) < 0.99);
          const dot = document.querySelector('.mode-pill .mode-dot');
          const animDur = dot ? getComputedStyle(dot).animationDuration : '0s';
          return { hiddenCount: hidden.length, animDur };
        });
        assert.equal(info.hiddenCount, 0, `Found ${info.hiddenCount} elements with opacity < 1 under reduced motion`);
        assert.ok(info.animDur === '0s' || info.animDur === '0.001ms' || Number.parseFloat(info.animDur) <= 0.01, `Unexpected animationDuration: ${info.animDur}`);
        return `hidden=0, dotAnim=${info.animDur}`;
      });
      await context.close();
    }
  } finally {
    if (browser) await browser.close();
    killTree(backendProc);
    killTree(viteProc);
    // Give Windows processes a moment to release SQLite file handle
    await new Promise((r) => setTimeout(r, 500));
    try {
      if (fs.existsSync(tmpDbPath)) fs.unlinkSync(tmpDbPath);
      for (const suffix of ['-wal', '-shm']) {
        if (fs.existsSync(tmpDbPath + suffix)) fs.unlinkSync(tmpDbPath + suffix);
      }
    } catch {
      // ignore cleanup race
    }
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\nSummary: ${results.length - failed.length}/${results.length} passed, ${failed.length} failed.`);
  if (failed.length > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('E2E runner fatal error:', err);
  process.exit(1);
});
