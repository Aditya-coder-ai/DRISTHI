import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { prerenderLandingPlugin } from './scripts/prerenderLanding.mjs';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

const proxyTarget = process.env.VITE_DEV_PROXY_TARGET || 'http://127.0.0.1:8000';
const parsedTarget = (() => {
  try {
    return new URL(proxyTarget);
  } catch {
    return new URL('http://127.0.0.1:8000');
  }
})();

const proxyHost = parsedTarget.host;
const isLoopbackTarget =
  parsedTarget.hostname === '127.0.0.1' ||
  parsedTarget.hostname === 'localhost' ||
  parsedTarget.hostname === '::1' ||
  parsedTarget.hostname === '[::1]';
const targetPort = parsedTarget.port
  ? Number.parseInt(parsedTarget.port, 10)
  : parsedTarget.protocol === 'https:'
    ? 443
    : 80;

function probeTcp(host: string, port: number, timeoutMs = 180): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

const NEGATIVE_CACHE_TTL_MS = 2500;
let offlineUntil = 0;

async function isLocalBackendReachable(bypassNegativeCache = false): Promise<boolean> {
  if (!isLoopbackTarget) return true;
  if (!bypassNegativeCache && Date.now() < offlineUntil) {
    return false;
  }
  const host = parsedTarget.hostname.replace(/^\[|\]$/g, '');
  let reachable = await probeTcp(host === 'localhost' ? '127.0.0.1' : host, targetPort);
  if (!reachable && host === 'localhost') {
    reachable = await probeTcp('::1', targetPort);
  }
  offlineUntil = reachable ? 0 : Date.now() + NEGATIVE_CACHE_TTL_MS;
  return reachable;
}

function attachQuietOfflineMiddleware(
  middlewares: { use: (fn: (req: any, res: any, next: () => void) => void) => void },
) {
  if (!isLoopbackTarget) return;
  middlewares.use(async (req, res, next) => {
    const urlPath = (req.url || '').split('?')[0];
    if (urlPath !== '/api' && !urlPath.startsWith('/api/')) {
      next();
      return;
    }
    const freshHeader = req.headers?.['x-drishti-probe-fresh'];
    const bypassCache = freshHeader === '1' || freshHeader === 'true';
    if (await isLocalBackendReachable(bypassCache)) {
      next();
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    if (urlPath === '/api/health') {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          status: 'offline',
          database: 'disconnected',
          mode: 'demo',
          proxy_offline: true,
        }),
      );
      return;
    }
    res.statusCode = 503;
    res.end(JSON.stringify({ error: 'backend_offline', mode: 'demo', proxy_offline: true }));
  });
}

/**
 * Dev & preview middleware returning clean JSON instead of triggering Vite's
 * AggregateError [ECONNREFUSED] / HTTP 500 handler when a loopback backend
 * port is closed (so DEMO MODE boots with zero terminal or console noise).
 * Uses a 2.5 s negative cache so repeated probes while offline return immediately.
 */
function quietOfflineProxyPlugin(): Plugin {
  return {
    name: 'drishti-quiet-offline-proxy',
    configureServer(server) {
      attachQuietOfflineMiddleware(server.middlewares);
    },
    configurePreviewServer(server) {
      attachQuietOfflineMiddleware(server.middlewares);
    },
  };
}

/**
 * Dev & preview middleware rewriting /dashboard and /dashboard/ to /dashboard.html
 * so direct route navigation works identically to static multi-page hosting.
 */
function dashboardRewritePlugin(): Plugin {
  const rewrite = (req: any, _res: any, next: () => void) => {
    const rawUrl = req.url || '';
    const qIdx = rawUrl.indexOf('?');
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
    if (pathname === '/dashboard' || pathname === '/dashboard/') {
      req.url = `/dashboard.html${search}`;
    }
    next();
  };
  return {
    name: 'drishti-dashboard-rewrite',
    configureServer(server) {
      server.middlewares.use(rewrite);
    },
    configurePreviewServer(server) {
      server.middlewares.use(rewrite);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [prerenderLandingPlugin(), dashboardRewritePlugin(), quietOfflineProxyPlugin()],
  define: {
    __DRISHTI_PROXY_HOST__: JSON.stringify(proxyHost),
  },
  optimizeDeps: {
    include: ['lenis', 'gsap'],
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    assetsInlineLimit: 4096,
    sourcemap: false,
    rollupOptions: {
      input: {
        main: path.resolve(rootDir, 'index.html'),
        dashboard: path.resolve(rootDir, 'dashboard.html'),
      },
    },
  },
  server: {
    port: 5173,
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: proxyTarget,
        changeOrigin: true,
      },
      '/ws': {
        target: proxyTarget,
        ws: true,
        changeOrigin: true,
        async bypass() {
          return (await isLocalBackendReachable()) ? null : false;
        },
      },
    },
  },
});
