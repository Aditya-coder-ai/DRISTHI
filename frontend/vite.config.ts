import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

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

async function isLocalBackendReachable(): Promise<boolean> {
  if (!isLoopbackTarget) return true;
  const host = parsedTarget.hostname.replace(/^\[|\]$/g, '');
  if (await probeTcp(host === 'localhost' ? '127.0.0.1' : host, targetPort)) {
    return true;
  }
  if (host === 'localhost') {
    return probeTcp('::1', targetPort);
  }
  return false;
}

/**
 * Dev-only middleware returning clean JSON instead of triggering Vite's
 * AggregateError [ECONNREFUSED] proxy error handler when a loopback backend
 * port is closed (so DEMO MODE boots with zero terminal or console noise).
 */
function quietOfflineProxyPlugin(): Plugin {
  return {
    name: 'drishti-quiet-offline-proxy',
    apply: 'serve',
    configureServer(server) {
      if (!isLoopbackTarget) return;

      server.middlewares.use(async (req, res, next) => {
        const urlPath = (req.url || '').split('?')[0];
        if (urlPath !== '/api' && !urlPath.startsWith('/api/')) {
          next();
          return;
        }
        if (await isLocalBackendReachable()) {
          next();
          return;
        }
        if (urlPath === '/api/health') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          res.end(JSON.stringify({ status: 'offline', database: 'disconnected', mode: 'demo' }));
          return;
        }
        res.statusCode = 503;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.end(JSON.stringify({ error: 'backend_offline', mode: 'demo' }));
      });
    },
  };
}

/**
 * Dev-only middleware rewriting /dashboard and /dashboard/ to /dashboard.html
 * so direct route navigation works identically to static multi-page hosting.
 */
function dashboardRewritePlugin(): Plugin {
  return {
    name: 'drishti-dashboard-rewrite',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        const rawUrl = req.url || '';
        const qIdx = rawUrl.indexOf('?');
        const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
        const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
        if (pathname === '/dashboard' || pathname === '/dashboard/') {
          req.url = `/dashboard.html${search}`;
        }
        next();
      });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [dashboardRewritePlugin(), quietOfflineProxyPlugin()],
  define: {
    __DRISHTI_PROXY_HOST__: JSON.stringify(proxyHost),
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
