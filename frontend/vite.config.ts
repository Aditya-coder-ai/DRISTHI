import { defineConfig } from 'vite';

const proxyTarget = process.env.VITE_DEV_PROXY_TARGET || 'http://localhost:8000';
let proxyHost = 'localhost:8000';
try {
  proxyHost = new URL(proxyTarget).host;
} catch {
  proxyHost = 'localhost:8000';
}

export default defineConfig({
  base: './',
  define: {
    __DRISHTI_PROXY_HOST__: JSON.stringify(proxyHost),
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    assetsInlineLimit: 4096,
    sourcemap: false,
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
      },
    },
  },
});
