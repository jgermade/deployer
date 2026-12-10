import { defineConfig } from "vite-plus";
import { jq79 } from "jq79/vite";

export default defineConfig({
  plugins: [jq79({ safeEval: true })],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8787",
      "/auth/passkey": "http://127.0.0.1:8787",
      "/passkeys/register": "http://127.0.0.1:8787",
      "/healthz": "http://127.0.0.1:8787",
      "/metrics": "http://127.0.0.1:8787",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    // The server CSP has `img-src 'self'` (no `data:`), so never inline
    // assets as data URIs: emit them as files under /assets/.
    assetsInlineLimit: 0,
  },
});
