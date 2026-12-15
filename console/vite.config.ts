import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The console is served by zt-controller under a strict CSP: no inline
// scripts or styles, so everything is emitted as files.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    proxy: { "/api": { target: "https://127.0.0.1:9443", secure: false } },
  },
});
