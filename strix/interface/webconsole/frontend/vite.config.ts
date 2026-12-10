import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

// The build lands in ../static, which is what the Python server serves. The
// bundle is committed so `strix web` works from a wheel with no node toolchain.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: fileURLToPath(new URL("../static", import.meta.url)),
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    target: "es2022",
  },
  server: {
    host: "0.0.0.0",
    proxy: {
      // `npm run dev` proxies the API to a running `strix web` server so the UI
      // can be developed against the real engine.
      "/api": "http://127.0.0.1:3000",
      "/events": "http://127.0.0.1:3000",
    },
  },
});
