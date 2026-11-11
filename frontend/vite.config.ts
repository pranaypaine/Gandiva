import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The SPA is served by the Rust `gandiva serve` binary from `dist/`. During
// local UI development (`npm run dev`), proxy the API + SSE + export routes to
// a running dashboard on :8080 so the app behaves identically.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist" },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/campaigns": "http://127.0.0.1:8080",
    },
  },
});
