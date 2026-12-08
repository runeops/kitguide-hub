import { defineConfig, type Plugin } from "vitest/config";

// H-09: import web/*.html and web/*.css as text, as wrangler's Text rules do (src/web.ts, src/text-modules.d.ts).
const textModules: Plugin = {
  name: "kitguide-web-text-modules",
  enforce: "pre",
  resolveId(source, importer) {
    return /(^|\/)web\/.*\.(html|css)$/.test(source) ? this.resolve(`${source}?raw`, importer, { skipSelf: true }) : null;
  },
};

// CI (`npm test`) and the box gate share these timeouts; per-test timeouts in test files still win.
// teardownTimeout bounds vitest's own forced exit after close; scripts/run-vitest.mjs bounds the whole run.
export default defineConfig({
  plugins: [textModules],
  test: { include: ["test/**/*.test.ts"], testTimeout: 30000, hookTimeout: 60000, teardownTimeout: 20000, css: { include: [/\/web\/.*\.css/] } },
});
