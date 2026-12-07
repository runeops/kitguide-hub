import { defineConfig } from "vitest/config";

// CI (`npm test`) and the box gate share these timeouts; per-test timeouts in test files still win.
// teardownTimeout bounds vitest's own forced exit after close; scripts/run-vitest.mjs bounds the whole run.
export default defineConfig({
  test: { include: ["test/**/*.test.ts"], testTimeout: 30000, hookTimeout: 60000, teardownTimeout: 20000 },
});
