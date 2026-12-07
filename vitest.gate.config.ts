import { defineConfig, mergeConfig } from "vitest/config";
import base from "./vitest.config.ts";

// Box-gate run only (`npm run test:gate`). Plain `npm test` and CI keep
// vitest.config.ts unchanged. Caps workers so parallel lanes sharing the box
// do not flood it with miniflare/workerd processes, and gives contended tests
// and D1-opening hooks more headroom. Per-test timeouts still win.
export default mergeConfig(
  base,
  defineConfig({
    test: { maxWorkers: 2, testTimeout: 30000, hookTimeout: 60000 },
  }),
);
