import { defineConfig, mergeConfig } from "vitest/config";
import base from "./vitest.config.ts";

// Box-gate run only (`npm run test:gate`). Caps workers so parallel lanes sharing the box do not flood it with
// miniflare/workerd processes. The timeouts come from the base config.
export default mergeConfig(
  base,
  defineConfig({
    test: { maxWorkers: 2 },
  }),
);
