import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import tseslint from "typescript-eslint";

export default defineConfig(
  { ignores: ["node_modules/", "coverage/", ".wrangler/"] },
  js.configs.recommended,
  tseslint.configs.strict,
  // Names are checked by tsc (checkJs covers scripts/*.mjs).
  { rules: { "no-undef": "off" } },
  {
    files: ["src/**", "discord/**"],
    rules: {
      "no-console": "error",
      "no-restricted-globals": ["error", { name: "fetch", message: "No outbound network from routes; inject a client." }],
      "no-restricted-properties": ["error", { object: "Date", property: "now", message: "Inject a clock (src/time.ts)." }],
    },
  },
  // H-04a: the Worker's one real clock (src/runtime.ts systemClock) is the only Date.now in src/ and discord/.
  { files: ["src/runtime.ts"], rules: { "no-restricted-properties": "off" } },
);
