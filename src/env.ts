// Worker environment (H-04a; H-04c adds the Discord OAuth names). Bindings are declared in wrangler.jsonc (D1
// `members` and `forget_log` only; check-bindings). Secrets are NOT declared there: Nathan sets each with
// `wrangler secret put <NAME>`. docs/secrets.md lists every secret name, its purpose, format and who sets it;
// test/unit/secrets.test.ts fails if this type's secret keys and that list differ. Secret values are never
// logged, echoed, or put in an error or response.
import type { D1Database } from "./db/d1.ts";

export interface Bindings {
  readonly members?: D1Database;
  readonly forget_log?: D1Database;
}

export interface Secrets {
  /** AES-256-GCM data key for *_enc columns: base64 of 32 bytes. */
  readonly HUB_DATA_KEY?: string;
  /** HMAC-SHA-256 lookup key for *_hmac and *_hash keyed hashes: base64 of 32 bytes, not the data key. */
  readonly HUB_LOOKUP_KEY?: string;
  /** The Discord application's OAuth2 client id (src/auth/discord.ts discordConfig). */
  readonly DISCORD_CLIENT_ID?: string;
  /** The Discord application's OAuth2 client secret; read only by HttpDiscordIdP's code exchange. */
  readonly DISCORD_CLIENT_SECRET?: string;
  /** The registered redirect: https://<hub host>/v1/oauth/callback. */
  readonly DISCORD_REDIRECT_URI?: string;
}

export type Env = Bindings & Secrets;
