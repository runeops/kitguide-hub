// Worker environment (H-04a; H-04c adds the Discord OAuth names; H-12 the interactions public key and the /kit binding). Bindings are declared in wrangler.jsonc (D1
// `members` and `forget_log` only; check-bindings). Secrets are NOT declared there: the owner sets each with
// `wrangler secret put <NAME>`. docs/secrets.md lists every secret name, its purpose, format and who sets it;
// test/unit/secrets.test.ts fails if this type's secret keys and that list differ. Secret values are never
// logged, echoed, or put in an error or response.
// H-08b: plain env vars (Vars) are a third group, neither a binding nor a secret. They stay off `Env` on purpose:
// test/unit/secrets.test.ts treats every non-binding key of `Env` as a secret that docs/secrets.md must list, and a var
// is not one. The Worker's runtime env object carries vars as well, so hubDeps reads `WorkerEnv` (Env & Vars).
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
  /**
   * H-12: the Discord application's Ed25519 public key, 64 hex chars; verifies every interaction
   * (discord/verify.ts). Missing or malformed: /discord/interactions answers 503 hub_not_configured.
   */
  readonly DISCORD_PUBLIC_KEY?: string;
  /** H-12: the hub guild /kit reads (32 lowercase hex); one pair with KIT_DISCORD_GUILD_ID. */
  readonly KIT_HUB_GUILD_ID?: string;
  /** H-12: the one Discord guild /kit answers in (17 to 20 digits); one pair with KIT_HUB_GUILD_ID. */
  readonly KIT_DISCORD_GUILD_ID?: string;
  /** hub-v-bnet-adapter: the Battle.net OAuth client id (src/auth/bnet.ts bnetConfig). */
  readonly BNET_CLIENT_ID?: string;
  /** hub-v-bnet-adapter: the Battle.net OAuth client secret; sent only by HttpBnetIdP's code exchange. */
  readonly BNET_CLIENT_SECRET?: string;
  /** hub-v-bnet-adapter: the registered redirect, https://<hub host>/v1/verify/bnet/callback. */
  readonly BNET_REDIRECT_URI?: string;
}

export type Env = Bindings & Secrets;

export interface Vars {
  /**
   * H-08b: the hub-wide unsigned upload freeze (src/killswitch/freeze.ts; docs/MODULE.md). Exactly "on" or "off",
   * set and cleared by the operator at deploy; not declared in wrangler.jsonc and not a secret. Missing or any other
   * value fails closed: uploads are frozen. Only the exact "off" allows uploads. Never defaulted in src.
   */
  readonly HUB_UPLOAD_FREEZE?: string;
}

/** What the Worker's runtime env object holds: the bindings, the secrets and the plain vars. */
export type WorkerEnv = Env & Vars;
