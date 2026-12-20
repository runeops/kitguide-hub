// What a /v1 route is given (H-04b; H-04c adds the Discord IdP): the member tenant layer and the clock it runs
// on, the at-rest keys, and the Discord IdP. src/index.ts builds the Worker's (hubDeps: the members binding, the
// one real clock, the secrets, HttpDiscordIdP); tests build theirs with the same factory (local D1, a fixed clock,
// throwaway keys, a fake IdP). H-07a adds the forget_log binding, passed through when present. H-12 adds the /kit
// binding (kitBinding), present only when both of its secrets are well-formed.
import type { BnetIdP } from "../auth/bnet.ts";
import type { DiscordIdP } from "../auth/discord.ts";
import type { Limits } from "../auth/rate-limit.ts";
import type { HubKeys } from "../crypto/at-rest.ts";
import type { D1Database } from "../db/d1.ts";
import type { Tenant } from "../db/tenant.ts";
import type { Clock } from "../time.ts";

export interface HubDeps {
  readonly tenant: Tenant;
  /** The clock the tenant layer runs on (one clock per request). */
  readonly clock: Clock;
  readonly keys: HubKeys;
  /**
   * The Discord IdP, built on first use from the validated Discord secrets. Throws ConfigError (503) when they
   * are missing or malformed; routes call it before any read or write.
   */
  readonly idp: () => DiscordIdP;
  /** hub-v-bnet-adapter: the Battle.net IdP, built on first use from the validated BNET_* secrets (ConfigError, 503, when missing). */
  readonly bnet: () => BnetIdP;
  /**
   * The attempt limiter's limits (H-04e1). The Worker's are always LIMITS (src/index.ts workerHubDeps passes the
   * constant; nothing in a request, env var or binding is read for it). Only the test harness passes smaller ones.
   */
  readonly limits: Limits;
  /**
   * H-07a: the forget_log D1 (src/forget/log.ts appendForgetEvent is its only writer), when the binding is present.
   * Not every route needs it, so hubDeps does not require it; a route that appends (POST /v1/consent/revoke; H-07b
   * POST /v1/me/forget and POST /v1/admin/members/remove) throws
   * ConfigError (503 hub_not_configured) before any read or write when it is missing.
   */
  readonly forgetLog?: D1Database;
  /**
   * H-08b: the raw HUB_UPLOAD_FREEZE env value, exactly as the Worker's env holds it (undefined when the var is not
   * set), never defaulted or rewritten. Only POST /v1/upload reads it, through src/killswitch/freeze.ts uploadsFrozen:
   * anything but the exact "off" is frozen (503 upload_frozen). hubDeps never throws for it, so a missing or invalid
   * value freezes uploads and nothing else. Read-only: no route, write or signed action changes it.
   */
  readonly uploadFreeze: unknown;
  /**
   * H-12: the deployment's one /kit binding (discord/kit/kit.ts): the Discord guild /kit answers in and the hub guild
   * it reads. Built by hubDeps from the KIT_HUB_GUILD_ID and KIT_DISCORD_GUILD_ID secrets only when both are
   * well-formed; otherwise absent, and /kit answers its one not-available reply. hubDeps never throws for it.
   */
  readonly kitBinding?: KitBinding;
}

/** H-12: one Discord guild bound to one hub guild for this deployment (two Worker secrets; multi-guild is later). */
export interface KitBinding {
  /** The hub guild id: 32 lowercase hex. */
  readonly hubGuildId: string;
  /** The Discord guild (snowflake): 17 to 20 digits, no leading zero. */
  readonly discordGuildId: string;
}

export type HubRoute = (request: Request, hub: HubDeps) => Promise<Response>;
