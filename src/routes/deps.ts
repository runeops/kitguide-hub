// What a /v1 route is given (H-04b; H-04c adds the Discord IdP): the member tenant layer and the clock it runs
// on, the at-rest keys, and the Discord IdP. src/index.ts builds the Worker's (hubDeps: the members binding, the
// one real clock, the secrets, HttpDiscordIdP); tests build theirs with the same factory (local D1, a fixed clock,
// throwaway keys, a fake IdP).
import type { DiscordIdP } from "../auth/discord.ts";
import type { Limits } from "../auth/rate-limit.ts";
import type { HubKeys } from "../crypto/at-rest.ts";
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
  /**
   * The attempt limiter's limits (H-04e1). The Worker's are always LIMITS (src/index.ts workerHubDeps passes the
   * constant; nothing in a request, env var or binding is read for it). Only the test harness passes smaller ones.
   */
  readonly limits: Limits;
}

export type HubRoute = (request: Request, hub: HubDeps) => Promise<Response>;
