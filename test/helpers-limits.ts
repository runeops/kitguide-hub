// H-04e1: scaled-down limiter limits for the flood tests, injected through the test-only seam (openHub({ limits })
// in test/helpers-hub.ts, hubDeps' last argument, reserveAttempts' `limits`). The production LIMITS stay in
// src/auth/rate-limit.ts, pinned by test/unit/limits-pin.test.ts; the Worker always uses them (src/index.ts
// workerHubDeps). These keep every relation the flood tests rely on (checked for both by limitRelations):
//   * each guild cap is 10x its bucket's expected peak, and ten clients at their own limit leave room for that peak;
//   * a client's limit is far below the guild's cap (per-client first is visible);
//   * the invite bucket's client limit is below the oauth bucket's (an enroll's invite slot refuses first);
//   * the oauth day budget is twice the window limits (client and guild), so a client spends it in two windows;
//   * the same 15-minute window as production, so Retry-After values and window alignment are unchanged;
//   * the pair day budget: a client's above its window limit, the guild's above a client's and below the window cap.
import { LIMITS, type Bucket, type Limits } from "../src/auth/rate-limit.ts";

/** The scaled expected peak per bucket and window (production: EXPECTED_PEAK, 25 / 50). */
export const SCALED_PEAK: Readonly<Record<Bucket, number>> = { invite: 3, oauth: 6, pair: 3 };

/** Scaled limits: 2 / 30 invite, 3 / 60 oauth per 15-minute window, 6 / 120 oauth per UTC day. */
export const SCALED: Limits = {
  invite: { perClient: 2, perGuild: 10 * SCALED_PEAK.invite, windowMs: LIMITS.invite.windowMs },
  oauth: {
    perClient: 3,
    perGuild: 10 * SCALED_PEAK.oauth,
    windowMs: LIMITS.oauth.windowMs,
    day: { bucket: "oauth_day", perClient: 2 * 3, perGuild: 2 * 10 * SCALED_PEAK.oauth, lockoutAudit: "start_budget_exhausted" },
  },
  /**
   * H-04e: 2 / 30 failed pairs per window, 6 / 18 pairs per UTC day (production 5 / 250, 20 / 75). Fixup 2: the guild's
   * day budget is below its window cap, as in production, so the guild's day cap can be spent inside one window.
   */
  pair: {
    perClient: 2,
    perGuild: 10 * SCALED_PEAK.pair,
    windowMs: LIMITS.pair.windowMs,
    day: { bucket: "pair_day", perClient: 6, perGuild: 18, lockoutAudit: "pair_budget_exhausted" },
  },
};

/** The relations a set of limits must keep for the flood tests to mean what they meant at the production caps. */
export function limitRelations(limits: Limits, peak: Readonly<Record<Bucket, number>>): Record<string, boolean> {
  const day = limits.oauth.day;
  const buckets: readonly Bucket[] = ["invite", "oauth", "pair"];
  const pairDay = limits.pair.day;
  return {
    guildCapIsTenTimesPeak: buckets.every((b) => limits[b].perGuild === 10 * peak[b]),
    tenClientsLeaveRoomForThePeak: buckets.every((b) => 10 * limits[b].perClient + peak[b] <= limits[b].perGuild),
    clientBelowGuild: buckets.every((b) => limits[b].perClient > 1 && limits[b].perClient < limits[b].perGuild),
    inviteClientBelowOauthClient: limits.invite.perClient < limits.oauth.perClient,
    dayIsTwoWindows: day !== undefined && day.bucket === "oauth_day" && day.perClient === 2 * limits.oauth.perClient && day.perGuild === 2 * limits.oauth.perGuild,
    fifteenMinuteWindows: buckets.every((b) => limits[b].windowMs === 15 * 60_000),
    noDayOnInvite: limits.invite.day === undefined,
    // H-04e fixup 2: the guild's pair_day (75) may be below the failed-pair window's guild cap (250); it is held only
    // above one client's day budget (several clients are needed to spend it), and a client's day above its window.
    pairDayAboveClient: pairDay !== undefined && pairDay.bucket === "pair_day" && pairDay.perClient > limits.pair.perClient && pairDay.perGuild > pairDay.perClient,
    pairDayGuildBelowWindowGuild: pairDay !== undefined && pairDay.perGuild < limits.pair.perGuild,
  };
}
