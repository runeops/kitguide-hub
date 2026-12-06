// H-07c: the expiry purge (RULINGS #3; MODULE rule 12) and the scheduled tick that runs it with replay.
//
// RULINGS #3: a member's section rows stay latest-only and expire 30 days after the last successful upload or heartbeat
// (each sets expires_at = its clock reading + RETENTION_MS); they are deleted at expiry. A member is never forgotten
// whole on expiry: only their expired section rows go. Stale bands are unchanged. Every read already hides a row at
// expiry (expires_at > now, and CONSENT_GUARD); this module deletes it.
//
// What the purge deletes, per guild, in one batch (purgeCalls), each statement `expires_at <= now` (the tenant clock)
// and LIMIT PURGE_CAP:
//   * sectionExpire: expired sections of any member (system scope: the one member-owned table whose expired rows a
//     statement may delete without a member scope; ADR 0001 "System scope (H-07c)").
//   * tombstoneExpire: expired tombstones of every TOMBSTONE_KINDS kind (H-04b's freeze-refusal keys, H-04d's
//     budget_lockout, H-07b's 30-day member tombstone, …).
//   * attemptCountTrim per ATTEMPT_BUCKETS bucket and oauthStateTrim: the limiter counters of ended windows and expired
//     OAuth states (H-04c/H-04d), the same declared statements the request path trims with CLEANUP_CAP, so an idle
//     guild, which no request trims, is drained too.
// Not here: the request_nonce backlog (its purge is H-10's; Kitguide Lead ruling 2026-12-04 10:33 AM CT #3; each signed
// write still trims at most NONCE_TRIM_CAP of its signer's expired rows), and never forget_log (append-only).
//
// Request path vs scheduled path. The request path stays as it is: a write that already mutates the member D1 purges
// what it touches at once (an upload's claim deletes the member's expired row of that kind; a revoke's trigger deletes
// the group's sections; a forget deletes everything of the member), and the existing request-path trims run on every
// signed write (requestNonceTrim, NONCE_TRIM_CAP 1) and every OAuth start or pairing (attemptCountTrim at
// CLEANUP_CAP.counterRows 1, oauthStateTrim at CLEANUP_CAP.states 2), unchanged. The section and tombstone expiry
// deletes are on the scheduled path only: adding them to a request would raise the upload's rows written (ceiling 10,
// target 8) or the start budget's attack day (49,299), and the read routes and a no-op heartbeat write nothing by
// contract. Expired rows are never served in between: every read filters them out.
//
// Schedule and drain bound (wrangler.jsonc triggers.crons: SCHEDULED_CRON, one cron of the 5 Workers Free allows). Every
// SCHEDULED_TICK_MS (15 minutes, 96 ticks a day) scheduledTick runs at most SCHEDULED_STATEMENT_BUDGET statements:
//   1. the guild cursor (one statement per GUILD_PAGE guild ids), then the guilds in a rotated order: tick k starts at
//      guild k mod N, so each guild leads a tick at least once every N ticks;
//   2. the forced-purge floor (Fable round 3 re-plan, High (iii); Kitguide Lead ruling 2026-12-06, option A): on
//      alternate leading ticks (forcedPurgeTick: floor(k / N) even), the leading guild's purge batch runs first, before
//      its replay and whatever replay holds;
//   3. per guild, while the budget covers it: replayGuild (src/forget/replay.ts) with the 15-minute grace (ORPHAN_GRACE_MS)
//      from the guild's stored member cursor: its cursor, its member list and its first cycle summary; then the purge
//      batch (PURGE_STATEMENTS statements; each deletes at most PURGE_CAP rows) unless step 2 ran it; then the guild's
//      applies.
// Otherwise the purge is skipped on a guild heavy with replay (Kitguide Lead ruling 2026-12-06 5:38 AM CT, review 1
// High 1, narrowed by the floor): when the guild already has a stored member cursor (a deferred replay), or when its
// first chunk holds work that needs the apply reserve (a due full-member forget or a due orphan; a completed group cycle
// does not count) and the budget cannot cover the purge plus one apply-and-verify (APPLY_RESERVE). The rest waits for
// the next tick; every step is idempotent. A guild with nothing to replay costs PURGE_STATEMENTS + GUILD_READS
// statements, so the 3 guilds of the G1 budget are all visited every tick.
// The bound: every guild is purged at least once every 2N ticks (two consecutive leading ticks, one of them forced),
// whatever its replay holds: 90 minutes at N = 3, within 24 hours for N up to 48. On a forced tick the leader has 33
// statements left after its reads: a restored completed full-member forget (no heal, 32 with its verification) still
// fits, but an orphan's apply with its heal (APPLY_RESERVE, 33, plus the cursor write) is one short, so it waits for the
// next leading tick, which does not force the purge and keeps the reserve (a first-chunk apply within 2N ticks; one in a
// later chunk first needs a tick to reach it, so within 3N). An expired row is
// therefore deleted within 2N ticks of its expiry while its table's backlog in that guild is under PURGE_CAP (within one
// tick while the guild has no reserve work pending); a larger backlog drains PURGE_CAP rows per purge: 48,000 rows per
// table per guild per day when every tick purges it, and never fewer than 96 / (2N) purges a day (16 at N = 3, 8,000
// rows) whatever replay holds. Each deleted row is one row written, the same rows its expiry would cost at any other
// time.
import { ATTEMPT_BUCKETS } from "../db/columns.ts";
import type { Call, Tenant } from "../db/tenant.ts";
import { fixedClock } from "../time.ts";
import { addReplay, CURSOR_WRITE, emptyReplay, GUILD_PAGE, GUILD_READS, ORPHAN_GRACE_MS, replayGuild, StatementBudget, type ReplayDeps, type ReplayResult } from "./replay.ts";

/** The Worker's cron (wrangler.jsonc triggers.crons): every 15 minutes. */
export const SCHEDULED_CRON = "*/15 * * * *";
/** One tick's period, matching SCHEDULED_CRON (the rotation's tick index is now / SCHEDULED_TICK_MS). */
export const SCHEDULED_TICK_MS = 15 * 60 * 1000;
/** Statements (both D1s) one tick may run: under the 50 D1 queries Workers Free allows per invocation. */
export const SCHEDULED_STATEMENT_BUDGET = 45;
/** Rows each purge statement deletes per guild visit, at most (MAX_LIMIT is 1000). */
export const PURGE_CAP = 500;

/** Pure: the purge batch of one guild (see the top of this file). */
export function purgeCalls(): Call[] {
  return [
    ["sectionExpire", { limit: PURGE_CAP }],
    ["tombstoneExpire", { limit: PURGE_CAP }],
    ...ATTEMPT_BUCKETS.map((bucket): Call => ["attemptCountTrim", { bucket, limit: PURGE_CAP }]),
    ["oauthStateTrim", { limit: PURGE_CAP }],
  ];
}
export const PURGE_STATEMENTS = purgeCalls().length;

/** Pure: tick `tick` (now / SCHEDULED_TICK_MS) of `guilds` guilds forces its leading guild's purge first (floor(tick / N) even). */
export const forcedPurgeTick = (tick: number, guilds: number): boolean => guilds > 0 && Math.floor(tick / guilds) % 2 === 0;

/** Rows one purge batch deleted (counts only). */
export interface PurgeResult {
  sections: number;
  tombstones: number;
  attemptCounters: number;
  oauthStates: number;
}

export const emptyPurge = (): PurgeResult => ({ sections: 0, tombstones: 0, attemptCounters: 0, oauthStates: 0 });

/** Delete one guild's expired rows at `now`, at most PURGE_CAP per statement: one batch, guild-scoped. */
export async function purgeGuild(tenant: Tenant, guildId: string, now: number): Promise<PurgeResult> {
  const calls = purgeCalls();
  const r = await tenant.withClock(fixedClock(now)).batch({ guildId }, calls);
  const changes = (i: number) => r[i]?.changes ?? 0;
  return {
    sections: changes(0),
    tombstones: changes(1),
    attemptCounters: ATTEMPT_BUCKETS.reduce((n, _b, i) => n + changes(2 + i), 0),
    oauthStates: changes(calls.length - 1),
  };
}

/** What one tick did (counts only). */
export interface TickResult {
  /** Guilds in the member D1. */
  readonly guilds: number;
  /** Guilds replayed (as far as the budget went), and purged unless skipped. */
  readonly visited: number;
  readonly purged: PurgeResult;
  /** Visited guilds whose purge was skipped this tick (heavy with replay, or no budget left for it). */
  readonly purgeSkipped: number;
  /** The leading guild's purge was forced first this tick (the floor). */
  readonly forced: boolean;
  /** Statements run this tick (both D1s: the guild cursor, every purge and replay). */
  readonly statements: number;
  readonly replay: ReplayResult;
  /** The budget ran out before every guild was done; the next tick carries on. */
  readonly deferred: boolean;
}

/** Every guild id, a page at a time. */
async function allGuilds(tenant: Tenant, budget: StatementBudget): Promise<string[]> {
  const out: string[] = [];
  for (let after: string | null = null; ; ) {
    const page: string[] = await tenant.guildPage(after, GUILD_PAGE);
    budget.spend(1);
    out.push(...page);
    if (page.length < GUILD_PAGE) return out;
    after = page.at(-1) ?? null;
  }
}

/**
 * One scheduled tick at `now` (the Worker passes its clock's reading; tests pass a fixed one): on a forced tick the
 * leading guild's purge first; then per guild in the rotated order, replay from the guild's member cursor with the
 * 15-minute grace, and the purge unless it already ran or the guild is heavy with replay, within
 * SCHEDULED_STATEMENT_BUDGET (or `budget`).
 */
export async function scheduledTick(deps: ReplayDeps, now: number, budget: StatementBudget = new StatementBudget(SCHEDULED_STATEMENT_BUDGET)): Promise<TickResult> {
  const before = budget.left;
  const guilds = await allGuilds(deps.tenant, budget);
  const tick = Math.floor(now / SCHEDULED_TICK_MS);
  const start = guilds.length ? tick % guilds.length : 0;
  const force = forcedPurgeTick(tick, guilds.length);
  const order = [...guilds.slice(start), ...guilds.slice(0, start)];
  const purged = emptyPurge();
  const replay = emptyReplay();
  let visited = 0;
  let purgeSkipped = 0;
  let deferred = false;
  let forced = false;
  for (const [i, guildId] of order.entries()) {
    if (!budget.fits(GUILD_READS + CURSOR_WRITE)) {
      deferred = true;
      break;
    }
    let ran = false;
    const purge = {
      statements: PURGE_STATEMENTS,
      run: async () => {
        const p = await purgeGuild(deps.tenant, guildId, now);
        purged.sections += p.sections;
        purged.tombstones += p.tombstones;
        purged.attemptCounters += p.attemptCounters;
        purged.oauthStates += p.oauthStates;
        ran = true;
      },
    };
    // The floor: the leader's purge first on a forced tick, ignoring heavy (it still keeps the guild's reads free).
    const first = i === 0 && force && budget.fits(PURGE_STATEMENTS + GUILD_READS + CURSOR_WRITE);
    if (first) {
      await purge.run();
      budget.spend(PURGE_STATEMENTS);
      forced = true;
    }
    const r = await replayGuild(deps, guildId, now, { graceMs: ORPHAN_GRACE_MS, budget, verify: true, resume: true, ...(first ? {} : { purge }) });
    visited++;
    if (!ran) purgeSkipped++;
    addReplay(replay, r);
    if (r.deferred) {
      deferred = true;
      break;
    }
  }
  return { guilds: guilds.length, visited, purged, purgeSkipped, forced, statements: before - budget.left, replay, deferred };
}
