// Fail-closed attempt limits (H-04c; the R1 race fix of 904d129, reshaped for W1; H-04d: per-client first, counter
// rows; fixup 2: a UTC-day budget, capped cleanup, the lockout audit). Buckets: "invite" (failed invite codes) and
// "oauth" (every OAuth start, login and enroll); "oauth_day" holds the oauth bucket's day-budget counters.
//
// Counters, not rows per attempt (H-04d fixup 0). Each (guild, bucket) has fixed 15-minute windows aligned to the
// clock (:00, :15, :30, :45 UTC), each named by its end. In a window a client (an IPv4 address or an IPv6 /64, H-04e)
// has one counter row, keyed by a keyed hash of it (no raw address or prefix is stored), and the guild has one, keyed by 32 zero bytes (member
// migration 0005's attempt_counter). A reservation adds 1 to both; the table's named CHECKs refuse a counter past its
// limit. So a reservation and a refusal cost O(1) rows however full the window is: H-04d's first limiter counted live
// per-attempt rows, and at the new guild caps an admission read ~1,500 rows and a refusal ~500 (ADR 0002, "H-04d").
//
// Reserve before acting, atomically, per-client first. reserveAttempts runs ONE D1 batch (one transaction; D1 has
// one writer, so concurrent batches never interleave): [attemptCount for every client counter (each bucket's window,
// then its day budget), attemptCount for every guild counter (same order), then attemptCountTrim per counter bucket].
// If a client counter would pass its limit the batch aborts (kg_limit_client) before any guild counter is touched; if
// a guild counter would, it aborts (kg_limit_guild) and the client's +1s roll back with it. So an attempt over a limit
// is never counted, not even for the length of a batch: a client flooding past its own limit cannot fill the guild's
// count that other clients are measured against. A refusal is 429 with Retry-After: the seconds left in the window
// (1-900), or, when a day budget is full, the seconds until 00:00 UTC. Any other database error propagates (500), so
// a broken counter refuses.
//
// Day budget (fixup 2; Kitguide Lead ruling 2026-12-03 4:37 PM CT #1). The oauth bucket also counts per UTC day: 20
// starts per client and 1,000 per guild. Its counters are attempt_counter rows like the window's, under the bucket
// "oauth_day", with expires_at the next 00:00 UTC (the table allows a row up to one day). They bound the D1 rows an
// unauthenticated flood can make a guild write in a day (ADR 0002, "H-04d fixup 2"). After a refusal one read
// (attemptCountGet) tells whether a day budget refused it; if the guild's did, auditLockout writes one
// start_budget_exhausted audit row per guild and UTC day (guild and time only), as its own batch.
//
// Cleanup cap (fixup 2, ruling #2): every trim ends in LIMIT, so a batch deletes at most CLEANUP_CAP.counterRows
// expired counters per bucket it touches and an OAuth start's state batch at most CLEANUP_CAP.states expired states.
// Each admission can create at most one client counter per bucket (plus the guild's, once per window or day) and
// deletes up to one ended counter per bucket (oldest window first) and two ended states, so a backlog drains over
// later admissions instead of in one request. The cap is 1, not 2, so that 3 guilds' worst start-budget day stays
// within half of the D1 Free daily writes (ADR 0002, "H-04d fixup 2").
//
// Fixed windows: a client can use its limit at the end of one window and again at the start of the next, so the
// worst case across a boundary is twice a limit in a moment (per client and per guild); the day budget bounds the
// day. The trims follow the counts, so a refused attempt aborts before them; each admission deletes up to the cap of
// the bucket's ended counters (each row is deleted once: amortized O(1) per admission; ADR 0002 "H-04d").
//
// The guild-wide caps are a backstop about 10x the expected peak for a 24-member guild (Kitguide Lead ruling
// 2026-12-03 2:20 PM CT #2; reasoning and row cost in docs/adr/0002-signed-writes.md, "H-04d"). The per-client
// limits are the real limits.
//
// This reservation is the named W1 exception (docs/adr/0002-signed-writes.md): its own batch before the route's
// one state batch. "invite" is a failed-attempts bucket: the route gives its slot back (releaseCalls) inside that
// state batch, so only a start that wrote its state gives the slot back; a failure, an abort or an error keeps the
// count. "oauth" reservations (window and day) are always kept. H-04e's "pair" is a failed-attempts window like
// "invite" (a paired device gives the slot back in the pair batch) plus a UTC-day budget "pair_day" that is kept.
//
// Which limits (H-04e1): every function here takes the Limits it counts against. The routes pass HubDeps.limits,
// which the Worker's factory (src/index.ts workerHubDeps) always sets to LIMITS below; no env var, binding, header,
// body or global can change it. Only the test harness (openHub in the test helpers) builds HubDeps with smaller
// limits, so the flood tests reach a cap in tens of requests, not thousands.
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { clientKeyInput } from "./client-addr.ts";
import type { ATTEMPT_BUCKETS, AUDIT_ACTIONS } from "../db/columns.ts";
import type { Call, QueryResult, Tenant } from "../db/tenant.ts";
import { HttpError } from "../http.ts";
import type { Clock } from "../time.ts";

/** Every attempt_counter bucket: the window buckets and the day budgets' buckets. */
export type CounterBucket = (typeof ATTEMPT_BUCKETS)[number];
/** A bucket a route reserves in (a key of LIMITS). A day budget's counters live under its own `*_day` bucket. */
export type Bucket = Exclude<CounterBucket, `${string}_day`>;

/** A per-client limit and a guild-wide cap. */
export interface Budget {
  readonly perClient: number;
  readonly perGuild: number;
}

/**
 * A UTC-day budget on top of a bucket's window limits (fixup 2). Counted in `bucket`, in fixed days ending at
 * 00:00 UTC. When the guild's budget refuses an attempt, `lockoutAudit` is written, once per guild and day.
 */
export interface DayBudget extends Budget {
  readonly bucket: CounterBucket;
  readonly lockoutAudit: (typeof AUDIT_ACTIONS)[number];
}

export interface Limit extends Budget {
  /** The fixed window's length; windows are aligned to multiples of it (epoch ms). */
  readonly windowMs: number;
  /** Optional UTC-day budget (oauth now; H-04e's pair may take one). */
  readonly day?: DayBudget;
}

const WINDOW_MS = 15 * 60 * 1000;
/** One UTC day. Epoch ms multiples of it are 00:00 UTC (no leap seconds in Unix time). */
export const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Expected peak per guild in one 15-minute window (24 members; ADR 0002 "H-04d"): enrollment night, every member
 * starting once and retrying once (48 OAuth starts, rounded to 50), and one mistyped invite code each (24, rounded
 * to 25). The guild-wide caps are 10x those peaks. A client's own limit is unchanged from H-04c.
 */
export const EXPECTED_PEAK: Readonly<Record<Bucket, number>> = { invite: 25, oauth: 50, pair: 25 };

/** Every bucket's limits. Production: LIMITS (the only value src/ ever passes). */
export type Limits = Readonly<Record<Bucket, Limit>>;

export const LIMITS: Limits = {
  /** Failed invite codes (unknown, malformed, used, expired, revoked or another guild's). */
  invite: { perClient: 5, perGuild: 10 * EXPECTED_PEAK.invite, windowMs: WINDOW_MS },
  /**
   * Every OAuth start (each writes at most one oauth_state row). Day budget (Kitguide Lead ruling 2026-12-03 4:37 PM
   * CT #1): 20 starts per client and 1,000 per guild per UTC day, login and enroll together.
   */
  oauth: {
    perClient: 10,
    perGuild: 10 * EXPECTED_PEAK.oauth,
    windowMs: WINDOW_MS,
    day: { bucket: "oauth_day", perClient: 20, perGuild: 1000, lockoutAudit: "start_budget_exhausted" },
  },
  /**
   * H-04e device pairing (POST /v1/devices/pair). Window: failed pairings (a success gives its slot back in its own
   * batch, like an invite). A 24-member guild's busiest window is enrollment night: every member pairs once and
   * mistypes once (24 failures, rounded to the peak 25); the guild backstop is 10x that, 250, and a client gets 5
   * failures, as for invite codes. A code is 60 random bits valid 10 minutes, so the limit is about load, not guessing.
   * Day budget (every pair attempt, kept, like oauth_day): 20 per client and 75 per guild per UTC day (Kitguide Lead
   * rulings 2026-12-03 9:35 PM CT, then 9:59 PM CT: was 500, then 250). A member needs one pair per new PC; 75 is ~3
   * per member of a 24-member guild. Every day cap is priced at its most expensive measured path, with no reachability
   * exclusions: 3 guilds x (1,000 starts x 15 + 75 pairs x 19 + 2 lockout audits) stays within 50% of the D1 Free
   * writes (ADR 0002 "H-04e"; docs/budget-rows.json attack_day.every_day_cap_at_worst_path).
   */
  pair: {
    perClient: 5,
    perGuild: 10 * EXPECTED_PEAK.pair,
    windowMs: WINDOW_MS,
    day: { bucket: "pair_day", perClient: 20, perGuild: 75, lockoutAudit: "pair_budget_exhausted" },
  },
};

/**
 * Cleanup cap (fixup 2; Kitguide Lead ruling 2026-12-03 4:37 PM CT #2): the most expired rows one batch deletes.
 * A reservation batch deletes at most `counterRows` per counter bucket it touches (login: oauth, oauth_day = 4;
 * enroll: oauth, oauth_day, invite = 6); an OAuth start's state batch at most `states` expired states.
 */
export const CLEANUP_CAP = { counterRows: 1, states: 2 } as const;

/** The guild's own counter key (attempt_counter's CHECK requires exactly this for scope 'guild'). */
const GUILD_KEY = new Uint8Array(32);

/** An admitted attempt: the bucket, the window it was counted in (by its end) and the client's key. */
export interface Reservation {
  readonly bucket: Bucket;
  readonly windowEnd: number;
  readonly key: Uint8Array;
}

/** One counter pair a reservation counts in: a bucket's window or its day budget. */
export interface Counter extends Budget {
  readonly bucket: CounterBucket;
  readonly expiresAt: number;
  /** Set for a day budget's counter. */
  readonly day?: DayBudget;
}

/**
 * Keyed hash (HUB_LOOKUP_KEY, domain "client") of the client's group (H-04e; src/auth/client-addr.ts): an IPv4
 * address as itself (the key H-04c/H-04d used), an IPv6 address by its /64, an IPv4-mapped IPv6 address as that
 * IPv4 address. Cloudflare's CF-Connecting-IP is the only source. Without a well-formed one (missing or malformed),
 * every such client shares the key of "unknown" (UNKNOWN_CLIENT), which only limits them sooner. Never the raw
 * address or prefix: only the hash is stored.
 */
export function clientKey(keys: HubKeys, request: Request): Promise<Uint8Array> {
  return lookupHash(keys, "client", clientKeyInput(request.headers.get("CF-Connecting-IP")));
}

/** Pure: the end of the fixed window holding `now` (windows are aligned to multiples of windowMs). */
export function windowEnd(now: number, windowMs: number): number {
  return Math.floor(now / windowMs) * windowMs + windowMs;
}

/** Pure: the next 00:00 UTC after `now` (the end of its UTC day). */
export const dayEnd = (now: number): number => windowEnd(now, DAY_MS);

/** The limiter's refusal tokens: attempt_counter's named CHECK constraints (member migration 0005). */
const LIMIT_TOKEN = /\bkg_limit_(client|guild)\b/;

const errorText = (e: unknown): string => (e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "");

/** Pure: true when `e` is the limiter refusing an attempt (→ 429); anything else stays an error (→ 500). */
export function isLimitAbort(e: unknown): boolean {
  return LIMIT_TOKEN.test(errorText(e));
}

/** Pure: which scope's counter refused (the CHECK's name), or null when `e` is not a limiter refusal. */
export function limitScope(e: unknown): "client" | "guild" | null {
  const m = LIMIT_TOKEN.exec(errorText(e));
  return m?.[1] === "client" || m?.[1] === "guild" ? m[1] : null;
}

/** Pure: the counters a reservation in `buckets` at `now` counts in: per bucket its window, then its day budget. */
export function countersFor(now: number, buckets: readonly Bucket[], limits: Limits): Counter[] {
  return buckets.flatMap((bucket): Counter[] => {
    const { perClient, perGuild, windowMs, day } = limits[bucket];
    const window: Counter = { bucket, expiresAt: windowEnd(now, windowMs), perClient, perGuild };
    return day ? [window, { bucket: day.bucket, expiresAt: dayEnd(now), perClient: day.perClient, perGuild: day.perGuild, day }] : [window];
  });
}

/**
 * Pure: the reservation batch for `buckets` at clock reading `now`: every client count (per bucket, its window then
 * its day budget), then every guild count in the same order (per-client first), then one capped trim per counter
 * bucket (after every count, so a refusal aborts before them).
 */
export function reservationCalls(now: number, buckets: readonly Bucket[], key: Uint8Array, limits: Limits): Call[] {
  const counters = countersFor(now, buckets, limits);
  const count = (scope: "client" | "guild") =>
    counters.map((c): Call => ["attemptCount", {
      bucket: c.bucket, expires_at: c.expiresAt, created_at: now, n: 1,
      scope, key_hash: scope === "client" ? key : GUILD_KEY, n_limit: scope === "client" ? c.perClient : c.perGuild,
    }]);
  const trims = counters.map((c): Call => ["attemptCountTrim", { bucket: c.bucket, limit: CLEANUP_CAP.counterRows }]);
  return [...count("client"), ...count("guild"), ...trims];
}

/** The statements that give `r` back (a route puts them in its one state batch): the client's and the guild's -1. */
export function releaseCalls(r: Reservation): Call[] {
  const at = { bucket: r.bucket, expires_at: r.windowEnd };
  return [
    ["attemptUncount", { ...at, scope: "client", key_hash: r.key }],
    ["attemptUncount", { ...at, scope: "guild", key_hash: GUILD_KEY }],
  ];
}

/** Pure: Retry-After in whole seconds until `end` (at least 1). */
const retryAfter = (end: number, now: number): string => String(Math.max(1, Math.ceil((end - now) / 1000)));

/**
 * Reserve one attempt in each of `buckets` for this client, atomically and all-or-nothing (see the header). Throws
 * 429 rate_limited with Retry-After if any count would pass its client's limit or the guild's backstop (the seconds
 * left in the window), or a full day budget (the seconds until 00:00 UTC; a full guild budget is audited once a
 * day); any other database error propagates. `limits`: the route's HubDeps.limits (LIMITS in the Worker).
 */
export async function reserveAttempts(tenant: Tenant, clock: Clock, guildId: string, buckets: readonly Bucket[], key: Uint8Array, limits: Limits): Promise<Reservation[]> {
  // One clock reading names the window and the day and stamps the counts. The batch's own `now` (the trims) is read
  // when it is sent; if a window ends in between, this attempt is counted in the ended window only (and a trim may
  // delete it), so it is not counted against the new one: at most one extra per request in flight across a boundary.
  const now = clock.now();
  const counters = countersFor(now, buckets, limits);
  const mine = buckets.map((bucket): Reservation => ({ bucket, windowEnd: windowEnd(now, limits[bucket].windowMs), key }));
  let results: QueryResult[];
  try {
    results = await tenant.batch({ guildId }, reservationCalls(now, buckets, key, limits));
  } catch (e) {
    const scope = limitScope(e);
    if (scope === null) throw e;
    const full = await fullDayBudget(tenant, guildId, counters, scope, key);
    if (full) {
      if (scope === "guild" && full.day) await auditLockout(tenant, clock, guildId, full.day, full.expiresAt);
      throw new HttpError(429, "rate_limited", { "Retry-After": retryAfter(full.expiresAt, now) });
    }
    const windows = counters.filter((c) => !c.day).map((c) => c.expiresAt);
    throw new HttpError(429, "rate_limited", { "Retry-After": retryAfter(Math.max(...windows), now) });
  }
  if (results.slice(0, 2 * counters.length).some((r) => r.changes !== 1)) throw new Error("rate limit: attempt not counted");
  return mine;
}

/**
 * After a refusal by `scope`'s counters: the first day-budget counter of that scope that is full, or null (then a
 * window limit refused). One primary-key read per day budget (one for oauth). It only chooses Retry-After and the
 * audit; the CHECKs already refused, and nothing was counted.
 */
async function fullDayBudget(tenant: Tenant, guildId: string, counters: readonly Counter[], scope: "client" | "guild", key: Uint8Array): Promise<Counter | null> {
  for (const c of counters) {
    if (!c.day) continue;
    const row = (await tenant.query({ guildId }, "attemptCountGet", { bucket: c.bucket, expires_at: c.expiresAt, scope, key_hash: scope === "client" ? key : GUILD_KEY })).rows[0];
    const n = row?.["n"];
    if (typeof n === "number" && n >= (scope === "client" ? c.perClient : c.perGuild)) return c;
  }
  return null;
}

/** A tombstone key for (day budget bucket, UTC day): a plain digest of the two, no client or member data. */
async function lockoutKey(bucket: CounterBucket, end: number): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`budget_lockout:${bucket}:${String(end)}`)));
}

const LOCKOUT_SEEN = /\bUNIQUE constraint failed: tombstone\.guild_id, tombstone\.kind, tombstone\.key_hash\b/;

/**
 * Audit that the guild's day budget refused a start (ruling #3), so an officer can see the lockout: its own batch
 * after the aborted reservation, [tombstoneAdd budget_lockout keyed by (bucket, day), auditInsert lockoutAudit with
 * no actor and no subject]. The tombstone's primary key makes it once per guild, budget and UTC day: every later
 * refusal that day fails the insert and writes nothing. No client address, key, hash or body is written. The
 * tombstone outlives its day by one day (H-07's trim takes it).
 */
async function auditLockout(tenant: Tenant, clock: Clock, guildId: string, day: DayBudget, end: number): Promise<void> {
  try {
    await tenant.batch({ guildId }, [
      ["tombstoneAdd", { kind: "budget_lockout", key_hash: await lockoutKey(day.bucket, end), expires_at: end + DAY_MS }],
      ["auditInsert", { at: clock.now(), actor_member_id: null, action: day.lockoutAudit, subject_member_id: null }],
    ]);
  } catch (e) {
    if (!LOCKOUT_SEEN.test(errorText(e))) throw e;
  }
}
