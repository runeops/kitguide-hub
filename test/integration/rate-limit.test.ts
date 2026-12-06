// H-04c attempt limiter (src/auth/rate-limit.ts; the R1 race fix of 904d129; H-04d per-client first, counter rows):
// one batch reserves, counting the client's window counter first and the guild's second (member migration 0005's
// attempt_counter and its named CHECKs); a refused reservation is an aborted batch that counted nothing and answers
// 429 with Retry-After; any database error refuses; a valid enroll start gives its invite slot back inside its state
// batch. Route-level bursts: rate-limit-race.test.ts. Rows per request: rate-limit-cost.test.ts.
// H-04e1: the parallel floods below reserve against scaled limits (test/helpers-limits.ts, passed as
// reserveAttempts' `limits`) with the same assertions; the route cases and the numbers test use the production LIMITS.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { CLEANUP_CAP, clientKey, DAY_MS, dayEnd, EXPECTED_PEAK, isLimitAbort, LIMITS, limitScope, reservationCalls, reserveAttempts, windowEnd, type Bucket, type Limits } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { HttpError } from "../../src/http.ts";
import { bytes } from "../helpers-d1.ts";
import { SCALED, SCALED_PEAK } from "../helpers-limits.ts";
import { createInvite, HOST, openHub, post, recordingD1, seedGuild, T0, type Hub } from "../helpers-hub.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
afterEach(() => {
  hub.now = T0;
});

const BUCKETS: readonly Bucket[] = ["invite", "oauth"];
const clock = { now: () => hub.now };
/**
 * Attempts counted in the guild's live window of `bucket`: the guild counter, checked against the sum of the client
 * counters (every count goes to both, in one batch, so they never disagree).
 */
const attempts = async (guildId: string, bucket: Bucket) => {
  const of = (scope: string) => hub.count("SELECT coalesce(sum(n), 0) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND scope = ? AND expires_at > ?", guildId, bucket, scope, hub.now);
  const [guild, clients] = [await of("guild"), await of("client")];
  expect(clients).toBe(guild);
  return guild;
};
const counterRows = (guildId: string) => hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ?", guildId);
const outcome = async (p: Promise<unknown>): Promise<string> =>
  p.then(
    () => "admitted",
    (e: unknown) => (e instanceof HttpError ? `${e.status} ${e.code}` : "threw"),
  );
const reserve = (guildId: string, buckets: readonly Bucket[], key: Uint8Array, limits: Limits = LIMITS) => reserveAttempts(hub.tenant, clock, guildId, buckets, key, limits);
/** The flood cases' limits and expected peak (H-04e1: scaled; every relation the cases rely on is the production one). */
const S = SCALED;
const PEAK = SCALED_PEAK;
const ip = (a: string) => ({ "CF-Connecting-IP": a });

describe("reserveAttempts", () => {
  it("the limits and window are the documented ones; each guild cap is 10x the expected peak (Lead ruling 2026-12-03 #2)", () => {
    expect(LIMITS).toEqual({
      invite: { perClient: 5, perGuild: 250, windowMs: 900_000 },
      // Day budget: Kitguide Lead ruling 2026-12-03 4:37 PM CT #1 (login and enroll starts together, per UTC day).
      oauth: { perClient: 10, perGuild: 500, windowMs: 900_000, day: { bucket: "oauth_day", perClient: 20, perGuild: 1000, lockoutAudit: "start_budget_exhausted" } },
      // H-04e: failed pairs per window, every pair per UTC day (src/auth/rate-limit.ts LIMITS.pair).
      pair: { perClient: 5, perGuild: 250, windowMs: 900_000, day: { bucket: "pair_day", perClient: 20, perGuild: 75, lockoutAudit: "pair_budget_exhausted" } },
    });
    // Ruling #2: the cleanup cap per batch (ADR 0002 "H-04d fixup 2" states why 1, not 2: the 50% write bound).
    expect(CLEANUP_CAP).toEqual({ counterRows: 1, states: 2 });
    expect(DAY_MS).toBe(86_400_000);
    expect(EXPECTED_PEAK).toEqual({ invite: 25, oauth: 50, pair: 25 });
    for (const b of BUCKETS) expect(LIMITS[b].perGuild).toBe(10 * EXPECTED_PEAK[b]);
    // The peak is a 24-member guild's enrollment night: each member starts and retries once (48 → 50) and mistypes
    // one invite code (24 → 25). ADR 0002 "H-04d" records the reasoning.
    expect(EXPECTED_PEAK.oauth).toBeGreaterThanOrEqual(2 * 24);
    expect(EXPECTED_PEAK.invite).toBeGreaterThanOrEqual(24);
  });

  it("windows are fixed and aligned to multiples of windowMs, each named by its end", () => {
    const W = LIMITS.oauth.windowMs;
    expect([windowEnd(T0, W), windowEnd(T0 + W - 1, W), windowEnd(T0 + W, W)]).toEqual([T0 + W, T0 + W, T0 + 2 * W]);
  });

  it("windows are fixed and days end at 00:00 UTC", () => {
    // T0 is 08:00 UTC; its day ends 16 hours later.
    expect(T0 % DAY_MS).toBe(8 * 3_600_000);
    expect([dayEnd(T0), dayEnd(T0 + 16 * 3_600_000 - 1), dayEnd(T0 + 16 * 3_600_000)]).toEqual([T0 + 16 * 3_600_000, T0 + 16 * 3_600_000, T0 + 40 * 3_600_000]);
    expect(dayEnd(T0) % DAY_MS).toBe(0);
  });

  it("the reservation batch: every client count (per bucket: window, then day budget), then every guild count, then one capped trim per counter bucket", () => {
    const key = bytes(32);
    const calls = reservationCalls(T0 + 5, ["oauth", "invite"], key, LIMITS);
    const field = (p: object, k: string) => (p as Record<string, unknown>)[k] ?? null;
    expect(calls.map(([name, p]) => [name, field(p, "scope"), field(p, "bucket"), field(p, "limit")])).toEqual([
      ["attemptCount", "client", "oauth", null], ["attemptCount", "client", "oauth_day", null], ["attemptCount", "client", "invite", null],
      ["attemptCount", "guild", "oauth", null], ["attemptCount", "guild", "oauth_day", null], ["attemptCount", "guild", "invite", null],
      ["attemptCountTrim", null, "oauth", 1], ["attemptCountTrim", null, "oauth_day", 1], ["attemptCountTrim", null, "invite", 1],
    ]);
    expect(calls[0]).toEqual(["attemptCount", { bucket: "oauth", expires_at: T0 + LIMITS.oauth.windowMs, created_at: T0 + 5, n: 1, scope: "client", key_hash: key, n_limit: LIMITS.oauth.perClient }]);
    expect(calls[1]).toEqual(["attemptCount", { bucket: "oauth_day", expires_at: dayEnd(T0), created_at: T0 + 5, n: 1, scope: "client", key_hash: key, n_limit: 20 }]);
    expect(calls[4]).toEqual(["attemptCount", { bucket: "oauth_day", expires_at: dayEnd(T0), created_at: T0 + 5, n: 1, scope: "guild", key_hash: new Uint8Array(32), n_limit: 1000 }]);
    expect(calls[5]).toEqual(["attemptCount", { bucket: "invite", expires_at: T0 + LIMITS.invite.windowMs, created_at: T0 + 5, n: 1, scope: "guild", key_hash: new Uint8Array(32), n_limit: LIMITS.invite.perGuild }]);
    // The invite bucket has no day budget.
    expect(reservationCalls(T0, ["invite"], key, LIMITS).map(([, p]) => field(p, "bucket"))).toEqual(["invite", "invite", "invite"]);
  });

  it.each(BUCKETS)("%s: a parallel burst from one client admits exactly perClient; the refused are not counted", async (bucket) => {
    const g = await seedGuild(hub);
    const key = bytes(32);
    const n = 4 * S[bucket].perClient;
    const got = await Promise.all(Array.from({ length: n }, () => outcome(reserve(g.guildId, [bucket], key, S))));
    expect(got.filter((x) => x === "admitted")).toHaveLength(S[bucket].perClient);
    expect(got.filter((x) => x === "429 rate_limited")).toHaveLength(n - S[bucket].perClient);
    expect(await attempts(g.guildId, bucket)).toBe(S[bucket].perClient);
  });

  it.each(BUCKETS)("%s: a parallel burst from distinct clients admits exactly perGuild", async (bucket) => {
    const g = await seedGuild(hub);
    // Over the cap by some (production: perGuild + 25; scaled: perGuild + the bucket's peak).
    const n = S[bucket].perGuild + PEAK[bucket];
    const got = await Promise.all(Array.from({ length: n }, () => outcome(reserve(g.guildId, [bucket], bytes(32), S))));
    expect(got.filter((x) => x === "admitted")).toHaveLength(S[bucket].perGuild);
    expect(got.filter((x) => x === "429 rate_limited")).toHaveLength(n - S[bucket].perGuild);
    expect(await attempts(g.guildId, bucket)).toBe(S[bucket].perGuild);
  }, 60_000);

  it.each(BUCKETS)("%s, per-client first: a client flooding past its limit is never counted, so the guild count stays at its own limit", async (bucket) => {
    const g = await seedGuild(hub);
    const flooder = bytes(32);
    // More than the guild's cap from one client (production: perGuild + 50; scaled: perGuild + the bucket's peak).
    const n = S[bucket].perGuild + PEAK[bucket];
    const got = await Promise.all(Array.from({ length: n }, () => outcome(reserve(g.guildId, [bucket], flooder, S))));
    expect(got.filter((x) => x === "admitted")).toHaveLength(S[bucket].perClient);
    expect(await attempts(g.guildId, bucket)).toBe(S[bucket].perClient);
    expect(await outcome(reserve(g.guildId, [bucket], bytes(32), S))).toBe("admitted");
  }, 60_000);

  // The backstop's room (ADR 0002 "H-04d"): ten addresses each at their own limit hold H-04c's whole oauth cap
  // (10 x 10 = 100); the guild's expected peak must still get through on top of them. H-04e1: at the scaled limits
  // and scaled peak (10 x perClient + peak <= perGuild holds for both; test/unit/limits-pin.test.ts).
  it.each(BUCKETS)("%s: ten addresses flooding to their limits leave room for the guild's expected peak", async (bucket) => {
    const g = await seedGuild(hub);
    for (let f = 0; f < 10; f++) {
      const key = bytes(32);
      for (let i = 0; i < S[bucket].perClient + 3; i++) await outcome(reserve(g.guildId, [bucket], key, S));
    }
    expect(await attempts(g.guildId, bucket)).toBe(10 * S[bucket].perClient);
    const peak = await Promise.all(Array.from({ length: PEAK[bucket] }, () => outcome(reserve(g.guildId, [bucket], bytes(32), S))));
    expect(peak.filter((x) => x === "admitted")).toHaveLength(PEAK[bucket]);
  }, 60_000);

  it("two buckets at once are all-or-nothing: a full invite bucket refuses the oauth slot too", async () => {
    const g = await seedGuild(hub);
    const key = bytes(32);
    for (let i = 0; i < LIMITS.invite.perClient; i++) await reserve(g.guildId, ["oauth", "invite"], key);
    expect(await outcome(reserve(g.guildId, ["oauth", "invite"], key))).toBe("429 rate_limited");
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([LIMITS.invite.perClient, LIMITS.invite.perClient]);
    expect(await outcome(reserve(g.guildId, ["oauth"], key))).toBe("admitted");
  });

  it("buckets and guilds are counted apart; slots reopen when the window ends, and ended windows' counters are trimmed", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const key = bytes(32);
    for (let i = 0; i < LIMITS.invite.perClient; i++) await reserve(g.guildId, ["invite"], key);
    expect(await outcome(reserve(g.guildId, ["invite"], key))).toBe("429 rate_limited");
    expect(await outcome(reserve(g.guildId, ["oauth"], key))).toBe("admitted");
    expect(await outcome(reserve(other.guildId, ["invite"], key))).toBe("admitted");
    expect(await outcome(reserve(g.guildId, ["invite"], bytes(32)))).toBe("admitted");
    hub.now = T0 + LIMITS.invite.windowMs - 1;
    expect(await outcome(reserve(g.guildId, ["invite"], key))).toBe("429 rate_limited");
    hub.now = T0 + LIMITS.invite.windowMs;
    expect(await outcome(reserve(g.guildId, ["invite"], key))).toBe("admitted");
    expect(await attempts(g.guildId, "invite")).toBe(1);
    // The other guild's window ended too (nothing counted now); its counters wait for its own next reservation.
    expect(await attempts(other.guildId, "invite")).toBe(0);
    expect(await counterRows(other.guildId)).toBe(2);
    // g's ended invite window held 3 counters (two clients and the guild); this admission deleted CLEANUP_CAP of them
    // (fixup 2) and the next two delete the rest. The oauth and oauth_day rows wait for an oauth reservation.
    const endedInvite = () => hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = 'invite' AND expires_at <= ?", g.guildId, hub.now);
    expect(await endedInvite()).toBe(3 - CLEANUP_CAP.counterRows);
    expect(await outcome(reserve(g.guildId, ["invite"], bytes(32)))).toBe("admitted");
    expect(await outcome(reserve(g.guildId, ["invite"], bytes(32)))).toBe("admitted");
    expect(await endedInvite()).toBe(0);
    expect(await counterRows(g.guildId)).toBe(4 + 2 + 2);
  });

  it("the client key is a keyed hash of CF-Connecting-IP (IPv4 address, IPv6 /64); a missing or malformed address shares one key", async () => {
    const keys = await importHubKeys(hub.secrets);
    const of = (h: Record<string, string>) => clientKey(keys, new Request(HOST, { headers: h }));
    // H-04e: IPv6 by its /64 (test/unit/client-addr.test.ts has the forms); IPv4 keys unchanged.
    expect(await of(ip("2001:DB8::1"))).toEqual(await lookupHash(keys, "client", "v6/2001:0db8:0000:0000"));
    expect(await of(ip("2001:db8::2"))).toEqual(await of(ip("2001:DB8::1")));
    expect(await of(ip("198.51.100.1"))).toEqual(await lookupHash(keys, "client", "198.51.100.1"));
    expect(await of(ip("198.51.100.1"))).not.toEqual(await of(ip("198.51.100.2")));
    expect(await of({})).toEqual(await of(ip("not an address")));
    expect(await of({})).toEqual(await lookupHash(keys, "client", "unknown"));
  });
});

describe("through the routes", () => {
  it(`${LIMITS.invite.perClient} failed invites → 429 with Retry-After for the window, even for a valid invite; other clients unaffected; reopens after the window`, async () => {
    const g = await seedGuild(hub);
    const good = (await createInvite(hub, g)).code;
    const send = (code: string, from = "198.51.100.7") => hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, ip(from)));
    for (let i = 0; i < LIMITS.invite.perClient; i++) expect((await send("A".repeat(22))).status).toBe(403);
    const limited = await send(good);
    expect([limited.status, limited.headers.get("Retry-After"), await limited.json()]).toEqual([429, "900", { ok: false, error: "rate_limited" }]);
    expect(limited.headers.get("Cache-Control")).toBe("no-store");
    expect((await send(good, "198.51.100.8")).status).toBe(200);
    hub.now = T0 + LIMITS.invite.windowMs;
    expect((await send(good)).status).toBe(200);
  });

  it("valid enroll starts give their invite slot back; failures keep theirs", async () => {
    const g = await seedGuild(hub);
    const good = (await createInvite(hub, g)).code;
    const send = (code: string) => hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, ip("198.51.100.30")));
    for (let i = 0; i < LIMITS.invite.perClient - 1; i++) expect((await send("F".repeat(22))).status).toBe(403);
    for (let i = 0; i < 3; i++) expect((await send(good)).status).toBe(200);
    expect(await attempts(g.guildId, "invite")).toBe(LIMITS.invite.perClient - 1);
    // The release never takes a counter below 0 (a stale release, e.g. after its window was trimmed, changes nothing).
    expect(await hub.count("SELECT count(*) AS n FROM attempt_counter WHERE n < 0")).toBe(0);
    expect((await send("F".repeat(22))).status).toBe(403);
    expect((await send(good)).status).toBe(429);
  });

  it(`${LIMITS.oauth.perClient} OAuth starts → 429 (bounds oauth_state writes); enroll starts count too`, async () => {
    const g = await seedGuild(hub);
    const go = () => hub.call(post("/v1/login/start", { guild_id: g.guildId }, ip("198.51.100.10")));
    expect((await hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: (await createInvite(hub, g)).code }, ip("198.51.100.10")))).status).toBe(200);
    for (let i = 1; i < LIMITS.oauth.perClient; i++) expect((await go()).status).toBe(200);
    const res = await go();
    expect([res.status, res.headers.get("Retry-After")]).toEqual([429, "900"]);
    expect(await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId)).toBe(LIMITS.oauth.perClient);
  });
});

/** A members D1 whose batches containing a statement matching `fail` reject (as D1 does when the database errors). */
const failing = (fail: RegExp) => recordingD1(hub.d1.members, (sqls) => (sqls.some((s) => fail.test(s)) ? Promise.reject(new Error("test: D1 unavailable")) : undefined));

describe("a database error refuses (fail closed)", () => {
  it.each<[string, RegExp]>([
    ["the reservation's count", /^INSERT INTO attempt_counter /],
    ["the reservation's trim", /^DELETE FROM attempt_counter WHERE guild_id = \? AND bucket = \? AND expires_at/],
  ])("%s failing: a valid enroll start and a login start get 500 and nothing is started", async (_what, fail) => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    const calls = hub.idp.authorizeCalls.length;
    const { db } = failing(fail);
    for (const req of [post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }), post("/v1/login/start", { guild_id: g.guildId })]) {
      const res = await hub.call(req, db);
      expect([res.status, await res.text()]).toEqual([500, '{"ok":false,"error":"internal_error"}']);
    }
    expect(hub.idp.authorizeCalls.length).toBe(calls);
    expect(await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await counterRows(g.guildId)).toBe(0);
  });

  it("the state batch failing after a valid invite: 500, no state, the invite reservation is kept", async () => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    const res = await hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }), failing(/^INSERT INTO oauth_state /).db);
    expect(res.status).toBe(500);
    expect(await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await attempts(g.guildId, "invite")).toBe(1);
  });

  it("a refusal is one aborted batch: no second (cleanup) batch, nothing counted, the trim never runs", async () => {
    const g = await seedGuild(hub);
    const bad = () => post("/v1/enroll/start", { guild_id: g.guildId, invite_code: "G".repeat(22) }, ip("198.51.100.34"));
    for (let i = 0; i < LIMITS.invite.perClient; i++) expect((await hub.call(bad())).status).toBe(403);
    const rec = recordingD1(hub.d1.members);
    expect((await hub.call(bad(), rec.db)).status).toBe(429);
    const batches = rec.log.filter((r) => r.batch !== null);
    expect(batches.map((r) => r.sql)).toEqual([...Array.from({ length: 6 }, () => QUERIES.attemptCount.sql), ...Array.from({ length: 3 }, () => QUERIES.attemptCountTrim.sql)]);
    expect(batches.every((r) => r.meta === undefined)).toBe(true);
    // Outside the batch: the guild pre-read, and (fixup 2) one read of the client's oauth day counter (not full: a
    // window refusal), and no audit batch.
    expect(rec.log.filter((r) => r.batch === null).map((r) => r.sql)).toEqual([QUERIES.guildGet.sql, QUERIES.attemptCountGet.sql]);
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([LIMITS.invite.perClient, LIMITS.invite.perClient]);
  });

  it("isLimitAbort maps only the limiter's refusal tokens (the counter's named CHECKs); anything else stays an error (500)", () => {
    expect(isLimitAbort(new Error("D1_ERROR: CHECK constraint failed: kg_limit_client: SQLITE_CONSTRAINT (extended: SQLITE_CONSTRAINT_CHECK)"))).toBe(true);
    expect(isLimitAbort(new Error("x", { cause: new Error("CHECK constraint failed: kg_limit_guild") }))).toBe(true);
    expect(isLimitAbort(new Error("kg_limit_unset"))).toBe(false);
    expect(isLimitAbort(new Error("CHECK constraint failed: n_limit BETWEEN 1 AND 65535"))).toBe(false);
    expect(isLimitAbort(new Error("kg_oauth_invite"))).toBe(false);
    expect(isLimitAbort("kg_limit_client")).toBe(false);
    expect(limitScope(new Error("D1_ERROR: CHECK constraint failed: kg_limit_client: SQLITE_CONSTRAINT"))).toBe("client");
    expect(limitScope(new Error("x", { cause: new Error("CHECK constraint failed: kg_limit_guild") }))).toBe("guild");
    expect(limitScope(new Error("kg_limit_unset"))).toBeNull();
  });
});
