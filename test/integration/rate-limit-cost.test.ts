// H-04d fixup 0: the limiter's cost per request is O(1) rows, independent of the caps. H-04d's limiter counted live
// `attempt` rows, so an admission at the new caps read ~1,500-2,000 rows and a refusal at the guild cap ~500: one
// guild's window filled from many addresses cost ~0.4M reads, and refilling every window would pass the D1 Free
// daily read allowance (5M) in hours, refusing every guild on the account. Each case below measures rows read and
// written (D1 result meta) at an empty window and at a full one, and asserts the same small, cap-independent bound.
//
// The admission and release cases use only the routes and LIMITS, so they run against either design; the refusal
// cases compose an aborted batch from the counter statements (D1 reports no meta for a batch that fails), and the
// window-boundary case pins the fixed-window semantics. H-04d fixup 2: each reservation also counts the oauth day
// budget, and every trim is capped (CLEANUP_CAP), so even the first admission after a full window or a full day
// deletes a constant number of rows; the last describe pins the cap and the drain.
// H-04e1: the admission and refusal cases fill a window through the routes, so they run on a hub with scaled limits
// (test/helpers-limits.ts, the test-only seam): the same "full costs what empty does" and the same constant bounds,
// at caps of 30 and 60 instead of 250 and 500. The production caps' figures are measured by budget-rows.test.ts
// (limiter_at_caps, filled by direct inserts). The window and cleanup-cap cases keep the production LIMITS.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { CLEANUP_CAP, dayEnd, LIMITS, type Bucket, type Limits } from "../../src/auth/rate-limit.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { createInvite, MIN, openHub, post, recordingD1, seedGuild, T0, type Hub, type Recorded } from "../helpers-hub.ts";
import { SCALED } from "../helpers-limits.ts";

/**
 * The bounds: constant, and far below any production cap (5..1,000; H-04e1: checked here at the scaled caps, and at the
 * production caps by budget-rows.test.ts). Measured (docs/budget-rows.json limiter_at_caps
 * and oauth_starts): fixup 2 adds the oauth day budget's two counters to each reservation and caps every trim
 * (CLEANUP_CAP: 1 counter row per counter bucket, 2 states per state batch). An enroll start's reservation reads 9 and
 * writes 6 with nothing ended (three counter buckets, client and guild counters, three trims), its release 2 / 2, the
 * whole start 20 / 10; with every trim deleting its cap (a backlog), at most 15 written per start (budget-rows.json
 * attack_day). A refusal reads 2 (the guild pre-read and the day counter read).
 */
const BOUND = {
  /** The reservation batch of one admitted start (enroll: oauth, oauth_day, invite), every trim at its cap. */
  reservation: { rows_read: 15, rows_written: 6 + 3 * CLEANUP_CAP.counterRows },
  /** The release of an invite slot (the statements of the state batch besides the state put and trim). */
  release: { rows_read: 4, rows_written: 2 },
  /** A whole admitted start: pre-reads, reservation batch, state batch, every trim at its cap. */
  request: { rows_read: 32, rows_written: 15 },
  /** A refused start: the guild pre-read, the aborted reservation batch (which writes nothing), the day counter read. */
  refusal: { rows_read: 4, rows_written: 0 },
} as const;

let hub: Hub;
/** Each describe opens its own hub on `limits` (H-04e1: SCALED for the cases that fill a window through the routes). */
function useHub(limits: Limits) {
  beforeAll(async () => {
    hub = await openHub({ limits });
  });
  afterAll(() => hub.dispose());
  afterEach(() => {
    hub.now = T0;
  });
}

type Rows = { rows_read: number; rows_written: number };
const sum = (rs: readonly Recorded[]): Rows => ({
  rows_read: rs.reduce((n, r) => n + (r.meta?.rows_read ?? 0), 0),
  rows_written: rs.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0),
});
const within = (got: Rows, bound: Rows) => got.rows_read <= bound.rows_read && got.rows_written <= bound.rows_written;

let ipSeq = 0;
const freshIp = () => {
  const i = ++ipSeq;
  return `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
};
const LOGIN = "/v1/login/start";
const ENROLL = "/v1/enroll/start";

/** One start through the routes, recorded: its pre-reads, reservation batch and state batch. */
async function measured(path: string, body: unknown, ip: string, status: number) {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(post(path, body, { "CF-Connecting-IP": ip }), rec.db);
  expect(res.status).toBe(status);
  const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
  const [reservation, state] = batches;
  const stateLog = rec.log.filter((r) => r.batch === state);
  return {
    pre_read: sum(rec.log.filter((r) => r.batch === null)),
    reservation: sum(rec.log.filter((r) => r.batch === reservation)),
    state: sum(stateLog),
    release: sum(stateLog.filter((r) => !r.sql.startsWith("INSERT INTO oauth_state ") && !r.sql.startsWith("DELETE FROM oauth_state "))),
    releaseSql: stateLog.map((r) => r.sql).filter((s) => !s.startsWith("INSERT INTO oauth_state ") && !s.startsWith("DELETE FROM oauth_state ")),
    request: sum(rec.log),
  };
}

/** Fill the guild's window through the routes, from distinct addresses: `bad` failed enroll starts, then logins. */
async function fill(guildId: string, logins: number, bad = 0) {
  const send = (path: string, body: unknown, status: number) => hub.call(post(path, body, { "CF-Connecting-IP": freshIp() })).then((r) => expect(r.status).toBe(status));
  for (let i = 0; i < bad; i += 50) await Promise.all(Array.from({ length: Math.min(50, bad - i) }, () => send(ENROLL, { guild_id: guildId, invite_code: "J".repeat(22) }, 403)));
  for (let i = 0; i < logins; i += 50) await Promise.all(Array.from({ length: Math.min(50, logins - i) }, () => send(LOGIN, { guild_id: guildId }, 200)));
}

describe("admissions cost O(1) rows, the same at an empty and a full window", { timeout: 120_000 }, () => {
  useHub(SCALED);
  const L = SCALED;
  it(`login start: empty window vs the oauth bucket at cap - 1 (${L.oauth.perGuild - 1} admitted, as many live states)`, async () => {
    const g = await seedGuild(hub);
    const empty = await measured(LOGIN, { guild_id: g.guildId }, freshIp(), 200);
    await fill(g.guildId, L.oauth.perGuild - 2);
    const full = await measured(LOGIN, { guild_id: g.guildId }, freshIp(), 200);
    for (const m of [empty, full]) {
      expect(m.reservation, JSON.stringify(m)).toSatisfy((r: Rows) => within(r, BOUND.reservation));
      expect(m.request, JSON.stringify(m)).toSatisfy((r: Rows) => within(r, BOUND.request));
    }
    // Cap-independent: a full window costs what an empty one does (one row read of slack for a range-scan boundary).
    expect(full.request.rows_read - empty.request.rows_read).toBeLessThanOrEqual(1);
    expect(full.request.rows_written).toBe(empty.request.rows_written);
  });

  it(`enroll start (both buckets) and its invite-slot release: empty window vs both buckets at cap - 1`, async () => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    const empty = await measured(ENROLL, { guild_id: g.guildId, invite_code: code }, freshIp(), 200);
    // The empty case's invite slot was released, so the invite bucket holds cap - 1 after the bad starts (production
    // 249, scaled 29), oauth 1 + (invite cap - 1) + the logins = oauth cap - 1.
    await fill(g.guildId, L.oauth.perGuild - 2 - (L.invite.perGuild - 1), L.invite.perGuild - 1);
    const full = await measured(ENROLL, { guild_id: g.guildId, invite_code: code }, freshIp(), 200);
    for (const m of [empty, full]) {
      expect(m.reservation, JSON.stringify(m)).toSatisfy((r: Rows) => within(r, BOUND.reservation));
      expect(m.release, JSON.stringify(m)).toSatisfy((r: Rows) => within(r, BOUND.release));
      expect(m.request, JSON.stringify(m)).toSatisfy((r: Rows) => within(r, BOUND.request));
      // The release decrements the client's and the guild's invite counters (never below 0).
      expect(m.releaseSql).toEqual([QUERIES.attemptUncount.sql, QUERIES.attemptUncount.sql]);
    }
    expect(full.request.rows_read - empty.request.rows_read).toBeLessThanOrEqual(1);
    expect(full.request.rows_written).toBe(empty.request.rows_written);
    // The oauth bucket is now exactly at its cap (the invite bucket one under it: the valid start gave its slot back).
    expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": freshIp() }))).status).toBe(429);
  });
});

/**
 * Rows a refused reservation reads. D1 reports no meta for a batch that fails, so this runs the same counter
 * statements, at the same state, with the limits lifted so they succeed, up to and including the one that would have
 * aborted (an upsert reads the same rows whether its CHECK then passes or fails). Run last in its guild: the lifted
 * statements count. A refusal writes nothing (the abort rolls the batch back), so only reads are composed.
 */
async function refusedReservation(guildId: string, buckets: readonly Bucket[], ip: string): Promise<Rows> {
  const { importHubKeys, lookupHash } = await import("../../src/crypto/at-rest.ts");
  const { reservationCalls } = await import("../../src/auth/rate-limit.ts");
  const key = await lookupHash(await importHubKeys(hub.secrets), "client", ip);
  let read = 0;
  for (const call of reservationCalls(hub.now, buckets, key, hub.limits)) {
    const [name, params] = call;
    if (name !== "attemptCount") break;
    const r = await hub.tenant.query({ guildId }, name, { ...params, n_limit: 65_535 });
    read += r.rowsRead;
    const n = (await hub.d1.members.prepare("SELECT n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ?")
      .bind(guildId, params.bucket, params.expires_at, params.scope, params.key_hash).all<{ n: number }>()).results[0]?.n ?? 0;
    if (n > Number(params.n_limit)) return { rows_read: read, rows_written: 0 };
  }
  throw new Error("refusedReservation: nothing was refused");
}

async function refusal(guildId: string, path: string, body: unknown, buckets: readonly Bucket[], ip: string): Promise<Rows> {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(post(path, body, { "CF-Connecting-IP": ip }), rec.db);
  expect(res.status).toBe(429);
  expect(rec.log.filter((r) => r.batch !== null).every((r) => r.meta === undefined)).toBe(true);
  const pre = sum(rec.log.filter((r) => r.batch === null));
  const reservation = await refusedReservation(guildId, buckets, ip);
  return { rows_read: pre.rows_read + reservation.rows_read, rows_written: pre.rows_written + reservation.rows_written };
}

describe("refusals cost O(1) rows, at the client limit and at the guild cap", { timeout: 120_000 }, () => {
  useHub(SCALED);
  const L = SCALED;
  it("a client at its own limit, in an otherwise empty window and in a guild at the cap", async () => {
    const small = await seedGuild(hub);
    const ip = freshIp();
    for (let i = 0; i < L.oauth.perClient; i++) await measured(LOGIN, { guild_id: small.guildId }, ip, 200);
    const atClient = await refusal(small.guildId, LOGIN, { guild_id: small.guildId }, ["oauth"], ip);

    const big = await seedGuild(hub);
    const flooder = freshIp();
    await fill(big.guildId, L.oauth.perGuild - L.oauth.perClient);
    for (let i = 0; i < L.oauth.perClient; i++) await measured(LOGIN, { guild_id: big.guildId }, flooder, 200);
    const atClientFull = await refusal(big.guildId, LOGIN, { guild_id: big.guildId }, ["oauth"], flooder);
    for (const r of [atClient, atClientFull]) expect(r, JSON.stringify(r)).toSatisfy((x: Rows) => within(x, BOUND.refusal));
    expect(atClientFull).toEqual(atClient);
  });

  it("a new client refused at the guild cap (login, and an enroll refused by the invite cap)", async () => {
    const g = await seedGuild(hub);
    await fill(g.guildId, L.oauth.perGuild);
    const atGuild = await refusal(g.guildId, LOGIN, { guild_id: g.guildId }, ["oauth"], freshIp());

    const h = await seedGuild(hub);
    await fill(h.guildId, 0, L.invite.perGuild);
    const atInvite = await refusal(h.guildId, ENROLL, { guild_id: h.guildId, invite_code: "K".repeat(22) }, ["oauth", "invite"], freshIp());
    for (const r of [atGuild, atInvite]) expect(r, JSON.stringify(r)).toSatisfy((x: Rows) => within(x, BOUND.refusal));
  });
});

describe("fixed 15-minute windows", () => {
  useHub(LIMITS);
  it("the window is aligned to the clock; a client may use its limit at the end of one window and again at the start of the next (worst case 2x across a boundary)", async () => {
    const W = LIMITS.oauth.windowMs;
    expect(T0 % W).toBe(0);
    const g = await seedGuild(hub);
    const ip = freshIp();
    const go = () => hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": ip }));
    hub.now = T0 + W - 2_000;
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await go()).status).toBe(200);
    const refused = await go();
    // Retry-After is the time left in the window (2 seconds here), not a full window.
    expect([refused.status, refused.headers.get("Retry-After")]).toEqual([429, "2"]);
    hub.now = T0 + W;
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await go()).status).toBe(200);
    expect((await go()).status).toBe(429);
    // 20 admitted in two windows is the client's UTC-day budget (fixup 2): from here on Retry-After is 00:00 UTC.
    hub.now = T0 + W + 7 * MIN;
    expect((await go()).headers.get("Retry-After")).toBe(String((dayEnd(hub.now) - hub.now) / 1000));
    const other = freshIp();
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": other }))).status).toBe(200);
    expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": other }))).headers.get("Retry-After")).toBe(String(8 * 60));
  });

});

/** Seed `n` ended counters of `bucket` (n client rows and the guild's, ended at `end`) and `states` ended states. */
async function backlog(guildId: string, bucket: string, end: number, n: number, states = 0) {
  const put = (scope: string, key: Uint8Array, count: number) => hub.d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(guildId, bucket, end, scope, key, end - 60_000, count, 65_535);
  const key = (i: number) => {
    const k = new Uint8Array(32);
    new DataView(k.buffer).setUint32(0, i + 1);
    return k;
  };
  for (let i = 0; i < n; i += 100) await hub.d1.members.batch(Array.from({ length: Math.min(100, n - i) }, (_, j) => put("client", key(i + j), 1)));
  await put("guild", new Uint8Array(32), n).run();
  const state = (i: number) => hub.d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, 'identify', ?, ?)")
    .bind(guildId, key(1_000_000 + i), key(2_000_000 + i), end - 10 * MIN, end - 1);
  for (let i = 0; i < states; i += 100) await hub.d1.members.batch(Array.from({ length: Math.min(100, states - i) }, (_, j) => state(i + j)));
}

describe("the cleanup cap (fixup 2): no batch deletes more than CLEANUP_CAP expired rows; the rest drain later", { timeout: 300_000 }, () => {
  // Production LIMITS: the backlogs are seeded by direct inserts (cheap), at the production caps' sizes.
  useHub(LIMITS);
  const ended = (guildId: string, bucket: string) => hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at <= ?", guildId, bucket, hub.now);
  const endedStates = (guildId: string) => hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ? AND expires_at <= ?", guildId, hub.now);
  const deletedBy = (log: readonly Recorded[], table: string) => log.filter((r) => r.sql.startsWith(`DELETE FROM ${table} `)).reduce((n, r) => n + (r.meta?.changes ?? 0), 0);

  it("after a full window and a full day backlog (H-04d: one admission could write ~1,005 rows), one enroll start deletes at most 1 counter per bucket and 2 states", async () => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    // Yesterday's backlog: a full oauth window (500 clients + the guild's) and 500 of its states, a full invite window
    // (250 + 1), and a full oauth day (1,000 clients + 1). Today (T0 is 08:00 UTC) nothing of it is live.
    const yesterday = dayEnd(T0) - 86_400_000;
    await backlog(g.guildId, "oauth", yesterday, LIMITS.oauth.perGuild, LIMITS.oauth.perGuild);
    await backlog(g.guildId, "invite", yesterday, LIMITS.invite.perGuild);
    await backlog(g.guildId, "oauth_day", yesterday, 1000);
    const before = { oauth: await ended(g.guildId, "oauth"), invite: await ended(g.guildId, "invite"), day: await ended(g.guildId, "oauth_day"), states: await endedStates(g.guildId) };
    expect(before).toEqual({ oauth: 501, invite: 251, day: 1001, states: 500 });
    const rec = recordingD1(hub.d1.members);
    expect((await hub.call(post(ENROLL, { guild_id: g.guildId, invite_code: code }, { "CF-Connecting-IP": freshIp() }), rec.db)).status).toBe(200);
    expect(deletedBy(rec.log, "attempt_counter")).toBe(3 * CLEANUP_CAP.counterRows);
    expect(deletedBy(rec.log, "oauth_state")).toBe(CLEANUP_CAP.states);
    expect({ oauth: await ended(g.guildId, "oauth"), invite: await ended(g.guildId, "invite"), day: await ended(g.guildId, "oauth_day"), states: await endedStates(g.guildId) })
      .toEqual({ oauth: 500, invite: 250, day: 1000, states: 498 });
    // The per-batch maximum holds: the whole request's writes and reads are within the constant bounds.
    const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
    const reservation = sum(rec.log.filter((r) => r.batch === batches[0]));
    expect(reservation.rows_written).toBe(6 + 3 * CLEANUP_CAP.counterRows);
    expect(reservation).toSatisfy((r: Rows) => within(r, BOUND.reservation));
    expect(sum(rec.log)).toSatisfy((r: Rows) => within(r, BOUND.request));
    // A login start touches two counter buckets: at most 2 counters and 2 states.
    const rec2 = recordingD1(hub.d1.members);
    expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": freshIp() }), rec2.db)).status).toBe(200);
    expect([deletedBy(rec2.log, "attempt_counter"), deletedBy(rec2.log, "oauth_state")]).toEqual([2 * CLEANUP_CAP.counterRows, CLEANUP_CAP.states]);
    expect(sum(rec2.log)).toSatisfy((r: Rows) => within(r, BOUND.request));
  });

  it("the leftovers drain over later batches: each admission deletes its cap until none is left", async () => {
    const g = await seedGuild(hub);
    const prev = T0; // the window that ended at 08:00 UTC
    await backlog(g.guildId, "oauth", prev, 30, 50);
    hub.now = T0 + 5 * MIN;
    // Three clients take turns (their counters exist after their first start, so later starts add no row).
    const clients = [freshIp(), freshIp(), freshIp()];
    const fromPrev = () => hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = 'oauth' AND expires_at = ?", g.guildId, prev);
    const seen: number[] = [];
    for (let i = 0; i < 26; i++) {
      expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": clients[i % 3] ?? "" }))).status).toBe(200);
      seen.push(await fromPrev());
      if (i % 3 === 2) hub.now += LIMITS.oauth.windowMs; // a new window for each round
    }
    // 31 ended oauth counters (30 clients + the guild's): exactly one deleted per admission, oldest window first. The
    // clients' own counters of later windows join the queue as those windows end, behind them.
    expect(seen).toEqual(Array.from({ length: 26 }, (_, i) => 31 - (i + 1) * CLEANUP_CAP.counterRows));
    // 50 ended states, 2 a start: 25 starts and none is left.
    expect(await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ? AND expires_at <= ?", g.guildId, prev)).toBe(0);
    for (let i = 0; i < 10; i++) expect((await hub.call(post(LOGIN, { guild_id: g.guildId }, { "CF-Connecting-IP": clients[i % 3] ?? "" }))).status).toBe(200);
    expect(await fromPrev()).toBe(0);
  });
});
