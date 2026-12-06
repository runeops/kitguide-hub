// H-04d fixup 2 (Kitguide Lead ruling 2026-12-03 4:37 PM CT): the oauth bucket's UTC-day budget (20 starts per
// client, 1,000 per guild, login and enroll together), its 429 with Retry-After to 00:00 UTC, and the once-a-day
// lockout audit when the guild's budget refuses a start. Through the routes, on local D1. The budget's row cost and
// the 3-guild write bound: budget-rows.test.ts; the cleanup cap: rate-limit-cost.test.ts.
// H-04e1: the whole-day flood runs on its own hub with scaled limits (test/helpers-limits.ts, the test-only seam), so
// it floods each of the day's 96 windows with 5 starts, not 12; the other cases (seeded counters) keep the production
// LIMITS.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { DAY_MS, dayEnd, LIMITS } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { createInvite, MIN, openHub, post, recordingD1, seedGuild, T0, type Hub } from "../helpers-hub.ts";
import { SCALED } from "../helpers-limits.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
afterEach(() => {
  hub.now = T0;
});

const DAY = LIMITS.oauth.day ?? { bucket: "oauth_day", perClient: 0, perGuild: 0, lockoutAudit: "start_budget_exhausted" };
const W = LIMITS.oauth.windowMs;
const LOGIN = "/v1/login/start";
const ENROLL = "/v1/enroll/start";
const ip = (a: string) => ({ "CF-Connecting-IP": a });
let ipSeq = 0;
const freshIp = () => {
  const i = ++ipSeq;
  return `10.77.${(i >> 8) & 255}.${i & 255}`;
};
const login = (guildId: string, from: string) => hub.call(post(LOGIN, { guild_id: guildId }, ip(from)));
const enroll = (guildId: string, code: string, from: string) => hub.call(post(ENROLL, { guild_id: guildId, invite_code: code }, ip(from)));
/** Seconds from the hub clock to the next 00:00 UTC, as Retry-After must say. */
const toMidnight = () => String(Math.ceil((dayEnd(hub.now) - hub.now) / 1000));

/** The guild's oauth day counter (n), or 0 when it has none for the current UTC day. */
const guildDay = (guildId: string) => hub.count("SELECT coalesce(sum(n), 0) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = 'oauth_day' AND scope = 'guild' AND expires_at = ?", guildId, dayEnd(hub.now));
/** Set the guild's oauth day counter for the current UTC day to `n` (seeded directly). */
const setGuildDay = (guildId: string, n: number) =>
  hub.raw("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth_day', ?, 'guild', ?, ?, ?, ?) ON CONFLICT (guild_id, bucket, expires_at, scope, key_hash) DO UPDATE SET n = excluded.n",
    guildId, dayEnd(hub.now), new Uint8Array(32), hub.now, n, DAY.perGuild);
const counterState = async (guildId: string) => ({
  rows: await hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ?", guildId),
  total: await hub.count("SELECT coalesce(sum(n), 0) AS n FROM attempt_counter WHERE guild_id = ?", guildId),
});
const lockoutAudits = (guildId: string) => hub.d1.members.prepare("SELECT guild_id, at, actor_member_id, action, subject_member_id FROM audit WHERE guild_id = ? AND action = 'start_budget_exhausted' ORDER BY audit_id").bind(guildId).all().then((r) => r.results);
const statesOf = (guildId: string) => hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", guildId);

describe("the UTC-day start budget (fixup 2)", () => {
  it("the numbers are the ruling's: 20 per client and 1,000 per guild per UTC day, under the oauth_day bucket", () => {
    expect(DAY).toEqual({ bucket: "oauth_day", perClient: 20, perGuild: 1000, lockoutAudit: "start_budget_exhausted" });
    // Above the window limits, so a member's ordinary day never meets it: 2 windows of a client's limit, 2 of the guild's.
    expect(DAY.perClient).toBe(2 * LIMITS.oauth.perClient);
    expect(DAY.perGuild).toBe(2 * LIMITS.oauth.perGuild);
  });

  it("one client flooding a whole simulated UTC day is admitted at most its day budget; another client's login and enroll start still pass in the day's last window", { timeout: 300_000 }, async () => {
    // H-04e1: on a hub with the scaled limits (window 3 per client, day budget 6 = 2 windows, as 20 = 2 x 10). The
    // flood is the same shape: every one of the day's 96 windows, past the window limit (production: 12 a window over
    // 10; scaled: 5 over 3), two login starts to every enroll start with a bad code.
    const S = SCALED.oauth;
    const SDAY = S.day ?? DAY;
    const prod = hub;
    hub = await openHub({ limits: SCALED });
    try {
      const g = await seedGuild(hub);
      const flooder = "198.51.100.200";
      const start = dayEnd(T0); // the next 00:00 UTC
      const perWindow = S.perClient + 2;
      const tally = new Map<string, number>();
      let lastRetry = "";
      for (let w = 0; w < DAY_MS / W; w++) {
        hub.now = start + w * W + 1_000;
        for (let i = 0; i < perWindow; i++) {
          const res = i % 3 === 2 ? await enroll(g.guildId, "Z".repeat(22), flooder) : await login(g.guildId, flooder);
          tally.set(String(res.status), (tally.get(String(res.status)) ?? 0) + 1);
          if (res.status === 429 && w > 2) lastRetry = res.headers.get("Retry-After") ?? "";
        }
        if (w === 2) {
          // Budget spent by now (the window limit in each of the first two windows): every start is refused until 00:00 UTC.
          expect(await guildDay(g.guildId)).toBe(SDAY.perClient);
        }
      }
      // Admitted oauth starts: 200 (a login) and 403 (an enroll admitted, its bad code then refused).
      const admitted = (tally.get("200") ?? 0) + (tally.get("403") ?? 0);
      expect(admitted).toBe(SDAY.perClient);
      expect(tally.get("429")).toBe(96 * perWindow - SDAY.perClient);
      expect([...tally.keys()].sort()).toEqual(["200", "403", "429"]);
      // The guild's day counter never passed the client's budget: nothing refused was counted.
      expect(await guildDay(g.guildId)).toBe(SDAY.perClient);
      // The day's last window (23:45 UTC), the flooder still refused with Retry-After to midnight; another client passes.
      expect(lastRetry).toBe(toMidnight());
      const code = (await createInvite(hub, g)).code;
      expect((await login(g.guildId, "198.51.100.201")).status).toBe(200);
      expect((await enroll(g.guildId, code, "198.51.100.202")).status).toBe(200);
      // A client's budget is not the guild's: no lockout audit.
      expect(await lockoutAudits(g.guildId)).toEqual([]);
    } finally {
      await hub.dispose();
      hub = prod;
    }
  });

  it("with the guild's day counter at budget - 5, 30 parallel starts from distinct clients admit at most 5", { timeout: 120_000 }, async () => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    await setGuildDay(g.guildId, DAY.perGuild - 5);
    const rs = await Promise.all(Array.from({ length: 30 }, (_, i) => (i % 2 ? login(g.guildId, freshIp()) : enroll(g.guildId, code, freshIp()))));
    const ok = rs.filter((r) => r.status === 200);
    const refused = rs.filter((r) => r.status === 429);
    expect(ok.length).toBeLessThanOrEqual(5);
    expect(ok.length).toBe(5); // D1 has one writer: the five slots are all used, none twice
    expect(refused.length).toBe(25);
    for (const r of refused) expect([r.headers.get("Retry-After"), await r.json()]).toEqual([toMidnight(), { ok: false, error: "rate_limited" }]);
    expect(await guildDay(g.guildId)).toBe(DAY.perGuild);
    expect(await statesOf(g.guildId)).toBe(5);
    // 25 refusals by the guild's budget, one audit row.
    expect(await lockoutAudits(g.guildId)).toHaveLength(1);
  });

  it("guild A's day budget full: A's starts get 429 to midnight, count nothing and leave one audit row; guild B's login start, enroll start and signed write pass", { timeout: 120_000 }, async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    const codeA = (await createInvite(hub, a)).code;
    hub.now = T0 + 3 * 60 * MIN + 17_500; // 11:00:17.5 UTC
    await setGuildDay(a.guildId, DAY.perGuild);
    const before = await counterState(a.guildId);
    const rec = recordingD1(hub.d1.members);
    const first = await hub.call(post(LOGIN, { guild_id: a.guildId }, ip(freshIp())), rec.db);
    expect([first.status, first.headers.get("Retry-After"), await first.json()]).toEqual([429, toMidnight(), { ok: false, error: "rate_limited" }]);
    expect(Number(first.headers.get("Retry-After"))).toBe(Math.ceil((dayEnd(hub.now) - hub.now) / 1000));
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    // [guild pre-read], [the reservation batch: aborted, no meta], [the day counter read], [the audit batch: written].
    const batches = [...new Set(rec.log.map((r) => r.batch).filter((x) => x !== null))];
    expect(batches).toHaveLength(2);
    expect(rec.log.filter((r) => r.batch === batches[0]).every((r) => r.meta === undefined)).toBe(true);
    expect(rec.log.filter((r) => r.batch === null).map((r) => r.sql)).toEqual([QUERIES.guildGet.sql, QUERIES.attemptCountGet.sql]);
    expect(rec.log.filter((r) => r.batch === batches[1]).map((r) => r.sql)).toEqual([QUERIES.tombstoneAdd.sql, QUERIES.auditInsert.sql]);
    // More refusals that day, login and enroll, other clients, later hours: still nothing counted, still one row.
    for (let i = 0; i < 6; i++) {
      hub.now += 37 * MIN;
      const res = i % 2 ? await login(a.guildId, freshIp()) : await enroll(a.guildId, codeA, freshIp());
      expect([res.status, res.headers.get("Retry-After")]).toEqual([429, toMidnight()]);
    }
    const later = recordingD1(hub.d1.members);
    expect((await hub.call(post(LOGIN, { guild_id: a.guildId }, ip(freshIp())), later.db)).status).toBe(429);
    // A later refusal writes nothing: both its batches abort (the audit batch on the day's tombstone).
    expect(later.log.every((r) => (r.meta?.rows_written ?? 0) === 0)).toBe(true);
    expect(await counterState(a.guildId)).toEqual(before);
    expect(await statesOf(a.guildId)).toBe(0);
    // The audit row: the fixed action, the guild and the time; no actor, no subject, nothing else to hold an id.
    expect(await lockoutAudits(a.guildId)).toEqual([{ guild_id: a.guildId, at: T0 + 3 * 60 * MIN + 17_500, actor_member_id: null, action: "start_budget_exhausted", subject_member_id: null }]);
    expect(await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND kind = 'budget_lockout'", a.guildId)).toBe(1);
    // Guild B is untouched by A's lockout.
    const codeB = (await createInvite(hub, b)).code; // a signed write (H-04b's officer invite route): 201
    expect((await login(b.guildId, freshIp())).status).toBe(200);
    expect((await enroll(b.guildId, codeB, freshIp())).status).toBe(200);
    expect(await lockoutAudits(b.guildId)).toEqual([]);
    // The next UTC day A's starts pass again; locking it again that day audits once more (one row per day).
    hub.now = dayEnd(hub.now);
    expect((await login(a.guildId, freshIp())).status).toBe(200);
    await setGuildDay(a.guildId, DAY.perGuild);
    expect((await login(a.guildId, freshIp())).status).toBe(429);
    expect((await login(a.guildId, freshIp())).status).toBe(429);
    expect(await lockoutAudits(a.guildId)).toHaveLength(2);
  });

  it("the first start after 00:00 UTC is admitted; just before midnight Retry-After counts down to it (at least 1)", async () => {
    const g = await seedGuild(hub);
    const client = "198.51.100.210";
    const midnight = dayEnd(T0);
    // The client spends its day budget in the day's last two windows.
    hub.now = midnight - W - 60_000;
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await login(g.guildId, client)).status).toBe(200);
    hub.now = midnight - W + 1_000;
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await login(g.guildId, client)).status).toBe(200);
    hub.now = midnight - 1_500;
    expect((await login(g.guildId, client)).headers.get("Retry-After")).toBe("2");
    hub.now = midnight - 1;
    expect((await login(g.guildId, client)).headers.get("Retry-After")).toBe("1");
    // And the guild's budget full for the rest of the day too.
    await setGuildDay(g.guildId, DAY.perGuild);
    expect((await login(g.guildId, freshIp())).headers.get("Retry-After")).toBe("1");
    hub.now = midnight;
    expect((await login(g.guildId, client)).status).toBe(200);
    expect((await login(g.guildId, freshIp())).status).toBe(200);
    expect(await guildDay(g.guildId)).toBe(2);
  });

  it("a client's full day budget: 429 to midnight, no audit; a window refusal keeps Retry-After within 1-900", async () => {
    const g = await seedGuild(hub);
    const client = "198.51.100.220";
    const key = await lookupHash(await importHubKeys(hub.secrets), "client", client);
    await hub.raw("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth_day', ?, 'client', ?, ?, ?, ?)", g.guildId, dayEnd(hub.now), key, hub.now, DAY.perClient, DAY.perClient);
    const res = await login(g.guildId, client);
    expect([res.status, res.headers.get("Retry-After")]).toEqual([429, toMidnight()]);
    expect(Number(res.headers.get("Retry-After"))).toBeGreaterThan(900);
    expect(await lockoutAudits(g.guildId)).toEqual([]);
    const other = "198.51.100.221";
    for (let i = 0; i < LIMITS.oauth.perClient; i++) expect((await login(g.guildId, other)).status).toBe(200);
    hub.now += 4 * MIN;
    const windowed = await login(g.guildId, other);
    expect([windowed.status, windowed.headers.get("Retry-After")]).toEqual([429, String(11 * 60)]);
  });
});
