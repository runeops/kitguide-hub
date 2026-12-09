// H-04c: the attempt limits hold under concurrency, through the routes. Many starts are fired at once
// (Promise.all against one local D1), from one client and from many; the admitted count must never pass the limit.
// With a count in one round trip and the insert in another (904d129's R1 finding), a burst all passed the count
// before any row was written. This file uses only the routes and LIMITS, so it runs against either code.
// H-04d (Kitguide Lead ruling 2026-12-03 #2): one client flooding past its limit must not block another client's
// login or enroll start. Under H-04c's limiter it did: each refused attempt's row lived until a cleanup batch, so a
// concurrent flood of 150 briefly held more than the guild cap (100) and refused every other client.
// H-04d fixup 0: the limiter counts in per-window counter rows; these route-level checks are unchanged.
// H-04d fixup 2: the oauth bucket's UTC-day budget holds under concurrency too (rate-limit-day.test.ts has the rest).
// H-04e1: this file's hub runs on scaled limits (test/helpers-limits.ts, through openHub's test-only seam), so a cap
// is reached in tens of requests; every assertion is the one it was, at the scaled numbers. The one-client flood
// (150) is now more than the guild's scaled cap (60), so per-client first is shown against a flood that alone could
// fill the guild.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dayEnd } from "../../src/auth/rate-limit.ts";
import { createInvite, openHub, post, seedGuild, type Hub } from "../helpers-hub.ts";
import { SCALED } from "../helpers-limits.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub({ limits: SCALED });
});
afterAll(() => hub.dispose());

/** The limits every route of this file's hub reserves against (H-04e1: scaled). */
const LIMITS = SCALED;
const BURST = 4;
const statuses = (rs: Response[]) => rs.map((r) => r.status);
const tally = (s: number[], code: number) => s.filter((x) => x === code).length;
const ip = (i: number) => `198.18.${Math.floor(i / 250)}.${(i % 250) + 1}`;
/** Attempts counted in the bucket's live window: the guild counter (H-04d fixup 0: counter rows, not a row each). */
const attemptRows = (guildId: string, bucket: string) => hub.count("SELECT coalesce(sum(n), 0) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND scope = 'guild' AND expires_at > ?", guildId, bucket, hub.now);
const stateRows = (guildId: string) => hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", guildId);

const FLOOD = 150;

/**
 * Run `n` requests with at most `width` in flight at once (H-04d fixup 2). The local miniflare harness closes
 * sockets ("other side closed", answered 500 here) once some 500 requests wait on its one D1 at a time; measured:
 * 11bb6ea's 3-statement reservation dropped them at 1,200 parallel starts, fixup 2's 6-statement one (window and day
 * counters) at 530. 200 at a time still races every request in flight against the same counters.
 * hub-test-load-hardening-v1: the hub's calls into the local D1 are gated (test/helpers-d1-gate.ts), so they queue there.
 */
async function inFlight(n: number, width: number, f: (i: number) => Promise<Response>): Promise<Response[]> {
  const out: Response[] = [];
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(width, n) }, async () => {
    while (next < n) {
      const i = next++;
      out[i] = await f(i);
    }
  }));
  return out;
}

describe("one flooding client does not block another (per-client first)", { timeout: 60_000 }, () => {
  it.each<[string, (guildId: string) => Request]>([
    ["login starts", (guildId) => post("/v1/login/start", { guild_id: guildId }, { "CF-Connecting-IP": "198.51.100.66" })],
    ["enroll starts with bad invite codes", (guildId) => post("/v1/enroll/start", { guild_id: guildId, invite_code: "H".repeat(22) }, { "CF-Connecting-IP": "198.51.100.66" })],
  ])(`${FLOOD} parallel %s from one client: another client's login start and enroll start still pass`, async (_what, flood) => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    const floods = Array.from({ length: FLOOD }, () => hub.call(flood(g.guildId)));
    const others = [
      hub.call(post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": "198.51.100.67" })),
      hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, { "CF-Connecting-IP": "198.51.100.68" })),
    ];
    const [f, o] = await Promise.all([Promise.all(floods), Promise.all(others)]);
    expect(statuses(o)).toEqual([200, 200]);
    expect(tally(statuses(f), 429)).toBeGreaterThanOrEqual(FLOOD - LIMITS.oauth.perClient);
    // The flooder holds at most its own limit in each bucket; nothing over it was ever counted.
    expect(await attemptRows(g.guildId, "oauth")).toBeLessThanOrEqual(LIMITS.oauth.perClient + 2);
    expect(await attemptRows(g.guildId, "invite")).toBeLessThanOrEqual(LIMITS.invite.perClient);
    // And after the flood, both still pass.
    expect((await hub.call(post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": "198.51.100.69" }))).status).toBe(200);
  });
});

describe("attempt limits under concurrency", { timeout: 60_000 }, () => {
  it(`invite: ${BURST * LIMITS.invite.perClient} parallel bad codes from one client admit at most ${LIMITS.invite.perClient}`, async () => {
    const g = await seedGuild(hub);
    const n = BURST * LIMITS.invite.perClient;
    const s = statuses(await Promise.all(Array.from({ length: n }, () => hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: "D".repeat(22) }, { "CF-Connecting-IP": "198.51.100.20" })))));
    expect(tally(s, 403) + tally(s, 429)).toBe(n);
    expect(tally(s, 403)).toBeGreaterThan(0);
    expect(tally(s, 403)).toBeLessThanOrEqual(LIMITS.invite.perClient);
    expect(await attemptRows(g.guildId, "invite")).toBeLessThanOrEqual(LIMITS.invite.perClient);
    expect(await stateRows(g.guildId)).toBe(0);
  });

  it(`invite: ${LIMITS.invite.perGuild + 30} parallel bad codes from distinct clients admit at most ${LIMITS.invite.perGuild} guild-wide`, async () => {
    const g = await seedGuild(hub);
    const n = LIMITS.invite.perGuild + 30;
    const s = statuses(await inFlight(n, 200, (i) => hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: "E".repeat(22) }, { "CF-Connecting-IP": ip(i) }))));
    expect(tally(s, 403) + tally(s, 429)).toBe(n);
    expect(tally(s, 403)).toBeLessThanOrEqual(LIMITS.invite.perGuild);
    expect(await attemptRows(g.guildId, "invite")).toBeLessThanOrEqual(LIMITS.invite.perGuild);
  });

  it(`enroll: ${BURST * LIMITS.oauth.perClient} parallel valid starts from one client admit at most ${LIMITS.oauth.perClient}`, async () => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    const n = BURST * LIMITS.oauth.perClient;
    const s = statuses(await Promise.all(Array.from({ length: n }, () => hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, { "CF-Connecting-IP": "198.51.100.23" })))));
    expect(tally(s, 200) + tally(s, 429)).toBe(n);
    expect(tally(s, 200)).toBeGreaterThan(0);
    expect(tally(s, 200)).toBeLessThanOrEqual(LIMITS.oauth.perClient);
    expect(await stateRows(g.guildId)).toBe(tally(s, 200));
  });

  it(`oauth: ${BURST * LIMITS.oauth.perClient} parallel login starts from one client admit at most ${LIMITS.oauth.perClient}`, async () => {
    const g = await seedGuild(hub);
    const n = BURST * LIMITS.oauth.perClient;
    const s = statuses(await Promise.all(Array.from({ length: n }, () => hub.call(post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": "198.51.100.22" })))));
    expect(tally(s, 200) + tally(s, 429)).toBe(n);
    expect(tally(s, 200)).toBeGreaterThan(0);
    expect(tally(s, 200)).toBeLessThanOrEqual(LIMITS.oauth.perClient);
    expect(await attemptRows(g.guildId, "oauth")).toBeLessThanOrEqual(LIMITS.oauth.perClient);
    expect(await stateRows(g.guildId)).toBe(tally(s, 200));
  });

  it(`oauth: ${LIMITS.oauth.perGuild + 30} parallel login starts from distinct clients admit at most ${LIMITS.oauth.perGuild} guild-wide`, async () => {
    const g = await seedGuild(hub);
    const n = LIMITS.oauth.perGuild + 30;
    const s = statuses(await inFlight(n, 200, (i) => hub.call(post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": ip(i) }))));
    expect(tally(s, 200) + tally(s, 429)).toBe(n);
    expect(tally(s, 200)).toBeLessThanOrEqual(LIMITS.oauth.perGuild);
    expect(await attemptRows(g.guildId, "oauth")).toBeLessThanOrEqual(LIMITS.oauth.perGuild);
    expect(await stateRows(g.guildId)).toBe(tally(s, 200));
  });
});

describe("the UTC-day budget under concurrency (fixup 2)", { timeout: 120_000 }, () => {
  it("the guild's day counter at budget - 5: 30 parallel login and enroll starts from distinct clients admit at most 5", async () => {
    const day = LIMITS.oauth.day;
    if (!day) throw new Error("oauth has a day budget");
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    await hub.raw("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth_day', ?, 'guild', ?, ?, ?, ?)", g.guildId, dayEnd(hub.now), new Uint8Array(32), hub.now, day.perGuild - 5, day.perGuild);
    const s = statuses(await Promise.all(Array.from({ length: 30 }, (_, i) => hub.call(i % 2
      ? post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": ip(600 + i) })
      : post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, { "CF-Connecting-IP": ip(600 + i) })))));
    expect(tally(s, 200) + tally(s, 429)).toBe(30);
    expect(tally(s, 200)).toBeLessThanOrEqual(5);
    expect(await hub.count("SELECT n FROM attempt_counter WHERE guild_id = ? AND bucket = 'oauth_day' AND scope = 'guild'", g.guildId)).toBe(day.perGuild);
    expect(await stateRows(g.guildId)).toBe(tally(s, 200));
  });
});
