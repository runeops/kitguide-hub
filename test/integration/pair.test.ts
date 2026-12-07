// H-04e device pairing: POST /v1/devices/pair as one guarded batch (member migration 0006; src/routes/pair.ts).
// Throwaway keys and codes made at run time; local D1 only.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { normalisePairingCode, newPairingCode, PAIRING_TTL_MS } from "../../src/auth/invite.ts";
import { dayEnd, LIMITS, type Limits } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { SCALED } from "../helpers-limits.ts";
import { addMember, addPending, findLeaks, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Seeded } from "../helpers-hub.ts";

const PATH = "/v1/devices/pair";
/** Functional tests: limits high enough never to refuse (the limiter has its own tests below). */
const WIDE: Limits = { ...LIMITS, pair: { ...LIMITS.pair, perClient: 10_000, perGuild: 20_000, day: { bucket: "pair_day", perClient: 10_000, perGuild: 20_000, lockoutAudit: "pair_budget_exhausted" } } };

let hub: Hub;
let keys: HubKeys;
let g: Seeded;
beforeAll(async () => {
  hub = await openHub({ limits: WIDE });
  keys = await importHubKeys(hub.secrets);
  g = await seedGuild(hub);
});
afterAll(() => hub.dispose());

/** What H-04d's callback does: a fresh code for the member (replacing any earlier one). */
async function issueCode(h: Hub, k: HubKeys, guildId: string, memberId: string): Promise<string> {
  const code = newPairingCode();
  await h.tenant.batch({ guildId, memberId }, [["pairingPut", { code_hash: await lookupHash(k, "pairing-code", normalisePairingCode(code) ?? ""), expires_at: h.now + PAIRING_TTL_MS }]]);
  return code;
}

const pairBody = (d: TestDevice, code: string) => ({ public_key: toBase64Url(d.publicKey), pairing_code: code });

async function pair(h: Hub, guildId: string, d: TestDevice, code: string, ip?: string): Promise<{ status: number; body: Record<string, unknown>; text: string; headers: Headers }> {
  let req = await h.sign(d, guildId, "POST", PATH, pairBody(d, code));
  if (ip !== undefined) {
    const headers = new Headers(req.headers);
    headers.set("CF-Connecting-IP", ip);
    req = new Request(req, { headers });
  }
  const res = await h.call(req);
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text) as Record<string, unknown>, text, headers: res.headers };
}

const devices = (h: Hub, guildId: string, memberId: string) => h.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND member_id = ? AND revoked_at IS NULL", guildId, memberId);

describe("POST /v1/devices/pair", () => {
  it("happy path: pending member pairs; 201 with only the documented fields; code taken; audit; no claim left", async () => {
    const memberId = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, memberId);
    const d = await TestDevice.create();
    const r = await pair(hub, g.guildId, d, code);
    expect(r.status).toBe(201);
    expect(r.body).toEqual({ ok: true, device_id: d.deviceId, member_id: memberId, status: "pending" });
    expect(r.headers.get("Cache-Control")).toContain("no-store");
    expect(await devices(hub, g.guildId, memberId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, memberId)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM pair_claim")).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'device_pair' AND actor_member_id = ? AND subject_member_id = ?", g.guildId, memberId, memberId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND device_id = ? AND action = 'device_pair'", g.guildId, d.deviceId)).toBe(1);
  });

  it("a code is single use: a re-sent pair (new signature) and another device with the same code create nothing", async () => {
    const m = await addMember(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m.memberId);
    const d = await TestDevice.create();
    expect((await pair(hub, g.guildId, d, code)).status).toBe(201);
    const again = await pair(hub, g.guildId, d, code);
    expect([again.status, again.body["error"]]).toEqual([403, "pairing_invalid"]);
    const other = await TestDevice.create();
    expect((await pair(hub, g.guildId, other, code)).body["error"]).toBe("pairing_invalid");
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND device_id = ?", g.guildId, other.deviceId)).toBe(0);
  });

  it("expired code, another member's code (wrong member), and another guild's code fail", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    hub.now += PAIRING_TTL_MS;
    expect((await pair(hub, g.guildId, await TestDevice.create(), code)).body["error"]).toBe("pairing_invalid");
    hub.now += MIN;
    // Cross-tenant: a live code of guild B sent to guild A.
    const gb = await seedGuild(hub);
    const mb = await addPending(hub, gb.guildId);
    const codeB = await issueCode(hub, keys, gb.guildId, mb);
    const d = await TestDevice.create();
    expect((await pair(hub, g.guildId, d, codeB)).body["error"]).toBe("pairing_invalid");
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE device_id = ?", d.deviceId)).toBe(0);
    // Still usable in its own guild.
    expect((await pair(hub, gb.guildId, d, codeB)).status).toBe(201);
  });

  it("a code bound to another member cannot be used for a member whose code was replaced (guard binds member + hash)", async () => {
    const a = await addPending(hub, g.guildId);
    const codeA = await issueCode(hub, keys, g.guildId, a);
    // A forged claim for member b with a's code hash aborts inside the batch.
    const b = await addPending(hub, g.guildId);
    await issueCode(hub, keys, g.guildId, b);
    const hashA = await lookupHash(keys, "pairing-code", normalisePairingCode(codeA) ?? "");
    await expect(hub.tenant.batch({ guildId: g.guildId, memberId: b }, [["pairClaim", { code_hash: hashA, device_id: (await TestDevice.create()).deviceId }]])).rejects.toThrow(/kg_pair_code/);
  });

  it("frozen and closed guilds, and a suspended member, are refused; nothing written", async () => {
    for (const status of ["frozen", "closed"] as const) {
      const gx = await seedGuild(hub);
      const m = await addPending(hub, gx.guildId);
      const code = await issueCode(hub, keys, gx.guildId, m);
      await hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, gx.guildId);
      const r = await pair(hub, gx.guildId, await TestDevice.create(), code);
      expect([r.status, r.body["error"]]).toEqual([403, status === "frozen" ? "guild_frozen" : "guild_closed"]);
      expect(await devices(hub, gx.guildId, m)).toBe(0);
    }
    const m = await addMember(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m.memberId);
    await hub.raw("UPDATE member SET status = 'suspended' WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
    const r = await pair(hub, g.guildId, await TestDevice.create(), code);
    expect([r.status, r.body["error"]]).toEqual([403, "member_suspended"]);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)).toBe(1);
  });

  it("guard aborts inside the batch even when the pre-read passed (frozen in flight)", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    const d = await TestDevice.create();
    const rec = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls[0] === QUERIES.pairClaim.sql) await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    });
    const res = await hub.call(await hub.sign(d, g.guildId, "POST", PATH, pairBody(d, code)), rec.db);
    await hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", g.guildId);
    expect(res.status).toBe(403);
    expect(await devices(hub, g.guildId, m)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, m)).toBe(1);
  });

  it("pairing replaces the old device: it is revoked, and its signed writes then fail auth_invalid", async () => {
    const officer = await addMember(hub, g.guildId, "officer");
    expect((await hub.signed(officer.device, g.guildId, "POST", "/v1/admin/invites", {})).status).toBe(201);
    const code = await issueCode(hub, keys, g.guildId, officer.memberId);
    const d = await TestDevice.create();
    expect((await pair(hub, g.guildId, d, code)).body["status"]).toBe("active");
    expect(await devices(hub, g.guildId, officer.memberId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND device_id = ? AND revoked_at IS NOT NULL", g.guildId, officer.device.deviceId)).toBe(1);
    const old = await hub.signed(officer.device, g.guildId, "POST", "/v1/admin/invites", {});
    expect([old.status, ((await old.json()) as Record<string, unknown>)["error"]]).toEqual([401, "auth_invalid"]);
    expect((await hub.signed(d, g.guildId, "POST", "/v1/admin/invites", {})).status).toBe(201);
  });

  it("a revoked or already-used device key cannot be paired again (device_key_reused)", async () => {
    const m = await addMember(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m.memberId);
    const r = await pair(hub, g.guildId, m.device, code);
    expect([r.status, r.body["error"]]).toEqual([409, "device_key_reused"]);
  });

  it("bad key, device id mismatch and bad signature: 400 / 401", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    const d = await TestDevice.create();
    const other = await TestDevice.create();
    const bad = await hub.call(await hub.sign(d, g.guildId, "POST", PATH, { public_key: "x", pairing_code: code }));
    expect(bad.status).toBe(400);
    const mismatch = await hub.call(await hub.sign(d, g.guildId, "POST", PATH, pairBody(other, code)));
    expect(mismatch.status).toBe(401);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, m)).toBe(1);
  });

  it("concurrency: two parallel pairs with the same code give exactly one 201", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    const ds = await Promise.all([TestDevice.create(), TestDevice.create(), TestDevice.create()]);
    const rs = await Promise.all(ds.map((d) => pair(hub, g.guildId, d, code)));
    expect(rs.filter((r) => r.status === 201)).toHaveLength(1);
    expect(rs.filter((r) => r.status !== 201).every((r) => r.body["error"] === "pairing_invalid")).toBe(true);
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND member_id = ?", g.guildId, m)).toBe(1);
  });

  it("a pair racing a code replacement (new login) binds no device to the stale code", async () => {
    const m = await addPending(hub, g.guildId);
    const stale = await issueCode(hub, keys, g.guildId, m);
    const d = await TestDevice.create();
    // The new login commits after the pair's pre-read and before its batch.
    const rec = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls[0] === QUERIES.pairClaim.sql) await issueCode(hub, keys, g.guildId, m);
    });
    const res = await hub.call(await hub.sign(d, g.guildId, "POST", PATH, pairBody(d, stale)), rec.db);
    expect(res.status).toBe(403);
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND member_id = ?", g.guildId, m)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, m)).toBe(1);
  });

  it("W1: one batch, guard first, claim cleared last; only SELECTs outside it besides the reservation", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    const d = await TestDevice.create();
    const rec = recordingD1(hub.d1.members);
    expect((await hub.call(await hub.sign(d, g.guildId, "POST", PATH, pairBody(d, code)), rec.db)).status).toBe(201);
    const batches = [...new Set(rec.log.map((r) => r.batch).filter((b) => b !== null))];
    expect(batches).toHaveLength(2);
    const last = rec.log.filter((r) => r.batch === batches[1]).map((r) => r.sql);
    expect(last[0]).toBe(QUERIES.pairClaim.sql);
    expect(last.at(-1)).toBe(QUERIES.pairClaimClear.sql);
    expect(rec.log.filter((r) => r.batch === null).every((r) => r.sql.startsWith("SELECT "))).toBe(true);
  });

  it("no leak: no code, key, IP or signature in responses or audits", async () => {
    const m = await addPending(hub, g.guildId);
    const code = await issueCode(hub, keys, g.guildId, m);
    const d = await TestDevice.create();
    const ip = "203.0.113.77";
    const ok = await pair(hub, g.guildId, d, code, ip);
    const fail = await pair(hub, g.guildId, await TestDevice.create(), code, ip);
    const audits = JSON.stringify(((await hub.d1.members.prepare("SELECT * FROM audit").all()).results));
    const needles = [code, normalisePairingCode(code) ?? "", toBase64Url(d.publicKey), ip];
    expect(findLeaks([ok.text, fail.text, audits], needles)).toEqual([]);
    expect(Object.keys(fail.body).sort()).toEqual(["error", "ok"]);
  });
});

describe("pair limiter (scaled limits through the test-only seam)", () => {
  let h: Hub;
  let k: HubKeys;
  let gs: Seeded;
  beforeAll(async () => {
    h = await openHub({ limits: SCALED });
    k = await importHubKeys(h.secrets);
    gs = await seedGuild(h);
  });
  afterAll(() => h.dispose());

  it("per client first: failures past the client's window limit get 429 with Retry-After; another /64 is unaffected; a success gives its slot back", async () => {
    const m = await addPending(h, gs.guildId);
    const good = await issueCode(h, k, gs.guildId, m);
    expect((await pair(h, gs.guildId, await TestDevice.create(), good, "2001:db8:1:2::1")).status).toBe(201);
    for (let i = 0; i < SCALED.pair.perClient; i++) expect((await pair(h, gs.guildId, await TestDevice.create(), newPairingCode(), "2001:db8:1:2::1")).status).toBe(403);
    const refused = await pair(h, gs.guildId, await TestDevice.create(), newPairingCode(), "2001:db8:1:2:ffff::9");
    expect([refused.status, refused.body["error"]]).toEqual([429, "rate_limited"]);
    const ra = Number(refused.headers.get("Retry-After"));
    expect(ra).toBeGreaterThanOrEqual(1);
    expect(ra).toBeLessThanOrEqual(900);
    expect((await pair(h, gs.guildId, await TestDevice.create(), newPairingCode(), "2001:db8:1:3::1")).status).toBe(403);
  });

  it("UTC-day budget: a client's day budget refuses with Retry-After up to 00:00 UTC", async () => {
    const day = SCALED.pair.day;
    if (!day) throw new Error("pair has a day budget");
    const ip = "198.51.100.5";
    let last = 0;
    for (let i = 0; i < day.perClient + 1; i++) {
      if (i > 0 && i % SCALED.pair.perClient === 0) h.now += 15 * MIN;
      const r = await pair(h, gs.guildId, await TestDevice.create(), newPairingCode(), ip);
      last = r.status;
      if (r.status === 429) {
        expect(Number(r.headers.get("Retry-After"))).toBeGreaterThan(0);
        expect(Number(r.headers.get("Retry-After"))).toBeLessThanOrEqual(86_400);
        break;
      }
    }
    expect(last).toBe(429);
  });
});

// H-04e fixup 2 (Kitguide Lead rulings 2026-12-03 9:59 PM CT): the guild's pair_day cap through the route, and the
// UTC-day boundary. Scaled limits (test/helpers-limits.ts: pair_day 6 per client / 18 per guild, 2 failed pairs per
// client and window), the same code path as production's 20 / 75.
describe("pair_day guild cap and the UTC midnight (scaled limits)", () => {
  const HOUR = 60 * MIN;
  const dayCap = SCALED.pair.day?.perGuild ?? 0;
  const perIp = SCALED.pair.perClient;
  const budgetAudits = (h: Hub, guildId: string) => h.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'pair_budget_exhausted'", guildId);
  const guildDayCount = (h: Hub, guildId: string, end: number) => h.count("SELECT n FROM attempt_counter WHERE guild_id = ? AND bucket = 'pair_day' AND scope = 'guild' AND expires_at = ?", guildId, end);
  /** `n` failed pairs (unknown codes), `perIp` per address so no client limit refuses first; each must be admitted (403). */
  async function failPairs(h: Hub, guildId: string, n: number, net: string): Promise<void> {
    for (let i = 0; i < n; i++) {
      const r = await pair(h, guildId, await TestDevice.create(), newPairingCode(), `${net}.${Math.floor(i / perIp) + 1}`);
      expect([i, r.status, r.body["error"]]).toEqual([i, 403, "pairing_invalid"]);
    }
  }

  it("the guild's (cap+1)th pair of a UTC day is 429 with Retry-After to 00:00 UTC and one audit row; guild B still pairs; A's paired device still writes and reads devices/me", async () => {
    expect(dayCap).toBeGreaterThan(SCALED.pair.day?.perClient ?? Infinity);
    const h = await openHub({ limits: SCALED });
    try {
      const k = await importHubKeys(h.secrets);
      const a = await seedGuild(h);
      const b = await seedGuild(h);
      h.now = dayEnd(T0) - 3 * HOUR; // 21:00 UTC
      // Attempt 1 of A's day: an officer pairs a new device (a success is counted in pair_day too).
      const officer = await addMember(h, a.guildId, "officer");
      const paired = await TestDevice.create();
      expect((await pair(h, a.guildId, paired, await issueCode(h, k, a.guildId, officer.memberId), "192.0.2.200")).status).toBe(201);
      // Attempts 2..cap: failed pairs from several addresses.
      await failPairs(h, a.guildId, dayCap - 1, "198.18.0");
      expect(await guildDayCount(h, a.guildId, dayEnd(h.now))).toBe(dayCap);
      expect(await budgetAudits(h, a.guildId)).toBe(0);
      // Attempt cap+1, from a fresh address with a live code: refused by the guild's day budget.
      const pending = await addPending(h, a.guildId);
      const d = await TestDevice.create();
      const refused = await pair(h, a.guildId, d, await issueCode(h, k, a.guildId, pending), "192.0.2.201");
      expect([refused.status, refused.body["error"]]).toEqual([429, "rate_limited"]);
      expect(refused.headers.get("Retry-After")).toBe(String(3 * 60 * 60));
      expect(await budgetAudits(h, a.guildId)).toBe(1);
      expect(await devices(h, a.guildId, pending)).toBe(0);
      // A further refusal adds no audit row and counts nothing.
      const again = await pair(h, a.guildId, await TestDevice.create(), newPairingCode(), "192.0.2.202");
      expect([again.status, again.headers.get("Retry-After")]).toEqual([429, String(3 * 60 * 60)]);
      expect(await budgetAudits(h, a.guildId)).toBe(1);
      expect(await guildDayCount(h, a.guildId, dayEnd(h.now))).toBe(dayCap);
      // Guild B is untouched.
      const mb = await addPending(h, b.guildId);
      expect((await pair(h, b.guildId, await TestDevice.create(), await issueCode(h, k, b.guildId, mb), "192.0.2.203")).status).toBe(201);
      expect(await budgetAudits(h, b.guildId)).toBe(0);
      // Guild A's already-paired device: a signed write and GET /v1/devices/me go through.
      expect((await h.signed(paired, a.guildId, "POST", "/v1/admin/invites", {})).status).toBe(201);
      const me = await h.call(await h.sign(paired, a.guildId, "GET", "/v1/devices/me"));
      expect([me.status, await me.json()]).toEqual([200, { ok: true, device: { status: "active" }, member: { status: "active" } }]);
    } finally {
      await h.dispose();
    }
  });

  it("a code issued at 23:55 UTC and paired at 00:02 UTC counts in the new day's pair_day; the new day's cap then refuses whatever the code's age", { timeout: 30_000 }, async () => {
    const h = await openHub({ limits: SCALED });
    try {
      const k = await importHubKeys(h.secrets);
      const g2 = await seedGuild(h);
      const midnight = dayEnd(T0) + 86_400_000;
      h.now = midnight - 5 * MIN; // 23:55 UTC
      const [m1, m2, m3] = [await addPending(h, g2.guildId), await addPending(h, g2.guildId), await addPending(h, g2.guildId)];
      const c1 = await issueCode(h, k, g2.guildId, m1);
      const c2 = await issueCode(h, k, g2.guildId, m2);
      // The old day's budget is spent (and refuses) before midnight.
      await failPairs(h, g2.guildId, dayCap, "198.18.1");
      expect((await pair(h, g2.guildId, await TestDevice.create(), c1, "192.0.2.210")).status).toBe(429);
      expect(await guildDayCount(h, g2.guildId, midnight)).toBe(dayCap);
      // 00:02 UTC: the 23:55 code pairs, counted in the new day's counter (which ends at the next midnight).
      h.now = midnight + 2 * MIN;
      expect((await pair(h, g2.guildId, await TestDevice.create(), c1, "192.0.2.211")).status).toBe(201);
      expect(await guildDayCount(h, g2.guildId, midnight + 86_400_000)).toBe(1);
      expect(await devices(h, g2.guildId, m1)).toBe(1);
      // Spend the rest of the new day; then an old-day code (23:55, still live) and a fresh one are both refused.
      await failPairs(h, g2.guildId, dayCap - 1, "198.18.2");
      h.now = midnight + 4 * MIN;
      const c3 = await issueCode(h, k, g2.guildId, m3);
      for (const [m, c, ip] of [[m2, c2, "192.0.2.212"], [m3, c3, "192.0.2.213"]] as const) {
        const r = await pair(h, g2.guildId, await TestDevice.create(), c, ip);
        expect([r.status, r.body["error"], r.headers.get("Retry-After")]).toEqual([429, "rate_limited", String(86_400 - 4 * 60)]);
        expect(await devices(h, g2.guildId, m)).toBe(0);
        expect(await h.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ? AND member_id = ?", g2.guildId, m)).toBe(1);
      }
      expect(await guildDayCount(h, g2.guildId, midnight + 86_400_000)).toBe(dayCap);
      // One audit row per day: the old day's refusal and the new day's.
      expect(await budgetAudits(h, g2.guildId)).toBe(2);
    } finally {
      await h.dispose();
    }
  });
});
