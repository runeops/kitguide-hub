// H-04b acceptance on local D1 (miniflare): every signed write is authorized inside its own transaction and
// is single use.
//   (2) A change between the pre-read and the write (device revoked or replaced, signer suspended, officer or
//       owner demoted) is injected by a D1 wrapper just before the batch that carries the route's writes; the
//       write aborts and nothing is written.
//   (3) Identical requests at once: one success.  (4) Replay window, per-device timestamps, nonce lifetime.
//   (5) An abort in a later statement leaves nothing.  (6) Signature, path, body, window, signer state.
//   (7) Freeze (and, H-07b, closed: request_nonce_guard v2 lets only self_forget through).  (8) Approve only while pending.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CLOCK_WINDOW_MS, NONCE_TTL_MS, requireSigner, signedBatch, type SignedAction } from "../../src/auth/device-key.ts";
import { HttpError } from "../../src/http.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, addPending, MIN, openHub, recordingD1, seedGuild, TestDevice, type Hub, type Role, type Seeded, type TestMember } from "../helpers-hub.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

const INVITES = "/v1/admin/invites";
const APPROVE = "/v1/admin/approve";
const out = async (res: Response) => [res.status, await res.json()];
const fail = (status: number, code: string) => [status, { ok: false, error: code }];
const invites = (g: string) => hub.count("SELECT count(*) AS n FROM invite WHERE guild_id = ?", g);
const audits = (g: string) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g);
const auditsOf = (g: string, action: string) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = ?", g, action);
const nonces = (g: string, m?: string) => (m ? hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND member_id = ?", g, m) : hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g));
const statusOf = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT status FROM member WHERE guild_id = ? AND member_id = ?").bind(g, m).all<{ status: string }>()).results[0]?.status;
const setMember = (g: string, m: string, col: "status" | "role", v: string) => hub.raw(`UPDATE member SET ${col} = ? WHERE guild_id = ? AND member_id = ?`, v, g, m);
const revoke = (g: string, deviceId: string) => hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g, deviceId);
const setGuild = (g: string, status: string) => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g);

/** A signed request captured once, so it can be sent again byte for byte. */
interface Captured {
  readonly url: string;
  readonly method: string;
  readonly headers: [string, string][];
  readonly body: string;
}
async function capture(device: TestDevice, g: string, path: string, body: unknown, timestamp?: number): Promise<Captured> {
  const req = await hub.sign(device, g, "POST", path, body, timestamp === undefined ? {} : { timestamp });
  return { url: req.url, method: req.method, headers: [...req.headers.entries()], body: await req.text() };
}
const toRequest = (c: Captured) => new Request(c.url, { method: c.method, headers: c.headers, body: c.body });
const send = (c: Captured, db?: Parameters<Hub["call"]>[1]) => hub.call(toRequest(c), db);

/**
 * The member D1 with a hook that runs `change` once, immediately before the first batch that carries a write
 * other than the nonce guard and trim: the route's writes. (In a design that wrote in a separate round trip
 * after its check, this is the moment between them.)
 */
function racing(change: () => Promise<unknown>) {
  let armed = true;
  return recordingD1(hub.d1.members, async (sqls) => {
    if (armed && sqls.some((s) => !s.includes("request_nonce"))) {
      armed = false;
      await change();
    }
  });
}

describe("(2) a change between the pre-read and the write aborts the write", () => {
  let g: Seeded;
  beforeEach(async () => {
    g = await seedGuild(hub);
  });

  type Change = (s: TestMember) => Promise<unknown>;
  const replaced: Change = async (s) => {
    const fresh = await TestDevice.create();
    await revoke(g.guildId, s.device.deviceId);
    await hub.tenant.query({ guildId: g.guildId, memberId: s.memberId }, "deviceInsert", { device_id: fresh.deviceId, key_alg: "ed25519", public_key: fresh.publicKey, created_at: hub.now });
  };
  const CASES: [string, Role, unknown, Change, [number, string]][] = [
    ["device revoked", "officer", {}, (s) => revoke(g.guildId, s.device.deviceId), [401, "auth_invalid"]],
    ["device replaced (new device paired, old revoked)", "officer", {}, replaced, [401, "auth_invalid"]],
    ["signer suspended", "officer", {}, (s) => setMember(g.guildId, s.memberId, "status", "suspended"), [403, "member_suspended"]],
    ["officer demoted to member", "officer", {}, (s) => setMember(g.guildId, s.memberId, "role", "member"), [403, "forbidden_role"]],
    ["owner demoted to officer (officer invite needs the owner)", "owner", { role: "officer" }, (s) => setMember(g.guildId, s.memberId, "role", "officer"), [403, "forbidden_role"]],
  ];

  it.each(CASES)("invite: %s → its code; no invite, no audit, no nonce", async (_what, role, body, change, [status, code]) => {
    const s = await addMember(hub, g.guildId, role);
    const [i0, a0] = [await invites(g.guildId), await audits(g.guildId)];
    const c = await capture(s.device, g.guildId, INVITES, body);
    expect(await out(await send(c, racing(() => change(s)).db))).toEqual(fail(status, code));
    expect([await invites(g.guildId), await audits(g.guildId), await nonces(g.guildId, s.memberId)]).toEqual([i0, a0, 0]);
  });

  it.each(CASES.map(([what, role, , change, res]): [string, Role, Change, [number, string]] => [role === "owner" ? "owner demoted to member" : what, role, role === "owner" ? (s) => setMember(g.guildId, s.memberId, "role", "member") : change, res]))(
    "approve: %s → its code; the member stays pending, no audit, no nonce",
    async (_what, role, change, [status, code]) => {
      const s = await addMember(hub, g.guildId, role);
      const p = await addPending(hub, g.guildId);
      const a0 = await audits(g.guildId);
      const c = await capture(s.device, g.guildId, APPROVE, { member_id: p });
      expect(await out(await send(c, racing(() => change(s)).db))).toEqual(fail(status, code));
      expect([await statusOf(g.guildId, p), await audits(g.guildId), await nonces(g.guildId, s.memberId)]).toEqual(["pending", a0, 0]);
    },
  );

  it("control: nothing changes in between → the write succeeds", async () => {
    const s = await addMember(hub, g.guildId, "officer");
    const p = await addPending(hub, g.guildId);
    expect((await send(await capture(s.device, g.guildId, INVITES, {}), racing(() => Promise.resolve()).db)).status).toBe(201);
    expect((await send(await capture(s.device, g.guildId, APPROVE, { member_id: p }), racing(() => Promise.resolve()).db)).status).toBe(200);
    expect(await statusOf(g.guildId, p)).toBe("active");
  });

  it("approve: the subject is suspended in between → 409 member_suspended; stays suspended, no audit row", async () => {
    const p = await addPending(hub, g.guildId);
    const c = await capture(g.owner.device, g.guildId, APPROVE, { member_id: p });
    expect(await out(await send(c, racing(() => setMember(g.guildId, p, "status", "suspended")).db))).toEqual(fail(409, "member_suspended"));
    expect([await statusOf(g.guildId, p), await auditsOf(g.guildId, "member_approve")]).toEqual(["suspended", 0]);
  });

  it("approve: another officer approves in between → 409 already_active; exactly one approve row", async () => {
    const o = await addMember(hub, g.guildId, "officer");
    const p = await addPending(hub, g.guildId);
    const c = await capture(g.owner.device, g.guildId, APPROVE, { member_id: p });
    const other = async () => expect((await hub.signed(o.device, g.guildId, "POST", APPROVE, { member_id: p })).status).toBe(200);
    expect(await out(await send(c, racing(other).db))).toEqual(fail(409, "already_active"));
    expect([await statusOf(g.guildId, p), await auditsOf(g.guildId, "member_approve")]).toEqual(["active", 1]);
  });
});

describe("(3) identical requests: exactly one is accepted", () => {
  let g: Seeded;
  beforeAll(async () => {
    g = await seedGuild(hub);
  });

  it("the same signed invite sent again gets 401 auth_replayed and mints nothing", async () => {
    const c = await capture(g.owner.device, g.guildId, INVITES, {});
    const i0 = await invites(g.guildId);
    expect((await send(c)).status).toBe(201);
    expect(await out(await send(c))).toEqual(fail(401, "auth_replayed"));
    expect(await invites(g.guildId)).toBe(i0 + 1);
  });

  it("8 identical signed invites via Promise.all → 1 success, 7 auth_replayed, one invite and one audit row", async () => {
    const c = await capture(g.owner.device, g.guildId, INVITES, {});
    const [i0, a0] = [await invites(g.guildId), await audits(g.guildId)];
    const rs = await Promise.all(Array.from({ length: 8 }, () => send(c).then(out)));
    expect(rs.filter(([s]) => s === 201)).toHaveLength(1);
    expect(rs.filter(([s]) => s !== 201)).toEqual(Array.from({ length: 7 }, () => fail(401, "auth_replayed")));
    expect([await invites(g.guildId), await audits(g.guildId)]).toEqual([i0 + 1, a0 + 1]);
  });

  it("8 identical signed approves via Promise.all → 1 success, 7 auth_replayed, one approve row", async () => {
    const p = await addPending(hub, g.guildId);
    const c = await capture(g.owner.device, g.guildId, APPROVE, { member_id: p });
    const rs = await Promise.all(Array.from({ length: 8 }, () => send(c).then(out)));
    expect(rs.filter(([s]) => s === 200)).toHaveLength(1);
    expect(rs.filter(([s]) => s !== 200)).toEqual(Array.from({ length: 7 }, () => fail(401, "auth_replayed")));
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND subject_member_id = ?", g.guildId, p)).toBe(1);
  });

  it("a fresh signature (new timestamp) for the same action is a new request", async () => {
    const i0 = await invites(g.guildId);
    expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
    expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
    expect(await invites(g.guildId)).toBe(i0 + 2);
  });
});

describe("(4) replay window, per-device timestamps and nonce lifetime", () => {
  let g: Seeded;
  let start: number;
  beforeEach(async () => {
    start = hub.now;
    g = await seedGuild(hub);
  });
  const restore = () => {
    hub.now = start;
  };

  it("a replay 9 minutes after acceptance (still inside the window) is refused, even after the signer wrote again", async () => {
    try {
      // Signed 4.5 minutes ahead of the hub clock: inside the ±5 minute window from acceptance until +9.5 min.
      const ts = hub.now + 4.5 * MIN;
      const c = await capture(g.owner.device, g.guildId, INVITES, {}, ts);
      g.owner.device.lastSent = ts;
      expect((await send(c)).status).toBe(201);
      hub.now += 6 * MIN; // the signer's next write trims its expired rows
      expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
      hub.now += 3 * MIN; // +9 minutes after the first acceptance
      const i0 = await invites(g.guildId);
      expect(await out(await send(c))).toEqual(fail(401, "auth_replayed"));
      expect(await invites(g.guildId)).toBe(i0);
    } finally {
      restore();
    }
  });

  it("a different request reusing a device timestamp is refused (auth_replayed) and writes nothing", async () => {
    const p = await addPending(hub, g.guildId);
    const ts = g.owner.device.nextTimestamp(hub.now);
    expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {}, { timestamp: ts })).status).toBe(201);
    const [i0, a0] = [await invites(g.guildId), await audits(g.guildId)];
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", INVITES, { role: "officer" }, { timestamp: ts }))).toEqual(fail(401, "auth_replayed"));
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", APPROVE, { member_id: p }, { timestamp: ts }))).toEqual(fail(401, "auth_replayed"));
    expect([await invites(g.guildId), await audits(g.guildId), await statusOf(g.guildId, p)]).toEqual([i0, a0, "pending"]);
  });

  it("another device may use the same timestamp (the rule is per device)", async () => {
    const o = await addMember(hub, g.guildId, "officer");
    const ts = Math.max(hub.now, g.owner.device.lastSent, o.device.lastSent) + 1;
    expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {}, { timestamp: ts })).status).toBe(201);
    expect((await hub.signed(o.device, g.guildId, "POST", INVITES, {}, { timestamp: ts })).status).toBe(201);
  });

  it("nonce rows live at least 10 minutes (15) and the signer's next write trims them after expiry", async () => {
    try {
      const t0 = hub.now;
      expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
      const row = (await hub.d1.members.prepare("SELECT created_at, expires_at FROM request_nonce WHERE guild_id = ?").bind(g.guildId).all<{ created_at: number; expires_at: number }>()).results;
      expect(row).toEqual([{ created_at: t0, expires_at: t0 + NONCE_TTL_MS }]);
      expect(NONCE_TTL_MS).toBeGreaterThanOrEqual(2 * CLOCK_WINDOW_MS);
      hub.now = t0 + NONCE_TTL_MS; // not yet expired (trim deletes expires_at < now)
      expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
      expect(await nonces(g.guildId)).toBe(2);
      hub.now = t0 + NONCE_TTL_MS + 1;
      expect((await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {})).status).toBe(201);
      const left = (await hub.d1.members.prepare("SELECT created_at FROM request_nonce WHERE guild_id = ? ORDER BY created_at").bind(g.guildId).all<{ created_at: number }>()).results;
      expect(left.map((r) => r.created_at)).toEqual([t0 + NONCE_TTL_MS, t0 + NONCE_TTL_MS + 1]);
    } finally {
      restore();
    }
  });

  it("the schema refuses a nonce row that would live less than 10 or more than 15 minutes", async () => {
    const ins = (life: number) => hub.raw("INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, randomblob(32), ?, 'invite_member', 'officer', 'active', 'refuse', ?, ?)", g.guildId, g.owner.memberId, g.owner.device.deviceId, hub.now + life, hub.now, hub.now + life).then(() => "ok", (e: unknown) => String(e));
    expect(await ins(10 * MIN - 1)).toMatch(/CHECK constraint failed/);
    expect(await ins(15 * MIN + 1)).toMatch(/CHECK constraint failed/);
    expect(await ins(10 * MIN)).toBe("ok");
    expect(await ins(15 * MIN)).toBe("ok");
  });
});

describe("(5) an abort in a later statement of the batch", () => {
  let g: Seeded;
  beforeEach(async () => {
    g = await seedGuild(hub);
  });

  it("route: approve of an active member aborts at the audit row → no nonce row; its replay gets the same error", async () => {
    const m = await addMember(hub, g.guildId);
    const c = await capture(g.owner.device, g.guildId, APPROVE, { member_id: m.memberId });
    expect(await out(await send(c))).toEqual(fail(409, "already_active"));
    expect([await nonces(g.guildId), await audits(g.guildId)]).toEqual([0, 0]);
    expect(await out(await send(c))).toEqual(fail(409, "already_active"));
  });

  it("signedBatch: a CHECK failure in statement 3 rolls back the guard row and statement 2; a retry fails the same way", async () => {
    const deps = await hub.deps();
    const signer = await requireSigner(await hub.sign(g.owner.device, g.guildId, "POST", INVITES, {}), deps);
    const bad = signedBatch(deps, signer, "invite_member", { guildId: g.guildId }, [
      ["auditInsert", { at: hub.now, actor_member_id: signer.memberId, action: "invite_create", subject_member_id: null }],
      ["inviteInsert", { invite_id: newId(), code_hash: new Uint8Array(32), role: "member", created_by: signer.memberId, created_at: hub.now, expires_at: hub.now + 31 * 24 * 60 * MIN }],
    ]);
    const err = await bad.catch((e: unknown) => e);
    expect(err).not.toBeInstanceOf(HttpError);
    expect(String(err)).toMatch(/CHECK constraint failed/);
    expect([await nonces(g.guildId), await audits(g.guildId), await invites(g.guildId)]).toEqual([0, 0, 0]);
    const again = await signedBatch(deps, signer, "invite_member", { guildId: g.guildId }, [["inviteInsert", { invite_id: newId(), code_hash: new Uint8Array(32), role: "member", created_by: signer.memberId, created_at: hub.now, expires_at: hub.now + 31 * 24 * 60 * MIN }]]).catch((e: unknown) => e);
    expect(String(again)).toMatch(/CHECK constraint failed/);
  });
});

describe("(6) signature, path, body, window and signer state", () => {
  let g: Seeded;
  beforeAll(async () => {
    g = await seedGuild(hub);
  });

  it("a wrong key, path or body is 401 auth_invalid and writes nothing", async () => {
    const other = await addMember(hub, g.guildId, "officer");
    const i0 = await invites(g.guildId);
    // Signed by the owner's key, sent as the officer's device.
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {}, { headerDeviceId: other.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    // Signed for approve, sent to invites.
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", APPROVE, {}, { sendPath: INVITES }))).toEqual(fail(401, "auth_invalid"));
    // Signed over {}, sent with another body.
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {}, { sendBody: '{"role":"officer"}' }))).toEqual(fail(401, "auth_invalid"));
    expect([await invites(g.guildId), await nonces(g.guildId)]).toEqual([i0, 0]);
  });

  it.each([
    ["stale", -CLOCK_WINDOW_MS - 1],
    ["future", CLOCK_WINDOW_MS + 1],
  ])("a %s timestamp is 401 auth_stale with the hub's Date header, echoing nothing", async (_what, offset) => {
    const ts = hub.now + offset;
    const res = await hub.signed(g.owner.device, g.guildId, "POST", INVITES, {}, { timestamp: ts });
    expect(res.status).toBe(401);
    expect(res.headers.get("Date")).toBe(new Date(hub.now).toUTCString());
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const text = await res.text();
    expect(text).toBe('{"ok":false,"error":"auth_stale"}');
  });

  it("timestamps exactly at the window edges are accepted", async () => {
    const d = (await addMember(hub, g.guildId, "officer")).device;
    expect((await hub.signed(d, g.guildId, "POST", INVITES, {}, { timestamp: hub.now - CLOCK_WINDOW_MS })).status).toBe(201);
    expect((await hub.signed(d, g.guildId, "POST", INVITES, {}, { timestamp: hub.now + CLOCK_WINDOW_MS })).status).toBe(201);
  });

  it("missing or malformed signing headers are 401 auth_missing", async () => {
    const req = await hub.sign(g.owner.device, g.guildId, "POST", INVITES, {});
    for (const h of ["Kitguide-Guild", "Kitguide-Device", "Kitguide-Timestamp", "Kitguide-Signature"]) {
      const headers = new Headers(req.headers);
      headers.delete(h);
      expect([h, await out(await hub.call(new Request(req.url, { method: "POST", headers, body: "{}" })))]).toEqual([h, fail(401, "auth_missing")]);
    }
  });

  it("a body over 4096 bytes is 413 body_too_large", async () => {
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", INVITES, { role: "x".repeat(5000) }))).toEqual(fail(413, "body_too_large"));
  });

  it("a malformed body is 400 bad_request and uses no nonce", async () => {
    const n0 = await nonces(g.guildId);
    for (const body of [{ role: "owner" }, { role: "member", extra: 1 }, []]) {
      expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", INVITES, body))).toEqual(fail(400, "bad_request"));
    }
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", APPROVE, { member_id: "Some Name" }))).toEqual(fail(400, "bad_request"));
    expect(await nonces(g.guildId)).toBe(n0);
  });

  it.each<[string, () => Promise<{ device: TestDevice; guildId: string }>, [number, string]]>([
    ["a pending signer", async () => ({ device: (await addMember(hub, g.guildId, "officer", "pending")).device, guildId: g.guildId }), [403, "member_pending"]],
    ["a suspended signer", async () => ({ device: (await addMember(hub, g.guildId, "officer", "suspended")).device, guildId: g.guildId }), [403, "member_suspended"]],
    ["a plain member", async () => ({ device: (await addMember(hub, g.guildId, "member")).device, guildId: g.guildId }), [403, "forbidden_role"]],
    ["a signer with no device", async () => ({ device: await TestDevice.create(), guildId: g.guildId }), [401, "auth_invalid"]],
    ["a revoked device", async () => {
      const m = await addMember(hub, g.guildId, "officer");
      await revoke(g.guildId, m.device.deviceId);
      return { device: m.device, guildId: g.guildId };
    }, [401, "auth_invalid"]],
    ["another guild's officer", async () => {
      const other = await seedGuild(hub);
      return { device: other.owner.device, guildId: g.guildId };
    }, [401, "auth_invalid"]],
  ])("invite by %s fails and writes nothing", async (_what, make, [status, code]) => {
    const s = await make();
    const i0 = await invites(g.guildId);
    expect(await out(await hub.signed(s.device, s.guildId, "POST", INVITES, {}))).toEqual(fail(status, code));
    expect(await invites(g.guildId)).toBe(i0);
  });

  it("only the owner may invite an officer; the officer invite is stored as a hash with a 7-day expiry", async () => {
    const o = await addMember(hub, g.guildId, "officer");
    expect(await out(await hub.signed(o.device, g.guildId, "POST", INVITES, { role: "officer" }))).toEqual(fail(403, "forbidden_role"));
    const res = await hub.signed(g.owner.device, g.guildId, "POST", INVITES, { role: "officer" });
    const body = (await res.json()) as { invite_id: string; invite_code: string; role: string; expires_at: number };
    expect([res.status, body.role, body.expires_at]).toEqual([201, "officer", hub.now + 7 * 24 * 60 * MIN]);
    expect(body.invite_code).toMatch(/^[A-Za-z0-9_-]{22}$/);
    const row = (await hub.d1.members.prepare("SELECT role, created_by, typeof(code_hash) AS t, length(code_hash) AS n FROM invite WHERE guild_id = ? AND invite_id = ?").bind(g.guildId, body.invite_id).all()).results;
    expect(row).toEqual([{ role: "officer", created_by: g.owner.memberId, t: "blob", n: 32 }]);
  });
});

describe("(7) freeze", () => {
  let g: Seeded;
  let officer: TestMember;
  beforeEach(async () => {
    g = await seedGuild(hub);
    officer = await addMember(hub, g.guildId, "officer");
    await setGuild(g.guildId, "frozen");
  });

  /** Run `action` through signedBatch for a signer, with no route writes (H-07 / H-08 add theirs). */
  const viaGuard = async (s: TestMember, action: SignedAction) => {
    const deps = await hub.deps();
    const signer = await requireSigner(await hub.sign(s.device, g.guildId, "POST", "/v1/test-only", {}), deps);
    return signedBatch(deps, signer, action, { guildId: g.guildId }, []).then(() => "ok", (e: unknown) => (e instanceof HttpError ? e.code : `threw: ${String(e)}`));
  };
  const refusals = () => auditsOf(g.guildId, "frozen_write_refused");

  it("invite and approve are refused with 403 guild_frozen; each refusal leaves one audit row and nothing else", async () => {
    const p = await addPending(hub, g.guildId);
    expect(await out(await hub.signed(officer.device, g.guildId, "POST", INVITES, {}))).toEqual(fail(403, "guild_frozen"));
    expect(await out(await hub.signed(officer.device, g.guildId, "POST", APPROVE, { member_id: p }))).toEqual(fail(403, "guild_frozen"));
    expect([await invites(g.guildId), await statusOf(g.guildId, p), await nonces(g.guildId), await refusals(), await audits(g.guildId)]).toEqual([0, "pending", 0, 2, 2]);
    const rows = (await hub.d1.members.prepare("SELECT * FROM audit WHERE guild_id = ?").bind(g.guildId).all<Record<string, unknown>>()).results;
    for (const r of rows) {
      expect(Object.keys(r).sort()).toEqual(["action", "actor_member_id", "at", "audit_id", "guild_id", "subject_member_id"]);
      expect(r).toMatchObject({ action: "frozen_write_refused", actor_member_id: officer.memberId, subject_member_id: null, at: hub.now });
    }
  });

  it("a refused request replayed, or sent 8 times at once, is refused every time and audited once", async () => {
    const c = await capture(officer.device, g.guildId, INVITES, {});
    const rs = await Promise.all(Array.from({ length: 8 }, () => send(c).then(out)));
    expect(rs).toEqual(Array.from({ length: 8 }, () => fail(403, "guild_frozen")));
    expect(await out(await send(c))).toEqual(fail(403, "guild_frozen"));
    expect(await refusals()).toBe(1);
  });

  it.each<[string, "active" | "pending" | "suspended"]>([
    ["an active", "active"],
    ["a pending", "pending"],
    ["a suspended", "suspended"],
  ])("self_forget by %s member passes the guard (freeze-exempt)", async (_what, status) => {
    const m = await addMember(hub, g.guildId, "member", status);
    expect(await viaGuard(m, "self_forget")).toBe("ok");
    expect([await nonces(g.guildId, m.memberId), await refusals()]).toEqual([1, 0]);
  });

  it("unfreeze by an officer passes the guard; by a plain member it is forbidden_role, not a freeze refusal", async () => {
    expect(await viaGuard(officer, "unfreeze")).toBe("ok");
    expect(await viaGuard(await addMember(hub, g.guildId, "member"), "unfreeze")).toBe("forbidden_role");
    expect(await refusals()).toBe(0);
  });

  it("self_forget by a revoked device still fails (auth_invalid), and is not audited as a freeze refusal", async () => {
    const m = await addMember(hub, g.guildId, "member", "suspended");
    const deps = await hub.deps();
    const signer = await requireSigner(await hub.sign(m.device, g.guildId, "POST", "/v1/test-only", {}), deps);
    await revoke(g.guildId, m.device.deviceId);
    expect(await signedBatch(deps, signer, "self_forget", { guildId: g.guildId }, []).catch((e: unknown) => (e as HttpError).code)).toBe("auth_invalid");
    expect([await nonces(g.guildId), await refusals()]).toEqual([0, 0]);
  });

  it("a write already past its pre-read when the guild freezes is refused and audited", async () => {
    await setGuild(g.guildId, "active");
    const c = await capture(officer.device, g.guildId, INVITES, {});
    expect(await out(await send(c, racing(() => setGuild(g.guildId, "frozen")).db))).toEqual(fail(403, "guild_frozen"));
    expect([await invites(g.guildId), await refusals()]).toEqual([0, 1]);
  });

  it("a closed guild refuses every signed write (guild_closed) but self_forget (H-07b, request_nonce_guard v2), with no refusal audit", async () => {
    await setGuild(g.guildId, "closed");
    expect(await out(await hub.signed(officer.device, g.guildId, "POST", INVITES, {}))).toEqual(fail(403, "guild_closed"));
    for (const action of ["unfreeze", "invite_member", "member_approve", "upload", "heartbeat", "consent_grant", "consent_revoke", "member_remove"] as const) expect([action, await viaGuard(officer, action)]).toEqual([action, "guild_closed"]);
    expect(await audits(g.guildId)).toBe(0);
  });

  it.each<[string, "active" | "pending" | "suspended"]>([
    ["an active", "active"],
    ["a pending", "pending"],
    ["a suspended", "suspended"],
  ])("in a closed guild, self_forget by %s member passes the guard (H-07b, v2); a revoked device is still auth_invalid", async (_what, status) => {
    await setGuild(g.guildId, "closed");
    const m = await addMember(hub, g.guildId, "member", status);
    expect(await viaGuard(m, "self_forget")).toBe("ok");
    expect(await viaGuard(m, "consent_grant")).toBe("guild_closed");
    // Revoked after the signed pre-read: the guard's device check still refuses inside the batch.
    const deps = await hub.deps();
    const signer = await requireSigner(await hub.sign(m.device, g.guildId, "POST", "/v1/test-only", {}), deps);
    await revoke(g.guildId, m.device.deviceId);
    expect(await signedBatch(deps, signer, "self_forget", { guildId: g.guildId }, []).catch((e: unknown) => (e as HttpError).code)).toBe("auth_invalid");
    expect(await audits(g.guildId)).toBe(0);
  });

  it("in an active guild, a pending member may self_forget but not invite", async () => {
    await setGuild(g.guildId, "active");
    const m = await addMember(hub, g.guildId, "officer", "pending");
    expect(await viaGuard(m, "self_forget")).toBe("ok");
    expect(await viaGuard(m, "invite_member")).toBe("member_pending");
  });
});

describe("(8) approve only while pending", () => {
  let g: Seeded;
  beforeEach(async () => {
    g = await seedGuild(hub);
  });

  it.each<[string, (g: Seeded) => Promise<string>, [number, string], string | undefined]>([
    ["an active member", async (s) => (await addMember(hub, s.guildId)).memberId, [409, "already_active"], "active"],
    ["a suspended member", async (s) => (await addMember(hub, s.guildId, "member", "suspended")).memberId, [409, "member_suspended"], "suspended"],
    ["a missing member", () => Promise.resolve(newId()), [404, "member_not_found"], undefined],
    ["a member of another guild", async () => addPending(hub, (await seedGuild(hub)).guildId), [404, "member_not_found"], undefined],
  ])("approve of %s fails and writes nothing", async (_what, make, [status, code], after) => {
    const m = await make(g);
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", APPROVE, { member_id: m }))).toEqual(fail(status, code));
    expect([await statusOf(g.guildId, m), await audits(g.guildId), await nonces(g.guildId)]).toEqual([after, 0, 0]);
  });

  it("approve of a pending member: 200, active, one approve row naming actor and subject", async () => {
    const p = await addPending(hub, g.guildId);
    expect(await out(await hub.signed(g.owner.device, g.guildId, "POST", APPROVE, { member_id: p }))).toEqual([200, { ok: true, member_id: p, status: "active" }]);
    const rows = (await hub.d1.members.prepare("SELECT actor_member_id, action, subject_member_id FROM audit WHERE guild_id = ?").bind(g.guildId).all()).results;
    expect(rows).toEqual([{ actor_member_id: g.owner.memberId, action: "member_approve", subject_member_id: p }]);
  });

  it("4 officers approve the same member at once → exactly one success, the rest 409 already_active, one approve row", async () => {
    const officers = await Promise.all(Array.from({ length: 4 }, () => addMember(hub, g.guildId, "officer")));
    const p = await addPending(hub, g.guildId);
    const reqs = await Promise.all(officers.map((o) => hub.sign(o.device, g.guildId, "POST", APPROVE, { member_id: p })));
    const rs = await Promise.all(reqs.map((r) => hub.call(r).then(out)));
    expect(rs.filter(([s]) => s === 200)).toHaveLength(1);
    expect(rs.filter(([s]) => s !== 200)).toEqual(Array.from({ length: 3 }, () => fail(409, "already_active")));
    expect([await statusOf(g.guildId, p), await auditsOf(g.guildId, "member_approve"), await nonces(g.guildId)]).toEqual(["active", 1, 1]);
  });
});
