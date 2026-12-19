// H-04e: signed GET /v1/devices/me, and the H-04 acceptance (G1-SLICES "H-04 Enroll") end to end through the routes:
// officer invite -> enroll start -> fake Discord -> callback -> pairing code -> pair -> signed requests, with the fake
// IdP, throwaway keys and codes made at run time, local D1 and no network (openHub's dispose fails on a fetch).
// "Unapproved member cannot upload": upload is H-05, so the approved-only signed write used here is the officer invite
// (POST /v1/admin/invites needs an ACTIVE officer); a pending officer enrolled from an officer invite is refused.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { INVITE_TTL_MS } from "../../src/auth/invite.ts";
import { LIMITS } from "../../src/auth/rate-limit.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import { SIGNED_READ_ROUTES } from "../../src/index.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { addMember, callbackRequest, createInvite, findLeaks, HOST, MIN, openHub, post, recordingD1, seedGuild, TestDevice, type Hub, type Seeded } from "../helpers-hub.ts";

const ME = "/v1/devices/me";
const PAIR = "/v1/devices/pair";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

interface Answer {
  readonly status: number;
  readonly body: Record<string, unknown>;
  readonly text: string;
  readonly headers: Headers;
}
const answer = async (req: Request): Promise<Answer> => {
  const res = await hub.call(req);
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text) as Record<string, unknown>, text, headers: res.headers };
};
const me = async (d: TestDevice, guildId: string, opts = {}) => answer(await hub.sign(d, guildId, "GET", ME, undefined, opts));
const err = (code: string) => ({ ok: false, error: code });

let ip = 0;
const nextIp = () => `203.0.113.${(++ip % 250) + 1}`;
/** A start from a fresh client address; returns the raw response too (the authorize URL carries the scopes). */
async function start(guildId: string, opts: { inviteCode?: string; linkedRoles?: boolean; ip?: string } = {}) {
  const body: Record<string, unknown> = { guild_id: guildId };
  if (opts.inviteCode !== undefined) body["invite_code"] = opts.inviteCode;
  if (opts.linkedRoles !== undefined) body["linked_roles"] = opts.linkedRoles;
  const res = await answer(post(opts.inviteCode === undefined ? "/v1/login/start" : "/v1/enroll/start", body, { "CF-Connecting-IP": opts.ip ?? nextIp() }));
  if (res.status !== 200) return { res, state: "", cookie: "", scope: "" };
  const url = new URL(String(res.body["authorize_url"]));
  const cookie = /^__Host-kg_oauth=([^;]+);/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
  return { res, state: url.searchParams.get("state") ?? "", cookie, scope: url.searchParams.get("scope") ?? "" };
}

/** Enroll (invite) or login (no invite) through start, the fake Discord consent and the callback. */
async function oauth(g: Seeded, discordId: string, opts: { inviteCode?: string; linkedRoles?: boolean } = {}) {
  const s = await start(g.guildId, opts);
  expect(s.res.status).toBe(200);
  const grant = hub.idp.consent(discordId, opts.linkedRoles === true ? "identify_linked_roles" : "identify");
  const cb = await answer(callbackRequest({ code: grant.code, state: s.state }, s.cookie));
  return { ...s, grant, cb };
}

async function pair(d: TestDevice, guildId: string, code: string): Promise<Answer> {
  return answer(await hub.sign(d, guildId, "POST", PAIR, { public_key: toBase64Url(d.publicKey), pairing_code: code }));
}

/** Every row of every member-D1 table as text (BLOBs as hex and latin1). */
async function dumpMembers(): Promise<string> {
  const tables = (await hub.d1.members.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all<{ name: string }>()).results;
  const out: string[] = [];
  for (const { name } of tables) {
    for (const row of (await hub.d1.members.prepare(`SELECT * FROM ${name}`).all()).results) {
      for (const v of Object.values(row)) {
        if (Array.isArray(v) || v instanceof ArrayBuffer) {
          const b = Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : (v as number[]));
          out.push(b.toString("hex"), b.toString("latin1"));
        } else out.push(String(v));
      }
    }
  }
  return out.join("\n");
}

const writesBy = (log: ReturnType<typeof recordingD1>["log"]) => log.filter((r) => r.batch !== null || !/^SELECT /.test(r.sql));

describe("GET /v1/devices/me", () => {
  it("is mounted as a signed read: GET only", async () => {
    // H-06a adds GET /v1/me (test/integration/me.test.ts) next to it.
    expect(Object.entries(SIGNED_READ_ROUTES).map(([p, [m, h]]) => [p, m, h.name])).toEqual([[ME, "GET", "deviceMe"], ["/v1/me", "GET", "readMe"], ["/v1/guild/addons", "GET", "readGuildAddons"], ["/v1/me/characters", "GET", "readCharacters"], ["/v1/admin/characters", "GET", "readCharacterQueue"]]);
    const g = await seedGuild(hub);
    const res = await answer(await hub.sign(g.owner.device, g.guildId, "POST", ME, {}));
    expect([res.status, res.headers.get("Allow")]).toEqual([405, "GET"]);
  });

  it("active device: exactly {ok, device:{status}, member:{status}}, no-store; two reads, no write; a copy inside the window answers the same", async () => {
    const g = await seedGuild(hub);
    const req = await hub.sign(g.owner.device, g.guildId, "GET", ME);
    const copy = req.clone();
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(req, rec.db);
    expect([res.status, await res.json()]).toEqual([200, { ok: true, device: { status: "active" }, member: { status: "active" } }]);
    expect(res.headers.get("Cache-Control")).toContain("no-store");
    expect(rec.log.map((r) => r.sql.split(" FROM ")[1]?.split(" ")[0])).toEqual(["device", "member"]);
    expect(writesBy(rec.log)).toEqual([]);
    expect(rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)).toBe(0);
    // A signed read consumes no request_nonce row: the same bytes again get the same answer (documented).
    expect((await answer(copy)).body).toEqual({ ok: true, device: { status: "active" }, member: { status: "active" } });
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g.guildId)).toBe(0);
  });

  it("reports the member's status: pending, suspended", async () => {
    const g = await seedGuild(hub);
    for (const status of ["pending", "suspended"] as const) {
      const m = await addMember(hub, g.guildId, "member", status);
      expect((await me(m.device, g.guildId)).body).toEqual({ ok: true, device: { status: "active" }, member: { status } });
    }
  });

  it("revoked device: still proves its stored key and learns it is revoked (nothing about the member); a bad signature on it is auth_invalid", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    const r = await me(m.device, g.guildId);
    expect([r.status, r.body]).toEqual([200, { ok: true, device: { status: "revoked" } }]);
    const forged = await TestDevice.create();
    const f = await me(forged, g.guildId, { headerDeviceId: m.device.deviceId });
    expect([f.status, f.body]).toEqual([401, err("auth_invalid")]);
  });

  it("unknown key, bad signature, another guild's id, missing and stale headers, a query string", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    const unknown = await TestDevice.create();
    expect(await me(unknown, a.guildId).then((r) => [r.status, r.body])).toEqual([401, err("auth_invalid")]);
    // A device of guild A naming guild B (signed for B): B has no such device; nothing about B comes back.
    const cross = await me(a.owner.device, b.guildId);
    expect([cross.status, cross.body]).toEqual([401, err("auth_invalid")]);
    // Signed for A, header says B: the signature is over A, so B's lookup cannot help either.
    expect((await me(a.owner.device, a.guildId, { headerGuildId: b.guildId })).body).toEqual(err("auth_invalid"));
    expect((await me(a.owner.device, a.guildId, { headerDeviceId: b.owner.device.deviceId })).body).toEqual(err("auth_invalid"));
    const stale = await me(a.owner.device, a.guildId, { timestamp: hub.now - 6 * MIN });
    expect([stale.status, stale.body, stale.headers.get("Date")]).toEqual([401, err("auth_stale"), new Date(hub.now).toUTCString()]);
    expect(await answer(new Request(`${HOST}${ME}`)).then((r) => [r.status, r.body])).toEqual([401, err("auth_missing")]);
    const q = await answer(await hub.sign(a.owner.device, a.guildId, "GET", `${ME}?member=x`));
    expect([q.status, q.body]).toEqual([400, err("bad_request")]);
    for (const r of [cross]) expect(findLeaks([r.text, JSON.stringify([...r.headers.entries()])], [a.guildId, b.guildId, a.owner.device.deviceId, a.owner.memberId, b.owner.memberId])).toEqual([]);
  });
});

describe("H-04 acceptance end to end (fake IdP, throwaway keys)", () => {
  it("full enrollment and the App's lost-201 flow: pair succeeds, response dropped, devices/me with the new key says active, a re-sent pair creates nothing", async () => {
    const g = await seedGuild(hub);
    const invite = await createInvite(hub, g);
    const discordId = fakeSnowflake();
    const { cb } = await oauth(g, discordId, { inviteCode: invite.code });
    expect([cb.status, cb.body["status"]]).toEqual([200, "pending"]);
    const memberId = String(cb.body["member_id"]);
    const code = String(cb.body["pairing_code"]);
    const d = await TestDevice.create();
    // Before pairing, the new key is not a device: the App sees "not paired".
    expect((await me(d, g.guildId)).body).toEqual(err("auth_invalid"));
    const lost = await pair(d, g.guildId, code); // the 201 is "lost": the App never reads it
    expect(lost.status).toBe(201);
    const after = await me(d, g.guildId);
    expect([after.status, after.body]).toEqual([200, { ok: true, device: { status: "active" }, member: { status: "pending" } }]);
    const devicesBefore = await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ?", g.guildId);
    const auditBefore = await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g.guildId);
    const again = await pair(d, g.guildId, code);
    expect([again.status, again.body]).toEqual([403, err("pairing_invalid")]);
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ?", g.guildId)).toBe(devicesBefore);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g.guildId)).toBe(auditBefore);
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND member_id = ? AND revoked_at IS NULL", g.guildId, memberId)).toBe(1);
    expect((await me(d, g.guildId)).body).toEqual({ ok: true, device: { status: "active" }, member: { status: "pending" } });
  });

  it("a forwarded invite alone grants nothing: no member, no device, no signed access, and it is not a pairing code", async () => {
    const g = await seedGuild(hub);
    const invite = await createInvite(hub, g);
    const members = await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ?", g.guildId);
    // The recipient of a forwarded invite (or of a forwarded authorize link) without the starting browser's cookie.
    const s = await start(g.guildId, { inviteCode: invite.code });
    const grant = hub.idp.consent(fakeSnowflake(), "identify");
    expect((await answer(callbackRequest({ code: grant.code, state: s.state }))).body).toEqual(err("oauth_state_invalid"));
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ?", g.guildId)).toBe(members);
    const d = await TestDevice.create();
    expect((await pair(d, g.guildId, invite.code)).body).toEqual(err("pairing_invalid"));
    expect((await me(d, g.guildId)).body).toEqual(err("auth_invalid"));
    expect((await answer(await hub.sign(d, g.guildId, "POST", "/v1/admin/invites", {}))).body).toEqual(err("auth_invalid"));
    expect(await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ?", g.guildId)).toBe(1); // the owner's
  });

  it("invite reuse and expiry fail", async () => {
    const g = await seedGuild(hub);
    const used = await createInvite(hub, g);
    expect((await oauth(g, fakeSnowflake(), { inviteCode: used.code })).cb.status).toBe(200);
    const reuse = await start(g.guildId, { inviteCode: used.code });
    expect([reuse.res.status, reuse.res.body]).toEqual([403, err("invite_invalid")]);
    const old = await createInvite(hub, g);
    hub.now += INVITE_TTL_MS;
    try {
      const expired = await start(g.guildId, { inviteCode: old.code });
      expect([expired.res.status, expired.res.body]).toEqual([403, err("invite_invalid")]);
    } finally {
      hub.now -= INVITE_TTL_MS;
    }
  });

  it("an unapproved (pending) member cannot make an approved-only signed write; after approval the same member can", async () => {
    const g = await seedGuild(hub);
    const invite = await createInvite(hub, g, "officer");
    const { cb } = await oauth(g, fakeSnowflake(), { inviteCode: invite.code });
    const memberId = String(cb.body["member_id"]);
    const d = await TestDevice.create();
    expect((await pair(d, g.guildId, String(cb.body["pairing_code"]))).status).toBe(201);
    const refused = await answer(await hub.sign(d, g.guildId, "POST", "/v1/admin/invites", {}));
    expect([refused.status, refused.body]).toEqual([403, err("member_pending")]);
    expect(await hub.count("SELECT count(*) AS n FROM invite WHERE guild_id = ? AND created_by = ?", g.guildId, memberId)).toBe(0);
    expect((await answer(await hub.sign(g.owner.device, g.guildId, "POST", "/v1/admin/approve", { member_id: memberId }))).status).toBe(200);
    expect((await answer(await hub.sign(d, g.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(201);
    expect((await me(d, g.guildId)).body).toEqual({ ok: true, device: { status: "active" }, member: { status: "active" } });
  });

  it("replacing a device invalidates the old one: a new login and pair revoke it; it gets auth_invalid on writes and learns it is revoked", async () => {
    const g = await seedGuild(hub);
    const officerInvite = await createInvite(hub, g, "officer");
    const discordId = fakeSnowflake();
    const first = await oauth(g, discordId, { inviteCode: officerInvite.code });
    const memberId = String(first.cb.body["member_id"]);
    const oldPc = await TestDevice.create();
    expect((await pair(oldPc, g.guildId, String(first.cb.body["pairing_code"]))).status).toBe(201);
    expect((await answer(await hub.sign(g.owner.device, g.guildId, "POST", "/v1/admin/approve", { member_id: memberId }))).status).toBe(200);
    expect((await answer(await hub.sign(oldPc, g.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(201);
    const login = await oauth(g, discordId);
    expect([login.cb.status, login.cb.body["member_id"], login.cb.body["status"]]).toEqual([200, memberId, "active"]);
    const newPc = await TestDevice.create();
    expect((await pair(newPc, g.guildId, String(login.cb.body["pairing_code"]))).status).toBe(201);
    const stale = await answer(await hub.sign(oldPc, g.guildId, "POST", "/v1/admin/invites", {}));
    expect([stale.status, stale.body]).toEqual([401, err("auth_invalid")]);
    expect((await me(oldPc, g.guildId)).body).toEqual({ ok: true, device: { status: "revoked" } });
    expect((await me(newPc, g.guildId)).body).toEqual({ ok: true, device: { status: "active" }, member: { status: "active" } });
    expect((await answer(await hub.sign(newPc, g.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(201);
  });

  it("only the approved scopes are asked for; the raw Discord ID is stored only encrypted and only after opt-in; tokens never stored or logged in the clear; nothing logs", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    const texts: string[] = [];
    const secrets: string[] = [];
    try {
      const g = await seedGuild(hub);
      const discordId = fakeSnowflake();
      // Default enroll: scope exactly "identify"; only a keyed login hash is kept, no Discord ID at all.
      const invite = await createInvite(hub, g);
      const e = await oauth(g, discordId, { inviteCode: invite.code });
      secrets.push(discordId, e.grant.accessToken, e.grant.refreshToken, e.grant.code, invite.code, String(e.cb.body["pairing_code"]));
      expect(e.scope).toBe("identify");
      expect(e.cb.status).toBe(200);
      texts.push(e.cb.text, JSON.stringify([...e.cb.headers.entries()]));
      const memberId = String(e.cb.body["member_id"]);
      const plain = (await hub.d1.members.prepare("SELECT discord_id_enc, discord_id_hmac, role_connection_enc, discord_login_hmac FROM member WHERE guild_id = ? AND member_id = ?").bind(g.guildId, memberId).all()).results[0] as Record<string, unknown>;
      expect([plain["discord_id_enc"], plain["discord_id_hmac"], plain["role_connection_enc"], plain["discord_login_hmac"] !== null]).toEqual([null, null, null, true]);
      expect(await hub.count("SELECT count(*) AS n FROM contact_consent WHERE guild_id = ? AND member_id = ?", g.guildId, memberId)).toBe(0);
      // Errors on the way: a reused invite, a bad pairing code, a forwarded callback.
      for (const r of [await start(g.guildId, { inviteCode: invite.code }), { res: await pair(await TestDevice.create(), g.guildId, "AAAA-AAAA-AAAA") }]) texts.push(r.res.text);
      // Opt-in (linked roles) on the next login: scopes exactly identify + role_connections.write; ID and token encrypted.
      const l = await oauth(g, discordId, { linkedRoles: true });
      secrets.push(l.grant.accessToken, l.grant.refreshToken, l.grant.code, String(l.cb.body["pairing_code"]));
      expect(l.scope).toBe("identify role_connections.write");
      expect(hub.idp.authorizeCalls.slice(-2).map((c) => c.scopes)).toEqual([["identify"], ["identify", "role_connections.write"]]);
      expect(l.cb.status).toBe(200);
      texts.push(l.cb.text, JSON.stringify([...l.cb.headers.entries()]));
      const linked = (await hub.d1.members.prepare("SELECT discord_id_enc, role_connection_enc FROM member WHERE guild_id = ? AND member_id = ?").bind(g.guildId, memberId).all()).results[0] as Record<string, unknown>;
      expect(linked["discord_id_enc"]).not.toBeNull();
      expect(linked["role_connection_enc"]).not.toBeNull();
      expect(await hub.count("SELECT count(*) AS n FROM contact_consent WHERE guild_id = ? AND member_id = ? AND stopped_at IS NULL", g.guildId, memberId)).toBe(1);
      const d = await TestDevice.create();
      const p = await pair(d, g.guildId, String(l.cb.body["pairing_code"]));
      texts.push(p.text, (await me(d, g.guildId)).text, (await me(await TestDevice.create(), g.guildId)).text);
      // Nowhere in the clear: every stored row, every response, every log line.
      const dump = await dumpMembers();
      expect(findLeaks([dump], [discordId, l.grant.accessToken, l.grant.refreshToken, e.grant.accessToken, e.grant.refreshToken])).toEqual([]);
      expect(findLeaks(texts, [discordId, e.grant.accessToken, e.grant.refreshToken, l.grant.accessToken, l.grant.refreshToken, e.grant.code, l.grant.code])).toEqual([]);
    } finally {
      for (const s of spies) s.mockRestore();
    }
    expect(findLeaks(logged, secrets)).toEqual([]);
    expect(logged).toEqual([]);
  });

  it("rate limit on invite attempts: a client's 6th failed invite in a window is 429 with Retry-After; another client is not blocked", async () => {
    const g = await seedGuild(hub);
    const attacker = "198.51.100.77";
    for (let i = 0; i < LIMITS.invite.perClient; i++) {
      expect((await start(g.guildId, { inviteCode: "B".repeat(22), ip: attacker })).res.status).toBe(403);
    }
    const over = await start(g.guildId, { inviteCode: "B".repeat(22), ip: attacker });
    expect([over.res.status, over.res.body]).toEqual([429, err("rate_limited")]);
    const retry = Number(over.res.headers.get("Retry-After"));
    expect(retry).toBeGreaterThanOrEqual(1);
    expect(retry).toBeLessThanOrEqual(900);
    const invite = await createInvite(hub, g);
    expect((await start(g.guildId, { inviteCode: invite.code, ip: "198.51.100.78" })).res.status).toBe(200);
  });
});
