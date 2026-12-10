// hub-h-guild-freeze-routes: the officer routes POST /v1/admin/freeze (signed action freeze) and POST
// /v1/admin/unfreeze (the existing unfreeze), each one signedBatch [guard, audit, guildSetStatus, trim]; and the
// freeze rules of docs/device-auth.md "Freeze" re-proven through them. Throwaway keys at run time; local D1 only.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { newPairingCode, normalisePairingCode, PAIRING_TTL_MS } from "../../src/auth/invite.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";
import { kitHarness, linkLogin } from "../helpers-discord.ts";
import { addMember, addPending, callbackRequest, HOST, MIN, openHub, post, recordingD1, seedGuild, startFlow, TestDevice, type Hub, type Status, type TestMember } from "../helpers-hub.ts";

const FREEZE = "/v1/admin/freeze";
const UNFREEZE = "/v1/admin/unfreeze";
const KIND = "addons.inventory";
const GROUP = { consent_group: KIND, catalog_version: 1, section_version: 1 };
const WINDOW = 15 * MIN;

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

type Out = readonly [number, unknown];
const out = async (res: Response): Promise<Out> => [res.status, await res.json()];
const ok = (status: string): Out => [200, { ok: true, status }];
const fail = (status: number, error: string): Out => [status, { ok: false, error }];
const statusOf = async (g: string) => (await hub.d1.members.prepare("SELECT status FROM guild WHERE guild_id = ?").bind(g).all<{ status: string }>()).results[0]?.status;
const auditRows = async (g: string) => (await hub.d1.members.prepare("SELECT * FROM audit WHERE guild_id = ? ORDER BY audit_id").bind(g).all<Record<string, unknown>>()).results;
const auditsOf = (g: string, action: string) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = ?", g, action);
const refusals = (g: string) => auditsOf(g, "frozen_write_refused");
const footprint = async (g: string) => [await statusOf(g), (await auditRows(g)).length, await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g)];
/** A signed POST; `{}` unless a body is given (an explicit undefined sends no body: the heartbeat). */
const call = (m: TestMember, g: string, path: string, ...body: unknown[]) => hub.signed(m.device, g, "POST", path, body.length > 0 ? body[0] : {});
const freeze = (m: TestMember, g: string) => call(m, g, FREEZE);
const unfreeze = (m: TestMember, g: string) => call(m, g, UNFREEZE);
const grantRow = (g: string, m: string) => hub.tenant.query({ guildId: g, memberId: m }, "consentGrant", { ...GROUP, audience: "guild", granted_at: hub.now });
const stamp = (ms: number) => `${new Date(ms).toISOString().slice(0, 23)}000000Z`;
/** The valid fixture share, stamped at the hub clock. */
function share(): unknown {
  const d = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
  d.generated_at = stamp(hub.now);
  for (const s of d.sections) s.observed_at = d.generated_at;
  return d;
}
/** A live pairing code for `memberId` (what the callback hands out), written while the guild is active. */
async function pairingCode(g: string, memberId: string): Promise<string> {
  const code = newPairingCode();
  const keys = await importHubKeys(hub.secrets);
  await hub.tenant.batch({ guildId: g, memberId }, [["pairingPut", { code_hash: await lookupHash(keys, "pairing-code", normalisePairingCode(code) ?? ""), expires_at: hub.now + PAIRING_TTL_MS }]]);
  return code;
}
const pair = (d: TestDevice, g: string, code: string) => hub.signed(d, g, "POST", "/v1/devices/pair", { public_key: toBase64Url(d.publicKey), pairing_code: code });

describe("A. freeze and unfreeze through the router", () => {
  it("an owner freezes (200 frozen, one guild_freeze row: the owner, no subject); an officer unfreezes (200 active, one guild_unfreeze row)", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const t1 = hub.now;
    expect(await out(await freeze(g.owner, g.guildId))).toEqual(ok("frozen"));
    expect(await statusOf(g.guildId)).toBe("frozen");
    hub.now += MIN;
    expect(await out(await unfreeze(officer, g.guildId))).toEqual(ok("active"));
    expect(await statusOf(g.guildId)).toBe("active");
    const rows = await auditRows(g.guildId);
    for (const r of rows) expect(Object.keys(r).sort()).toEqual(["action", "actor_member_id", "at", "audit_id", "guild_id", "subject_member_id"]);
    expect(rows.map((r) => [r["action"], r["actor_member_id"], r["subject_member_id"], r["at"]])).toEqual([
      ["guild_freeze", g.owner.memberId, null, t1],
      ["guild_unfreeze", officer.memberId, null, hub.now],
    ]);
    // HUB_UPLOAD_FREEZE is the operator's and separate: neither route reads or changes it.
    expect([hub.uploadFreeze, (await hub.deps()).uploadFreeze]).toEqual(["off", "off"]);
  });

  it.each([[FREEZE, "frozen"], [UNFREEZE, "active"]])("%s: one committed batch [guard, auditInsert, guildSetStatus, trim]; only the device pre-read outside it", async (path, status) => {
    const g = await seedGuild(hub, status === "frozen" ? "active" : "frozen");
    const rec = recordingD1(hub.d1.members);
    expect(await out(await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", path, {}), rec.db))).toEqual(ok(status));
    expect(rec.log.filter((r) => r.batch === null).map((r) => r.sql)).toEqual([QUERIES.deviceFind.sql]);
    expect(rec.log.filter((r) => r.batch !== null).map((r) => [r.batch, r.sql, r.meta?.changes])).toEqual([
      [0, QUERIES.requestNonceInsert.sql, 1], [0, QUERIES.auditInsert.sql, 1], [0, QUERIES.guildSetStatus.sql, 1], [0, QUERIES.requestNonceTrim.sql, 0],
    ]);
  });
});

describe.each([[FREEZE, "active"], [UNFREEZE, "frozen"]])("B. %s guard and request matrix (guild %s)", (path, start) => {
  it("plain member 403 forbidden_role, pending officer member_pending, suspended officer member_suspended, revoked device 401; nothing written", async () => {
    const g = await seedGuild(hub, start as "active" | "frozen");
    const before = await footprint(g.guildId);
    for (const [role, status, code] of [["member", "active", "forbidden_role"], ["owner", "pending", "member_pending"], ["officer", "pending", "member_pending"], ["officer", "suspended", "member_suspended"]] as const) {
      const m = await addMember(hub, g.guildId, role, status as Status);
      expect([role, status, ...(await out(await call(m, g.guildId, path)))]).toEqual([role, status, ...fail(403, code)]);
    }
    const revoked = await addMember(hub, g.guildId, "officer");
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, revoked.device.deviceId);
    expect(await out(await call(revoked, g.guildId, path))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await call({ memberId: "", device: await TestDevice.create() }, g.guildId, path))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("the body is exactly {}: any key (guild_id included), an array, a string, null or nothing is 400; a query is 400; GET, PUT, DELETE are 405; nothing written", async () => {
    const g = await seedGuild(hub, start as "active" | "frozen");
    const before = await footprint(g.guildId);
    for (const raw of ['{"x":1}', `{"guild_id":"${g.guildId}"}`, '{"status":"active"}', "[]", '"x"', "null", ""]) {
      expect([raw, ...(await out(await hub.signed(g.owner.device, g.guildId, "POST", path, undefined, { rawBody: raw })))]).toEqual([raw, ...fail(400, "bad_request")]);
    }
    for (const q of ["?", "?x=1", `?guild_id=${g.guildId}`]) expect([q, ...(await out(await hub.signed(g.owner.device, g.guildId, "POST", `${path}${q}`, {})))]).toEqual([q, ...fail(400, "bad_request")]);
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await hub.call(new Request(`${HOST}${path}`, { method }));
      expect([method, res.status, res.headers.get("Allow")]).toEqual([method, 405, "POST"]);
    }
    expect(await footprint(g.guildId)).toEqual(before);
  });
});

describe("C. after a freeze, every other signed write is refused under the existing audit rules", () => {
  it("invite (member, officer), approve, consent grant and revoke, member remove: 403 guild_frozen, one row each, an identical repeat none; pair 403 at its pre-read (not audited, as documented)", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const m = await addMember(hub, g.guildId);
    await grantRow(g.guildId, m.memberId);
    const pending = await addPending(hub, g.guildId);
    const subject = await addMember(hub, g.guildId);
    expect(await out(await freeze(officer, g.guildId))).toEqual(ok("frozen"));
    const writes: [TestMember, string, unknown][] = [
      [officer, "/v1/admin/invites", {}], [g.owner, "/v1/admin/invites", { role: "officer" }], [officer, "/v1/admin/approve", { member_id: pending }],
      [m, "/v1/consent/grant", GROUP], [m, "/v1/consent/revoke", GROUP], [officer, "/v1/admin/members/remove", { member_id: subject.memberId }],
    ];
    for (const [who, path, body] of writes) {
      const before = await refusals(g.guildId);
      const req = await hub.sign(who.device, g.guildId, "POST", path, body);
      const copy = req.clone();
      expect([path, ...(await out(await hub.call(req))), ...(await out(await hub.call(copy)))]).toEqual([path, ...fail(403, "guild_frozen"), ...fail(403, "guild_frozen")]);
      expect([path, await refusals(g.guildId)]).toEqual([path, before + 1]);
    }
    // Pair refuses a frozen guild at its pre-read, before the signature check, unaudited (docs/device-auth.md "Device
    // pairing", Refusals; src/routes/pair.ts, unchanged here). Accepted as documented by Lead ruling R-F6; pinned as is.
    const before = (await auditRows(g.guildId)).length;
    expect(await out(await pair(await TestDevice.create(), g.guildId, "AAAA-AAAA"))).toEqual(fail(403, "guild_frozen"));
    expect((await auditRows(g.guildId)).length).toBe(before);
    // Nothing the refused writes would have written exists.
    expect(await hub.count("SELECT count(*) AS n FROM invite WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND status = 'pending'", g.guildId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, subject.memberId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND revoked_at IS NULL", g.guildId)).toBe(1);
  });

  it("uploads and heartbeats of one device: one row per 15-minute window of the hub clock between them; the next window one more", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await grantRow(g.guildId, m.memberId);
    expect(await out(await freeze(g.owner, g.guildId))).toEqual(ok("frozen"));
    hub.now = Math.ceil(hub.now / WINDOW) * WINDOW + 1;
    const base = await refusals(g.guildId);
    for (const path of ["/v1/upload", "/v1/heartbeat", "/v1/upload"]) {
      expect([path, ...(await out(await call(m, g.guildId, path, path === "/v1/upload" ? share() : undefined)))]).toEqual([path, ...fail(403, "guild_frozen")]);
      hub.now += MIN;
    }
    expect(await refusals(g.guildId)).toBe(base + 1);
    hub.now += WINDOW;
    for (const path of ["/v1/heartbeat", "/v1/upload"]) expect([path, (await call(m, g.guildId, path, path === "/v1/upload" ? share() : undefined)).status]).toEqual([path, 403]);
    expect(await refusals(g.guildId)).toBe(base + 2);
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g.guildId)).toBe(0);
  });
});

describe("D. while frozen", () => {
  it("self-forget (active, pending, suspended) and the reads (GET /v1/me, GET /v1/guild/addons, /kit) pass; the starts and the callback refuse unaudited; after an officer's unfreeze every refused write succeeds", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const m = await addMember(hub, g.guildId);
    await grantRow(g.guildId, m.memberId);
    const pending = await addPending(hub, g.guildId);
    const subject = await addMember(hub, g.guildId);
    const pairer = await addMember(hub, g.guildId);
    const code = await pairingCode(g.guildId, pairer.memberId);
    const flow = await startFlow(hub, g.guildId);
    const leavers = await Promise.all((["active", "pending", "suspended"] as const).map((s) => addMember(hub, g.guildId, "member", s)));
    const K = await kitHarness(hub);
    const caller = { userId: fakeSnowflake() };
    await linkLogin(hub, g.guildId, m.memberId, caller.userId);
    const discordGuild = fakeSnowflake();
    K.bind(g.guildId, discordGuild);
    const kit = async () => (await K.kit(caller, discordGuild)).text();
    const kitActive = await kit();
    expect(kitActive).toContain("Your Kitguide sharing");
    expect(await out(await freeze(officer, g.guildId))).toEqual(ok("frozen"));
    // /kit answers the frozen guild exactly as it did the active one (docs/discord-kit.md: reads only).
    expect(await kit()).toBe(kitActive);
    K.bind(undefined, undefined);
    const audits = (await auditRows(g.guildId)).length;
    const ip = { "CF-Connecting-IP": "192.0.2.77" };
    expect(await out(await hub.call(post("/v1/login/start", { guild_id: g.guildId }, ip)))).toEqual(fail(403, "guild_frozen"));
    expect(await out(await hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: "A".repeat(22) }, ip)))).toEqual(fail(403, "guild_frozen"));
    expect(await out(await hub.call(callbackRequest({ code: "c".repeat(20), state: flow.state }, flow.cookie)))).toEqual(fail(403, "guild_frozen"));
    expect((await auditRows(g.guildId)).length).toBe(audits);
    for (const [path, who] of [["/v1/me", m], ["/v1/guild/addons", m], ["/v1/me", pairer]] as const) expect([path, (await hub.signed(who.device, g.guildId, "GET", path)).status]).toEqual([path, 200]);
    for (const l of leavers) {
      expect((await call(l, g.guildId, "/v1/me/forget")).status).toBe(200);
      expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, l.memberId)).toBe(0);
    }
    expect([await refusals(g.guildId), await statusOf(g.guildId)]).toEqual([0, "frozen"]);
    hub.now += MIN;
    expect(await out(await unfreeze(officer, g.guildId))).toEqual(ok("active"));
    const after: [TestMember, string, unknown, number][] = [
      [officer, "/v1/admin/invites", {}, 201], [g.owner, "/v1/admin/invites", { role: "officer" }, 201], [officer, "/v1/admin/approve", { member_id: pending }, 200],
      [m, "/v1/upload", share(), 200], [m, "/v1/heartbeat", undefined, 200], [m, "/v1/consent/grant", GROUP, 200], [m, "/v1/consent/revoke", GROUP, 200],
      [officer, "/v1/admin/members/remove", { member_id: subject.memberId }, 200],
    ];
    for (const [who, path, body, status] of after) expect([path, (await call(who, g.guildId, path, body)).status]).toEqual([path, status]);
    expect((await pair(await TestDevice.create(), g.guildId, code)).status).toBe(201);
    await startFlow(hub, g.guildId);
    expect(await refusals(g.guildId)).toBe(0);
  });
});

describe("E. repeated and idempotent writes", () => {
  it("a second freeze is 403 guild_frozen, audited once (a replay adds none); unfreeze of an active guild is a 200 no-op, audited; freeze, unfreeze, freeze works", async () => {
    const g = await seedGuild(hub);
    expect(await out(await freeze(g.owner, g.guildId))).toEqual(ok("frozen"));
    const req = await hub.sign(g.owner.device, g.guildId, "POST", FREEZE, {});
    const copy = req.clone();
    expect([...(await out(await hub.call(req))), ...(await out(await hub.call(copy)))]).toEqual([...fail(403, "guild_frozen"), ...fail(403, "guild_frozen")]);
    expect([await statusOf(g.guildId), await refusals(g.guildId), await auditsOf(g.guildId, "guild_freeze")]).toEqual(["frozen", 1, 1]);
    expect(await out(await unfreeze(g.owner, g.guildId))).toEqual(ok("active"));
    expect(await out(await unfreeze(g.owner, g.guildId))).toEqual(ok("active"));
    expect([await statusOf(g.guildId), await auditsOf(g.guildId, "guild_unfreeze")]).toEqual(["active", 2]);
    expect(await out(await freeze(g.owner, g.guildId))).toEqual(ok("frozen"));
    expect([await statusOf(g.guildId), await auditsOf(g.guildId, "guild_freeze"), await refusals(g.guildId)]).toEqual(["frozen", 2, 1]);
  });
});

describe("F. a closed guild is never changed", () => {
  it.each([FREEZE, UNFREEZE])("%s: 403 guild_closed, still closed, no audit row", async (path) => {
    const g = await seedGuild(hub, "closed");
    const officer = await addMember(hub, g.guildId, "officer");
    for (const who of [g.owner, officer]) expect(await out(await call(who, g.guildId, path))).toEqual(fail(403, "guild_closed"));
    expect(await footprint(g.guildId)).toEqual(["closed", 0, 0]);
  });
});

describe("G. cross-tenant: two guilds on one hub", () => {
  it("freezing A leaves B writable; A's officer cannot reach B (401, body guild_id 400); each route changes only the signer's guild", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    const aOfficer = await addMember(hub, a.guildId, "officer");
    const bOfficer = await addMember(hub, b.guildId, "officer");
    const bm = await addMember(hub, b.guildId);
    await grantRow(b.guildId, bm.memberId);
    expect(await out(await freeze(aOfficer, a.guildId))).toEqual(ok("frozen"));
    expect((await call(b.owner, b.guildId, "/v1/admin/invites")).status).toBe(201);
    expect((await call(bm, b.guildId, "/v1/upload", share())).status).toBe(200);
    const bBefore = await footprint(b.guildId);
    for (const path of [FREEZE, UNFREEZE]) {
      expect([path, ...(await out(await call(aOfficer, b.guildId, path)))]).toEqual([path, ...fail(401, "auth_invalid")]);
      expect([path, ...(await out(await call(aOfficer, a.guildId, path, { guild_id: b.guildId })))]).toEqual([path, ...fail(400, "bad_request")]);
    }
    expect(await footprint(b.guildId)).toEqual(bBefore);
    expect(await out(await freeze(bOfficer, b.guildId))).toEqual(ok("frozen"));
    expect(await out(await unfreeze(aOfficer, a.guildId))).toEqual(ok("active"));
    expect([await statusOf(a.guildId), await statusOf(b.guildId)]).toEqual(["active", "frozen"]);
    expect([await auditsOf(a.guildId, "guild_freeze"), await auditsOf(a.guildId, "guild_unfreeze"), await auditsOf(b.guildId, "guild_freeze"), await auditsOf(b.guildId, "guild_unfreeze")]).toEqual([1, 1, 1, 0]);
  });
});

describe("H. replay and order", () => {
  // Review 2 Low: replay is proven for each route. The other route flips the status between the two sends, so a replay
  // that wrote would show as a status change, not only as an extra audit or nonce row.
  it.each([[FREEZE, "active", "frozen", UNFREEZE], [UNFREEZE, "frozen", "active", FREEZE]] as const)("%s (guild %s): the same signed request twice is 200 then 401 auth_replayed; the replay writes no status, audit or nonce row", async (path, start, status, other) => {
    const g = await seedGuild(hub, start);
    const req = await hub.sign(g.owner.device, g.guildId, "POST", path, {});
    const copy = req.clone();
    expect(await out(await hub.call(req))).toEqual(ok(status));
    expect([await auditsOf(g.guildId, path === FREEZE ? "guild_freeze" : "guild_unfreeze"), (await auditRows(g.guildId)).length]).toEqual([1, 1]);
    expect(await out(await call(g.owner, g.guildId, other))).toEqual(ok(start));
    const before = await footprint(g.guildId);
    expect(await out(await hub.call(copy))).toEqual(fail(401, "auth_replayed"));
    expect(await footprint(g.guildId)).toEqual(before);
    expect(before[0]).toBe(start);
  });

  it.each([["freeze then unfreeze", "active"], ["unfreeze then freeze", "frozen"]])("a freeze and an unfreeze signed together, sent %s: each audited once, the last write wins", async (order, last) => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const f = await hub.sign(officer.device, g.guildId, "POST", FREEZE, {});
    const u = await hub.sign(g.owner.device, g.guildId, "POST", UNFREEZE, {});
    const sent = order.startsWith("freeze") ? [f, u] : [u, f];
    for (const req of sent) expect((await hub.call(req)).status).toBe(200);
    expect([await statusOf(g.guildId), await auditsOf(g.guildId, "guild_freeze"), await auditsOf(g.guildId, "guild_unfreeze")]).toEqual([last, 1, 1]);
  });
});

describe("I. forgetting the officer who froze", () => {
  it("their self-forget leaves no audit row naming them (their guild_freeze and guild_unfreeze rows), and the guild stays frozen", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    for (const route of [freeze, unfreeze, freeze]) expect((await route(officer, g.guildId)).status).toBe(200);
    expect([await auditsOf(g.guildId, "guild_freeze"), await auditsOf(g.guildId, "guild_unfreeze")]).toEqual([2, 1]);
    expect((await call(officer, g.guildId, "/v1/me/forget")).status).toBe(200);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND (actor_member_id = ? OR subject_member_id = ?)", g.guildId, officer.memberId, officer.memberId)).toBe(0);
    expect(await statusOf(g.guildId)).toBe("frozen");
  });
});

describe("docs/MODULE.md Changes", () => {
  // Lead ruling R-F5: the line sits directly above the restore-replay entry, which test/scripts/restore-replay.test.ts pins last.
  it("gains exactly one line for this slice, added (not appended last) so the restore-replay entry stays the pinned last line", () => {
    const lines = readFileSync(join(ROOT, "docs/MODULE.md"), "utf8").trimEnd().split("\n");
    expect(lines.filter((l) => l.startsWith("- 2026-12-10 (hub-h-guild-freeze-routes): "))).toHaveLength(1);
    expect(lines.at(-1)).toMatch(/^- 2026-12-09 \(hub-h-restore-replay-entry\): /);
  });
});
