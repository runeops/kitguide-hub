// H-05c acceptance: POST /v1/consent/grant (the signer's own share consent for one catalog group, at the current
// catalog and section versions, audited once as consent_grant) and POST /v1/heartbeat (H-05b1's commitHeartbeat,
// mounted unchanged: the member's 15-minute slot is shared with uploads, a used slot is a 200 no-op that writes zero
// rows and is never 429, and a free slot refreshes only the signer's live, covered rows). Both are signed writes
// (KG-SIG-V1), refuse any "?" in the raw URL, keep the 4,096-byte cap, and are refused while the guild is frozen.
// Grant then upload works with no seeded consent row. All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SIGNED_ACTIONS, SIGNED_BODY_LIMIT } from "../../src/auth/device-key.ts";
import { AUDIT_ACTIONS, RETENTION_MS, SIGNED_ACTION_KINDS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { SIGNED_ROUTES } from "../../src/index.ts";
import { checkGrant, CONSENT_GROUPS, consentGroups } from "../../src/routes/consent.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import { CATALOG } from "../../src/validate/catalog.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";

const GRANT = "/v1/consent/grant";
const HEARTBEAT = "/v1/heartbeat";
const UPLOAD = "/v1/upload";
const KIND = "addons.inventory";
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string; entries: { family: string }[] }[] };

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
// Every test seeds its own guild; T0 starts a 15-minute window of the hub clock (the freeze marker's window).
beforeEach(() => {
  hub.now = T0;
});

/** The valid fixture share, stamped at the hub clock, its families optionally tagged. */
function share(tag?: string) {
  const d = structuredClone(VALID);
  d.generated_at = new Date(hub.now).toISOString();
  for (const s of d.sections) {
    s.observed_at = d.generated_at;
    if (tag) for (const e of s.entries) e.family = `${tag}-${e.family}`;
  }
  return d;
}
const body = (o: Record<string, unknown> = {}) => ({ consent_group: KIND, catalog_version: 1, section_version: 1, ...o });
const member = (g: Seeded, status: Status = "active") => addMember(hub, g.guildId, "member", status);
const grant = (m: TestMember, g: Seeded, b: unknown = body(), opts = {}) => hub.signed(m.device, g.guildId, "POST", GRANT, b, opts);
const beat = (m: TestMember, g: Seeded, opts = {}) => hub.signed(m.device, g.guildId, "POST", HEARTBEAT, undefined, opts);
const upload = (m: TestMember, g: Seeded, tag?: string) => hub.signed(m.device, g.guildId, "POST", UPLOAD, share(tag));
const out = async (res: Response) => [res.status, await res.json()] as const;
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const granted = (at = hub.now) => [200, { ok: true, consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: at }] as const;
const freeze = (g: Seeded) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
const ts = (req: Request) => Number(req.headers.get("Kitguide-Timestamp"));

/** Everything these routes (and an upload) can write in a guild. */
const footprint = async (g: string) => ({
  consents: await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ?", g),
  sections: await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g),
  nonces: await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g),
  stamped: await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND (last_upload_at IS NOT NULL OR upload_slot_end <> 0)", g),
  audit: await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g),
  tombstones: await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ?", g),
});
const NOTHING = { consents: 0, sections: 0, nonces: 0, stamped: 0, audit: 0, tombstones: 0 };
/** One signed request on a recording D1: [status, error code or "ok", rows written]. */
async function measured(req: Request): Promise<[number, string, number]> {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(req, rec.db);
  const b = (await res.json()) as { error?: string };
  return [res.status, b.error ?? "ok", rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)];
}
interface ConsentRow { consent_group: string; audience: string; catalog_version: number; section_version: number; granted_at: number; revoked_at: number | null }
const consents = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT consent_group, audience, catalog_version, section_version, granted_at, revoked_at FROM consent WHERE guild_id = ? AND member_id = ? ORDER BY consent_group").bind(g, m).all<ConsentRow>()).results;
const audits = async (g: string, action: string) => (await hub.d1.members.prepare("SELECT at, actor_member_id, subject_member_id FROM audit WHERE guild_id = ? AND action = ?").bind(g, action).all()).results;
interface SectionRow { kind: string; refreshed_at: number; expires_at: number; received_at: number; body: string }
const sections = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT kind, refreshed_at, expires_at, received_at, body FROM section WHERE guild_id = ? AND member_id = ? ORDER BY kind").bind(g, m).all<SectionRow>()).results;
const slot = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT last_upload_at, upload_slot_end FROM member WHERE guild_id = ? AND member_id = ?").bind(g, m).all()).results;

describe("mounting and the catalog's consent groups", () => {
  it("both routes are mounted signed writes; consent_grant is a new action kind (an active member, refused when frozen); the audit already allows it", () => {
    expect(SIGNED_ROUTES[GRANT]?.[0]).toBe("POST");
    expect(SIGNED_ROUTES[HEARTBEAT]?.[0]).toBe("POST");
    expect(SIGNED_ACTION_KINDS).toContain("consent_grant");
    expect(SIGNED_ACTIONS.consent_grant).toEqual({ minRole: "member", memberStatuses: "active", onFreeze: "refuse" });
    expect(SIGNED_ACTIONS.heartbeat).toEqual({ minRole: "member", memberStatuses: "active", onFreeze: "refuse" });
    expect(AUDIT_ACTIONS).toContain("consent_grant");
  });

  it("catalog v1 has two consent groups, addons.inventory and core.confirmation, at section version 1, for audiences guild and self", () => {
    expect(CATALOG.catalog_version).toBe(1);
    expect([...CONSENT_GROUPS]).toEqual([[KIND, { sectionVersion: 1, audience: "guild" }], ["core.confirmation", { sectionVersion: 1, audience: "self" }]]);
  });

  it("consentGroups fails closed on a catalog a consent row cannot hold (two section versions or audiences in one group, or an audience no row holds)", () => {
    const s = (kind: string, group: string, sectionVersion: number, audience = "guild") => ({ kind, consent_group: group, section_version: sectionVersion, audience, label: "", retention: "", fields: [] });
    expect([...consentGroups({ sections: [s("a.x", "a.g", 2), s("a.y", "a.g", 2)] })]).toEqual([["a.g", { sectionVersion: 2, audience: "guild" }]]);
    expect(() => consentGroups({ sections: [s("a.x", "a.g", 1), s("a.y", "a.g", 2)] })).toThrow();
    expect(() => consentGroups({ sections: [s("a.x", "a.g", 1, "hub")] })).toThrow();
  });

  it("checkGrant (pure) checks against the catalog it is given", () => {
    const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    const groups = new Map([["a.g", { sectionVersion: 3, audience: "guild" as const }]]);
    expect(checkGrant(enc({ consent_group: "a.g", catalog_version: 2, section_version: 3 }), 2, groups)).toEqual({ ok: true, grant: { consentGroup: "a.g", audience: "guild", catalogVersion: 2, sectionVersion: 3 } });
    expect(checkGrant(enc({ consent_group: "a.g", catalog_version: 1, section_version: 3 }), 2, groups)).toEqual({ ok: false, status: 409, error: "consent_version_mismatch" });
    expect(checkGrant(enc({ consent_group: KIND, catalog_version: 2, section_version: 3 }), 2, groups)).toEqual({ ok: false, status: 422, error: "unknown_consent_group" });
    expect(checkGrant(enc({ consent_group: "constructor", catalog_version: 1, section_version: 1 }))).toEqual({ ok: false, status: 422, error: "unknown_consent_group" });
  });
});

describe("POST /v1/consent/grant", () => {
  it("grants at the current versions: 200 with catalog values only; one consent row; audited exactly once as consent_grant (actor = subject = the signer); one consent_grant guard row", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect(await out(await grant(m, g))).toEqual(granted());
    expect(await consents(g.guildId, m.memberId)).toEqual([{ consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now, revoked_at: null }]);
    expect(await audits(g.guildId, "consent_grant")).toEqual([{ at: hub.now, actor_member_id: m.memberId, subject_member_id: m.memberId }]);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g.guildId)).toBe(1);
    const nonces = (await hub.d1.members.prepare("SELECT member_id, action, created_at FROM request_nonce WHERE guild_id = ?").bind(g.guildId).all()).results;
    expect(nonces).toEqual([{ member_id: m.memberId, action: "consent_grant", created_at: hub.now }]);
  });

  it("core.confirmation: the grant returns and stores the catalog's audience self, beside addons.inventory's guild; a re-grant keeps self", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const core = body({ consent_group: "core.confirmation" });
    expect(await out(await grant(m, g, core))).toEqual([200, { ok: true, consent_group: "core.confirmation", audience: "self", catalog_version: 1, section_version: 1, granted_at: hub.now }]);
    expect(await out(await grant(m, g))).toEqual(granted());
    hub.now += 1;
    expect((await grant(m, g, core)).status).toBe(200);
    expect((await consents(g.guildId, m.memberId)).map((c) => [c.consent_group, c.audience, c.revoked_at])).toEqual([[KIND, "guild", null], ["core.confirmation", "self", null]]);
  });

  it("grant then upload: with no seeded consent row the upload is refused before the grant and stored after it", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect(await out(await upload(m, g))).toEqual(fail(403, "consent_required"));
    expect(await out(await grant(m, g))).toEqual(granted());
    const res = await upload(m, g);
    expect(res.status).toBe(200);
    expect(((await res.json()) as { sections: { result: string }[] }).sections.map((s) => s.result)).toEqual(["stored"]);
    expect((await sections(g.guildId, m.memberId)).map((r) => r.kind)).toEqual([KIND]);
  });

  it("a re-grant at the current versions succeeds (audited again), keeps the stored section, and clears an earlier revoke", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    expect((await upload(m, g)).status).toBe(200);
    const stored = await sections(g.guildId, m.memberId);
    hub.now += MIN;
    expect(await out(await grant(m, g))).toEqual(granted());
    expect(await sections(g.guildId, m.memberId)).toEqual(stored);
    expect(await consents(g.guildId, m.memberId)).toEqual([{ consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now, revoked_at: null }]);
    // The row is revoked directly here (its trigger drops the section; the route is H-07a's, test/integration/consent-revoke.test.ts), then re-granted.
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });
    expect(await sections(g.guildId, m.memberId)).toEqual([]);
    hub.now += MIN;
    expect(await out(await grant(m, g))).toEqual(granted());
    expect((await consents(g.guildId, m.memberId))[0]?.revoked_at).toBeNull();
    expect(await audits(g.guildId, "consent_grant")).toHaveLength(3);
    hub.now += UPLOAD_SLOT_MS;
    expect((await upload(m, g)).status).toBe(200);
  });

  it("an officer or the owner grants for themselves only (any role may share)", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    expect(await out(await grant(g.owner, g))).toEqual(granted());
    expect(await out(await grant(officer, g))).toEqual(granted());
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ?", g.guildId)).toBe(2);
    expect((await audits(g.guildId, "consent_grant")).map((a) => a["actor_member_id"] === a["subject_member_id"])).toEqual([true, true]);
  });

  it.each([
    ["an unknown group", body({ consent_group: "addons.nope" }), 422, "unknown_consent_group"],
    ["an empty group", body({ consent_group: "" }), 422, "unknown_consent_group"],
    ["a prototype key as the group", body({ consent_group: "__proto__" }), 422, "unknown_consent_group"],
    ["a newer catalog version", body({ catalog_version: 2 }), 409, "consent_version_mismatch"],
    ["an older catalog version", body({ catalog_version: 0 }), 409, "consent_version_mismatch"],
    ["a newer section version", body({ section_version: 2 }), 409, "consent_version_mismatch"],
    ["an older section version", body({ section_version: 0 }), 409, "consent_version_mismatch"],
    ["an unknown group at stale versions", body({ consent_group: "addons.nope", catalog_version: 9 }), 422, "unknown_consent_group"],
    ["a string version", body({ catalog_version: "1" }), 400, "bad_request"],
    ["a fractional version", body({ section_version: 1.5 }), 400, "bad_request"],
    ["a null group", body({ consent_group: null }), 400, "bad_request"],
    ["a missing key", { consent_group: KIND, catalog_version: 1 }, 400, "bad_request"],
    ["an audience in the body", body({ audience: "guild" }), 400, "bad_request"],
    ["a member id in the body", body({ member_id: "0".repeat(32) }), 400, "bad_request"],
    ["an array", [body()], 400, "bad_request"],
  ] as const)("%s: refused with a bare code, nothing written", async (_what, b, status, code) => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", GRANT, b))).toEqual([status, code, 0]);
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });

  it("an empty body, a non-JSON body and invalid UTF-8 are 400 bad_request; nothing written", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    for (const raw of ["", "consent", new Uint8Array([0x7b, 0xff, 0x7d])]) {
      expect(await out(await grant(m, g, undefined, { rawBody: raw }))).toEqual(fail(400, "bad_request"));
    }
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });

  it("body cap SIGNED_BODY_LIMIT (4,096): 4,097 bytes is 413 body_too_large before parsing, 4,096 is parsed (400); nothing written", async () => {
    expect(SIGNED_BODY_LIMIT).toBe(4096);
    const g = await seedGuild(hub);
    const m = await member(g);
    expect(await out(await grant(m, g, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT + 1) }))).toEqual(fail(413, "body_too_large"));
    expect(await out(await grant(m, g, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT) }))).toEqual(fail(400, "bad_request"));
    const padded = JSON.stringify(body()) + " ".repeat(SIGNED_BODY_LIMIT - JSON.stringify(body()).length);
    expect(await footprint(g.guildId)).toEqual(NOTHING);
    expect(await out(await grant(m, g, undefined, { rawBody: padded }))).toEqual(granted());
  });

  it("check order: replay first (never audited), then the guard's codes, then the body", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", GRANT, body());
    const copy = req.clone();
    expect((await hub.call(req)).status).toBe(200);
    const after = await footprint(g.guildId);
    // The accepted bytes, and the accepted device timestamp with an unknown group, after a freeze: auth_replayed.
    await freeze(g);
    expect(await measured(copy)).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", GRANT, body({ consent_group: "addons.nope" }), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    expect(await footprint(g.guildId)).toEqual(after);
    // The guard outranks the body: frozen + unknown group is guild_frozen (audited), not 422.
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", GRANT, body({ consent_group: "addons.nope" })))).toEqual([403, "guild_frozen", 4]);
    const closed = await seedGuild(hub, "closed");
    const c = await member(closed);
    expect(await out(await grant(c, closed, body({ section_version: 2 })))).toEqual(fail(403, "guild_closed"));
    const open = await seedGuild(hub);
    const pending = await member(open, "pending");
    const suspended = await member(open, "suspended");
    expect(await out(await grant(pending, open, body({ catalog_version: 2 })))).toEqual(fail(403, "member_pending"));
    expect(await out(await grant(suspended, open, { nope: 1 }))).toEqual(fail(403, "member_suspended"));
    expect(await out(await grant(pending, open))).toEqual(fail(403, "member_pending"));
    expect(await footprint(open.guildId)).toEqual(NOTHING);
    expect(await footprint(closed.guildId)).toEqual(NOTHING);
  });

  it("a revoked, unknown or replaced device is 401 auth_invalid; nothing written", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const stranger = await TestDevice.create();
    expect(await out(await hub.signed(stranger, g.guildId, "POST", GRANT, body()))).toEqual(fail(401, "auth_invalid"));
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    expect(await out(await grant(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(g.guildId)).toEqual({ ...NOTHING });
  });

  it("frozen guild: 403 guild_frozen, audited once per distinct request (no per-window marker); the same bytes again add no row; nothing granted", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", GRANT, body());
    const copy = req.clone();
    expect(await measured(req)).toEqual([403, "guild_frozen", 4]);
    expect(await measured(copy)).toEqual([403, "guild_frozen", 0]);
    hub.now += MIN;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", GRANT, body()))).toEqual([403, "guild_frozen", 4]);
    expect((await audits(g.guildId, "frozen_write_refused")).map((a) => [a["actor_member_id"], a["subject_member_id"]])).toEqual([[m.memberId, null], [m.memberId, null]]);
    expect(await audits(g.guildId, "consent_grant")).toEqual([]);
    expect({ ...(await footprint(g.guildId)), audit: 0, tombstones: 0 }).toEqual(NOTHING);
  });

  it("one clock read per request: the guard row, granted_at, the audit time and the response are one value", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", GRANT, body());
    const [reads, res] = await countingClock(() => hub.call(req));
    const j = (await res.json()) as { granted_at: number };
    expect([res.status, reads]).toEqual([200, 1]);
    expect((await consents(g.guildId, m.memberId))[0]?.granted_at).toBe(j.granted_at);
    expect((await audits(g.guildId, "consent_grant"))[0]?.["at"]).toBe(j.granted_at);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND created_at = ?", g.guildId, j.granted_at)).toBe(1);
  });
});

describe("POST /v1/heartbeat", () => {
  it("a free slot: 200 {ok, slot_taken:true}; refreshes the signer's live, covered rows only (never an expired, revoked or uncovered one, nor another member's)", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const other = await member(g);
    for (const x of [m, other]) {
      expect((await grant(x, g)).status).toBe(200);
      expect((await upload(x, g)).status).toBe(200);
    }
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    for (const group of ["synth.b", "synth.r"]) await hub.tenant.query(ctx, "consentGrant", { consent_group: group, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    await hub.tenant.query(ctx, "consentRevoke", { consent_group: "synth.r", revoked_at: hub.now });
    // Rows only a direct insert can make: expired (synth.b expires before the heartbeat), under a revoked consent
    // (synth.r), and at versions no consent covers (synth.b v2).
    const ins = "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, '{}')";
    await hub.raw(ins, g.guildId, m.memberId, "synth.b", 1, "synth.b", T0, T0, T0, T0 + 10 * MIN, new Uint8Array(32));
    await hub.raw(ins, g.guildId, m.memberId, "synth.r", 1, "synth.r", T0, T0, T0, T0 + RETENTION_MS, new Uint8Array(32));
    await hub.raw(ins, g.guildId, m.memberId, "synth.uncovered", 2, "synth.b", T0, T0, T0, T0 + RETENTION_MS, new Uint8Array(32));
    const before = await sections(g.guildId, m.memberId);
    const othersBefore = await sections(g.guildId, other.memberId);
    hub.now = T0 + 16 * MIN;
    expect(await out(await beat(m, g))).toEqual([200, { ok: true, slot_taken: true }]);
    const after = await sections(g.guildId, m.memberId);
    expect(after.map((r) => [r.kind, r.refreshed_at, r.expires_at])).toEqual([
      [KIND, hub.now, hub.now + RETENTION_MS], // live and covered: refreshed
      ["synth.b", T0, T0 + 10 * MIN], // expired: never revived
      ["synth.r", T0, T0 + RETENTION_MS], // revoked consent: never extended
      ["synth.uncovered", T0, T0 + RETENTION_MS], // no consent covers its versions: never extended
    ]);
    expect(after.map((r) => [r.body, r.received_at])).toEqual(before.map((r) => [r.body, r.received_at]));
    expect(await sections(g.guildId, other.memberId)).toEqual(othersBefore);
    expect(await slot(g.guildId, m.memberId)).toEqual([{ last_upload_at: T0, upload_slot_end: hub.now + UPLOAD_SLOT_MS }]);
    expect(await slot(g.guildId, other.memberId)).toEqual([{ last_upload_at: T0, upload_slot_end: T0 + UPLOAD_SLOT_MS }]);
  });

  it("a used slot (an upload is the slot's heartbeat): 200 {ok, slot_taken:false}, zero rows written (its replay row included), never 429", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    expect((await upload(m, g)).status).toBe(200);
    const start = await footprint(g.guildId);
    const rows = await sections(g.guildId, m.memberId);
    for (const t of [T0, T0 + 1, T0 + 5 * MIN, T0 + 10 * MIN, T0 + UPLOAD_SLOT_MS - 1]) {
      hub.now = t;
      const req = await hub.sign(m.device, g.guildId, "POST", HEARTBEAT);
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(req, rec.db);
      expect([res.status, await res.json(), res.headers.get("Retry-After")]).toEqual([200, { ok: true, slot_taken: false }, null]);
      expect(rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)).toBe(0);
      expect(await footprint(g.guildId)).toEqual(start);
    }
    expect(await sections(g.guildId, m.memberId)).toEqual(rows);
  });

  it("a no-op is not consumed: the same bytes stay a no-op in the slot, take the slot once it frees (inside their clock window), then replay", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    expect((await upload(m, g)).status).toBe(200);
    hub.now = T0 + 11 * MIN;
    const req = await hub.sign(m.device, g.guildId, "POST", HEARTBEAT);
    const copies = [req.clone(), req.clone(), req.clone()];
    expect(await measured(req)).toEqual([200, "ok", 0]);
    hub.now = T0 + 14 * MIN;
    expect(await out(await hub.call(copies[0] ?? req))).toEqual([200, { ok: true, slot_taken: false }]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await out(await hub.call(copies[1] ?? req))).toEqual([200, { ok: true, slot_taken: true }]);
    expect(await measured(copies[2] ?? req)).toEqual([401, "auth_replayed", 0]);
  });

  it("a heartbeat takes the shared slot: an upload in it is 429 upload_throttled with Retry-After; a second heartbeat is a no-op", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    hub.now = T0 + MIN;
    expect(await out(await beat(m, g))).toEqual([200, { ok: true, slot_taken: true }]);
    expect(await slot(g.guildId, m.memberId)).toEqual([{ last_upload_at: null, upload_slot_end: hub.now + UPLOAD_SLOT_MS }]);
    hub.now += 5 * MIN;
    const res = await upload(m, g);
    expect([res.status, res.headers.get("Retry-After")]).toEqual([429, "600"]);
    expect(await out(await beat(m, g))).toEqual([200, { ok: true, slot_taken: false }]);
    hub.now += 10 * MIN;
    expect((await upload(m, g)).status).toBe(200);
  });

  it("a member with no rows and no consent: the heartbeat takes the free slot and writes nothing else", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect(await out(await beat(m, g))).toEqual([200, { ok: true, slot_taken: true }]);
    expect(await footprint(g.guildId)).toEqual({ ...NOTHING, nonces: 1, stamped: 1 });
  });

  it("the body must be empty: any body ({} included) is 400 bad_request, after replay and the guard; 4,097 bytes is 413; nothing written", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    for (const raw of ["{}", " ", "x".repeat(SIGNED_BODY_LIMIT)]) {
      expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT, undefined, { rawBody: raw }))).toEqual([400, "bad_request", 0]);
    }
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT + 1) }))).toEqual([413, "body_too_large", 0]);
    expect(await footprint(g.guildId)).toEqual(NOTHING);
    // Replay outranks the body: an accepted heartbeat's device timestamp with a body is auth_replayed.
    const req = await hub.sign(m.device, g.guildId, "POST", HEARTBEAT);
    expect((await hub.call(req)).status).toBe(200);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT, undefined, { rawBody: "{}", timestamp: ts(req) }))).toEqual([401, "auth_replayed", 0]);
    const pending = await member(g, "pending");
    expect(await measured(await hub.sign(pending.device, g.guildId, "POST", HEARTBEAT, undefined, { rawBody: "{}" }))).toEqual([403, "member_pending", 0]);
  });

  it("the guard's codes and auth: closed, pending, suspended, revoked device, replay of an accepted heartbeat; nothing written", async () => {
    const closed = await seedGuild(hub, "closed");
    expect(await measured(await hub.sign((await member(closed)).device, closed.guildId, "POST", HEARTBEAT))).toEqual([403, "guild_closed", 0]);
    const g = await seedGuild(hub);
    expect(await measured(await hub.sign((await member(g, "pending")).device, g.guildId, "POST", HEARTBEAT))).toEqual([403, "member_pending", 0]);
    expect(await measured(await hub.sign((await member(g, "suspended")).device, g.guildId, "POST", HEARTBEAT))).toEqual([403, "member_suspended", 0]);
    const m = await member(g);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT))).toEqual([401, "auth_invalid", 0]);
    expect(await footprint(g.guildId)).toEqual(NOTHING);
    const n = await member(g);
    const req = await hub.sign(n.device, g.guildId, "POST", HEARTBEAT);
    const copy = req.clone();
    expect((await hub.call(req)).status).toBe(200);
    hub.now += UPLOAD_SLOT_MS / 5; // still inside the request's clock window
    expect(await measured(copy)).toEqual([401, "auth_replayed", 0]);
  });

  it("one clock read per request: the slot end, the guard row and the refresh derive from it", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    expect((await upload(m, g)).status).toBe(200);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const req = await hub.sign(m.device, g.guildId, "POST", HEARTBEAT);
    const before = hub.now;
    const [reads, res] = await countingClock(() => hub.call(req));
    expect([res.status, reads]).toEqual([200, 1]);
    const now = before + 1000; // the counting clock's one reading
    expect(await slot(g.guildId, m.memberId)).toEqual([{ last_upload_at: T0, upload_slot_end: now + UPLOAD_SLOT_MS }]);
    expect((await sections(g.guildId, m.memberId)).map((r) => [r.refreshed_at, r.expires_at])).toEqual([[now, now + RETENTION_MS]]);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND created_at = ?", g.guildId, now)).toBe(1);
  });
});

describe("a frozen guild's refused heartbeats are audited at most once per device per 15-minute window, shared with uploads", () => {
  const refusedAudits = (g: Seeded) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g.guildId);

  it("T0 starts a window of the hub clock", () => {
    expect(T0 % UPLOAD_SLOT_MS).toBe(0);
  });

  it("6 refused heartbeats, one device, one window: 4 rows, then 0 x 5 (a body or none); the next window audits once again", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await member(g);
    const rows = [];
    for (const [i, t] of [T0, T0 + 1, T0 + 3 * MIN, T0 + 7 * MIN, T0 + 11 * MIN, T0 + UPLOAD_SLOT_MS - 1].entries()) {
      hub.now = t;
      rows.push(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT, undefined, i % 2 ? { rawBody: "{}" } : {})));
    }
    expect(rows).toEqual([[403, "guild_frozen", 4], ...Array.from({ length: 5 }, () => [403, "guild_frozen", 0])]);
    expect(await refusedAudits(g)).toBe(1);
    expect({ ...(await footprint(g.guildId)), audit: 0, tombstones: 0 }).toEqual(NOTHING);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT))).toEqual([403, "guild_frozen", 4]);
    expect(await refusedAudits(g)).toBe(2);
  });

  it("an upload and a heartbeat of one device share the window's one audit; another device gets its own", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const m2 = await member(g);
    expect((await grant(m, g)).status).toBe(200);
    await freeze(g);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()))).toEqual([403, "guild_frozen", 4]);
    hub.now += MIN;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT))).toEqual([403, "guild_frozen", 0]);
    expect(await measured(await hub.sign(m2.device, g.guildId, "POST", HEARTBEAT))).toEqual([403, "guild_frozen", 4]);
    expect(await refusedAudits(g)).toBe(2);
    // A refused grant is not slot-marked: it is audited once per distinct request.
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", GRANT, body()))).toEqual([403, "guild_frozen", 4]);
  });
});

describe("both routes: query strings, signer isolation", () => {
  it.each([GRANT, HEARTBEAT])("%s: any query string, a bare trailing ? included, is 400 bad_request and is never read; nothing written", async (path) => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const b = path === GRANT ? body() : undefined;
    for (const q of [`?member_id=${m.memberId}`, `?guild_id=${g.guildId}`, "?x", "?"]) {
      expect([q, ...(await out(await hub.signed(m.device, g.guildId, "POST", `${path}${q}`, b)))]).toEqual([q, ...fail(400, "bad_request")]);
    }
    // Signed without the "?", sent with a bare trailing one: still refused before the signature is checked.
    expect(await out(await hub.signed(m.device, g.guildId, "POST", path, b, { sendPath: `${path}?` }))).toEqual(fail(400, "bad_request"));
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });

  it("a member cannot grant or heartbeat for another member; a device of guild A cannot write into guild B", async () => {
    const g = await seedGuild(hub);
    const a = await member(g);
    const b = await member(g);
    expect((await grant(a, g)).status).toBe(200);
    expect((await upload(a, g)).status).toBe(200);
    const aState = [await consents(g.guildId, a.memberId), await sections(g.guildId, a.memberId), await slot(g.guildId, a.memberId)];
    hub.now += UPLOAD_SLOT_MS;
    // B signs with its own key but names A's device: the signature does not verify against A's key.
    expect(await out(await grant(b, g, body(), { headerDeviceId: a.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await beat(b, g, { headerDeviceId: a.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    // B's own grant and heartbeat land on B only.
    expect(await out(await grant(b, g))).toEqual(granted());
    expect(await out(await beat(b, g))).toEqual([200, { ok: true, slot_taken: true }]);
    expect([await consents(g.guildId, a.memberId), await sections(g.guildId, a.memberId), await slot(g.guildId, a.memberId)]).toEqual(aState);
    expect((await consents(g.guildId, b.memberId)).length).toBe(1);
    const B = await seedGuild(hub);
    expect(await out(await grant(a, B))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await beat(a, B))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await grant(a, g, body(), { headerGuildId: B.guildId }))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(B.guildId)).toEqual(NOTHING);
  });

  it("each success is one guarded batch: grant [guard, consentGrant, auditInsert, trim]; heartbeat [guard, memberHeartbeatSlot, trim]; only SELECTs outside it", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const names = new Map<string, string>(Object.entries(QUERIES).map(([n, q]) => [q.sql, n]));
    const run = async (req: Request) => {
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(req, rec.db)).status).toBe(200);
      expect(rec.log.filter((r) => r.batch === null).every((r) => r.sql.startsWith("SELECT "))).toBe(true);
      return [...new Set(rec.log.map((r) => r.batch).filter((x) => x !== null))].map((n) => rec.log.filter((r) => r.batch === n).map((r) => names.get(r.sql)));
    };
    expect(await run(await hub.sign(m.device, g.guildId, "POST", GRANT, body()))).toEqual([["requestNonceInsert", "consentGrant", "auditInsert", "requestNonceTrim"]]);
    expect(await run(await hub.sign(m.device, g.guildId, "POST", HEARTBEAT))).toEqual([["requestNonceInsert", "memberHeartbeatSlot", "requestNonceTrim"]]);
  });
});

describe("contract: docs/device-auth.md", () => {
  const doc = readFileSync(join(ROOT, "docs/device-auth.md"), "utf8");
  const between = (from: string, to: string) => doc.slice(doc.indexOf(from), doc.indexOf(to, doc.indexOf(from) + 1));

  it('has a "Consent grant (H-05c)" section with the body, the success shape, the check order and every code (each in the error table)', () => {
    const section = between("## Consent grant (H-05c)", "## Heartbeat (H-05c)");
    expect(section.length).toBeGreaterThan(500);
    expect(section).toContain('{"consent_group":"addons.inventory","catalog_version":1,"section_version":1}');
    expect(section).toContain('{"ok":true,"consent_group":"addons.inventory","audience":"guild","catalog_version":1,"section_version":1,"granted_at":1800000000000}');
    const table = doc.slice(doc.indexOf("## Error codes"));
    for (const [status, code] of [[400, "bad_request"], [422, "unknown_consent_group"], [409, "consent_version_mismatch"], [413, "body_too_large"], [401, "auth_replayed"], [403, "guild_frozen"]] as const) {
      expect([code, section.includes(code)]).toEqual([code, true]);
      expect([code, table.includes(`| ${String(status)} | \`${code}\` |`)]).toEqual([code, true]);
    }
    expect(section).toMatch(/producer stays \*\*off\*\* until H-07/);
  });

  it('has a "Heartbeat (H-05c)" section with both success shapes, the shared slot, the no-op, and no 429', () => {
    const section = between("## Heartbeat (H-05c)", "## Enrollment end to end");
    expect(section.length).toBeGreaterThan(500);
    expect(section).toContain('{"ok":true,"slot_taken":true}');
    expect(section).toContain('{"ok":true,"slot_taken":false}');
    expect(section).toContain("never `429`");
    expect(section).toContain("bad_request");
  });
});

/** Run `fn` with a hub clock that moves 1 s on every read; returns the number of reads and fn's result. */
async function countingClock<R>(fn: () => Promise<R>): Promise<[number, R]> {
  const saved = hub.now;
  let t = saved;
  let reads = 0;
  Object.defineProperty(hub, "now", { configurable: true, enumerable: true, get: () => (reads++, (t += 1000)), set: (v: number) => (t = v) });
  try {
    const r = await fn();
    return [reads, r];
  } finally {
    Object.defineProperty(hub, "now", { configurable: true, enumerable: true, writable: true, value: saved });
  }
}
