// H-06a: GET /v1/me, the member's own-data export ("everything held about me"; G1-SLICES H-06, MODULE rules 6, 10, 11).
// A signed READ like GET /v1/devices/me: verified KG-SIG-V1, empty body, no query, one clock read, nothing written
// (no replay row). It serves only the signer's own live, covered sections (catalog fields only, each with source,
// observed_at, confidence, age and a stale band) and the signer's unrevoked consent grants; H-06b adds the signer's
// contact opt-ins and `discord_linked` (a boolean only; no Discord identifier in any encoding). The cross-tenant harness
// (test/helpers-isolation.ts) runs every identity against it. All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { encryptAtRest, importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { hubDeps, handle, SIGNED_READ_ROUTES } from "../../src/index.ts";
import { AGING_MAX_MS, FRESH_MAX_MS } from "../../src/routes/me.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";
import { addMember, HOST, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";
import { cutOffFindings, expectNoFindings, FORBIDDEN_KEYS, isolationFindings, leaks, linkDiscord, probeAll, seedIsolationWorld, storeMarkedSection, surfaceOf, type Identity, type IsolationWorld, type ReadProbe } from "../helpers-isolation.ts";

const ME = "/v1/me";
const KIND = "addons.inventory";
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string; entries: Record<string, unknown>[] }[] };

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
beforeEach(() => {
  hub.now = T0;
});

const out = async (res: Response) => [res.status, await res.json()] as const;
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const me = (m: TestMember | TestDevice, g: Seeded | string, opts = {}) => hub.signed("device" in m ? m.device : m, typeof g === "string" ? g : g.guildId, "GET", ME, undefined, opts);
const grant = (m: TestMember, g: Seeded) => hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 });
function share(observedAt: string) {
  const d = structuredClone(VALID);
  d.generated_at = observedAt;
  for (const s of d.sections) s.observed_at = observedAt;
  return d;
}
interface MeBody {
  ok: true;
  served_at: number;
  member: { status: string; role: string };
  discord_linked: boolean;
  sections: Record<string, unknown>[];
  consents: Record<string, unknown>[];
  contact: Record<string, unknown>[];
}
const read = async (m: TestMember, g: Seeded): Promise<MeBody> => {
  const res = await me(m, g);
  expect(res.status).toBe(200);
  return (await res.json()) as MeBody;
};
const writesBy = (log: ReturnType<typeof recordingD1>["log"]) => log.filter((r) => r.batch !== null || !/^SELECT /.test(r.sql));

describe("GET /v1/me: mounted as a signed read", () => {
  it("is a GET signed read next to devices/me; other methods are 405", async () => {
    expect(Object.entries(SIGNED_READ_ROUTES).map(([p, [m, h]]) => [p, m, h.name])).toEqual([["/v1/devices/me", "GET", "deviceMe"], [ME, "GET", "readMe"], ["/v1/guild/addons", "GET", "readGuildAddons"], ["/v1/me/characters", "GET", "readCharacters"], ["/v1/admin/characters", "GET", "readCharacterQueue"]]);
    const g = await seedGuild(hub);
    const res = await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", ME, {}));
    expect([res.status, res.headers.get("Allow")]).toEqual([405, "GET"]);
  });
});

describe("GET /v1/me: the signer's own live, covered data", () => {
  it("grant, upload, then read: exactly the catalog fields with source, observed_at, confidence, age and stale band; consents; no-store", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    expect((await grant(m, g)).status).toBe(200);
    const observedAt = new Date(T0 - HOUR).toISOString().replace(".000Z", ".123456789Z");
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share(observedAt))).status).toBe(200);
    hub.now = T0 + 2 * HOUR;
    const res = await me(m, g);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const entries = VALID.sections[0]?.entries;
    expect(await out(res)).toEqual([200, {
      ok: true,
      served_at: T0 + 2 * HOUR,
      member: { status: "active", role: "member" },
      discord_linked: false,
      sections: [{
        kind: KIND,
        consent_group: KIND,
        audience: "guild",
        catalog_version: 1,
        section_version: 1,
        source: "addon_files",
        confidence: "verified",
        observed_at: observedAt,
        age_ms: 3 * HOUR - 123,
        received_at: T0,
        refreshed_at: T0,
        stale_band: "fresh",
        expires_at: T0 + RETENTION_MS,
        data: { entries },
      }],
      consents: [{ consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 }],
      contact: [],
    }]);
  });

  it("unknown values stay null with their reason, never 0 or false", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    expect((await grant(m, g)).status).toBe(200);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share(new Date(T0).toISOString()))).status).toBe(200);
    const entries = ((await read(m, g)).sections[0]?.["data"] as { entries: Record<string, unknown>[] }).entries;
    expect(entries.find((e) => e["family"] === "sample-bag-tools")).toEqual({ family: "sample-bag-tools", version: null, version_unknown_reason: "no_version_line", managed: false, forever_compatible: true });
    expect(entries.find((e) => e["family"] === "sample_unit_frames")).toEqual({ family: "sample_unit_frames", version: "r1203", managed: false, forever_compatible: null, unknown_reason: "interface_not_recognized" });
  });

  it("reads only: seven SELECTs, no batch, no write, no request_nonce row; the same bytes again get the same answer", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "own-read-only-mark");
    const req = await hub.sign(g.owner.device, g.guildId, "GET", ME);
    const copy = req.clone();
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(req, rec.db);
    expect(res.status).toBe(200);
    const first = await res.text();
    expect(rec.log.map((r) => r.sql)).toEqual([QUERIES.deviceFind.sql, QUERIES.guildGet.sql, QUERIES.memberGet.sql, QUERIES.sectionListMember.sql, QUERIES.consentList.sql, QUERIES.contactList.sql, QUERIES.memberDiscordLinked.sql]);
    expect(writesBy(rec.log)).toEqual([]);
    expect(rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)).toBe(0);
    expect(await (await hub.call(copy)).text()).toBe(first);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g.guildId)).toBe(0);
  });

  it("reads the hub clock once per request", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "one-clock-mark");
    let reads = 0;
    const clock = { now: () => (reads++, hub.now) };
    const deps = await hubDeps({ members: hub.d1.members, ...hub.secrets }, clock, hub.idp.factory, hub.limits);
    const req = await hub.sign(g.owner.device, g.guildId, "GET", ME);
    const res = await handle(req, { hub: () => Promise.resolve(deps) });
    expect([res.status, reads]).toEqual([200, 1]);
  });

  it("stale bands from refreshed_at (fresh ≤ 24 h, aging ≤ 7 d, stale after); age from observed_at; gone at expiry, never 0", async () => {
    expect([FRESH_MAX_MS, AGING_MAX_MS]).toEqual([DAY, 7 * DAY]);
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "stale-band-mark", T0 - HOUR);
    const at = async (t: number) => {
      hub.now = t;
      const b = await read(g.owner, g);
      return b.sections.map((s) => [s["stale_band"], s["age_ms"]]);
    };
    expect(await at(T0)).toEqual([["fresh", HOUR]]);
    expect(await at(T0 + DAY)).toEqual([["fresh", DAY + HOUR]]);
    expect(await at(T0 + DAY + 1)).toEqual([["aging", DAY + HOUR + 1]]);
    expect(await at(T0 + 7 * DAY)).toEqual([["aging", 7 * DAY + HOUR]]);
    expect(await at(T0 + 7 * DAY + 1)).toEqual([["stale", 7 * DAY + HOUR + 1]]);
    expect(await at(T0 + RETENTION_MS - 1)).toEqual([["stale", RETENTION_MS + HOUR - 1]]);
    // At expiry the row is absent: no section, no 0 in its place. The consent grant is still listed.
    hub.now = T0 + RETENTION_MS;
    const gone = await read(g.owner, g);
    expect([gone.sections, gone.consents.length]).toEqual([[], 1]);
  });

  it("a heartbeat refreshes the band (refreshed_at) while the age (observed_at) keeps growing", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "heartbeat-band-mark", T0 - HOUR);
    hub.now = T0 + 8 * DAY;
    expect((await read(g.owner, g)).sections.map((s) => s["stale_band"])).toEqual(["stale"]);
    expect((await hub.signed(g.owner.device, g.guildId, "POST", "/v1/heartbeat")).status).toBe(200);
    hub.now += UPLOAD_SLOT_MS;
    const s = (await read(g.owner, g)).sections[0];
    expect([s?.["stale_band"], s?.["refreshed_at"], s?.["age_ms"]]).toEqual(["fresh", T0 + 8 * DAY, 8 * DAY + HOUR + UPLOAD_SLOT_MS]);
  });

  it("a revoked consent is not listed, and its sections are gone", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "revoked-consent-mark");
    await hub.tenant.query({ guildId: g.guildId, memberId: g.owner.memberId }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });
    const b = await read(g.owner, g);
    expect([b.sections, b.consents]).toEqual([[], []]);
  });

  it("R2 core.confirmation (audience self): granted and uploaded through the routes, served to its own member only (revision and result in data); another member of the guild or another guild never sees it", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const n = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, n.memberId, "core-neighbour-mark");
    await storeMarkedSection(hub, other.guildId, other.owner.memberId, "core-other-guild-mark");
    const doc = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/core_pending.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    const at = new Date(T0 - MIN).toISOString();
    doc.generated_at = at;
    for (const s of doc.sections) s.observed_at = at;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: "core.confirmation", catalog_version: 1, section_version: 1 })).status).toBe(200);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", doc)).status).toBe(200);
    const mine = await read(m, g);
    expect(mine.sections).toEqual([expect.objectContaining({ kind: "core.confirmation", consent_group: "core.confirmation", audience: "self", catalog_version: 1, source: "saved_variables", confidence: "verified", observed_at: at, data: { core_revision: 1, result: "pending" } })]);
    expect(mine.consents).toEqual([{ consent_group: "core.confirmation", audience: "self", catalog_version: 1, section_version: 1, granted_at: T0 }]);
    for (const [viewer, guild] of [[n, g], [other.owner, other]] as const) {
      const text = await (await me(viewer, guild)).text();
      expect(text).toContain("mark");
      expect(text).not.toMatch(/core\.confirmation|core_revision|saved_variables/);
    }
  });

  it("a stored copy is served by the catalog only: a key outside it is never served", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "catalog-only-mark");
    const extra = JSON.stringify({ kind: KIND, section_version: 1, consent_group: KIND, observed_at: new Date(T0 - MIN).toISOString(), source: "addon_files", confidence: "likely", note_outside_catalog: "never-served", entries: [{ family: "catalog-only-mark", version: "1.0", managed: true, forever_compatible: true, path_outside_catalog: "never-served" }] });
    await hub.raw("UPDATE section SET body = ? WHERE guild_id = ? AND member_id = ?", extra, g.guildId, g.owner.memberId);
    const text = await (await me(g.owner, g)).text();
    expect(text).not.toContain("never-served");
    expect(JSON.parse(text)).toMatchObject({ sections: [{ confidence: "likely", data: { entries: [{ family: "catalog-only-mark", version: "1.0", managed: true, forever_compatible: true }] } }] });
  });

  it("a stored copy that does not match its catalog section is null with a reason, never a guess", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "unreadable-mark", T0 - HOUR);
    await hub.raw("UPDATE section SET body = ? WHERE guild_id = ? AND member_id = ?", JSON.stringify({ kind: KIND, entries: "unreadable-mark" }), g.guildId, g.owner.memberId);
    const s = (await read(g.owner, g)).sections[0];
    expect(s).toMatchObject({ kind: KIND, source: null, confidence: null, observed_at: new Date(T0 - HOUR).toISOString(), age_ms: HOUR, stale_band: "fresh", data: null, unknown_reason: "unreadable" });
    expect(JSON.stringify(s)).not.toContain("unreadable-mark");
  });
});

describe("GET /v1/me: contact opt-ins and discord_linked (H-06b)", () => {
  it("discord_linked is true for a linked member, and no Discord identifier appears in the body or headers in any encoding", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, m.memberId, "discord-linked-mark");
    const fx = await linkDiscord(hub, g.guildId, m.memberId);
    const res = await me(m, g);
    expect(res.status).toBe(200);
    const surface = await surfaceOf(res.clone());
    expect(leaks(surface, fx.forms)).toEqual([]);
    const body = (await res.json()) as MeBody;
    expect(body.discord_linked).toBe(true);
    const keys = JSON.stringify(body).match(/"[a-z_]+":/g) ?? [];
    for (const k of ["discord_id", "discord_id_enc", "discord_id_hmac", "discord_login_hmac", "role_connection_enc", ...FORBIDDEN_KEYS]) expect(keys).not.toContain(`"${k}":`);
    // The check itself catches a leak: each planted form of each fixture value is found.
    for (const [label, v] of fx.forms) expect(leaks(`{"x":${v}}`, fx.forms)).toContain(label);
  });

  it("no Discord identifier appears in an error from GET /v1/me either (closed guild, revoked device)", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const fx = await linkDiscord(hub, g.guildId, m.memberId);
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId);
    const closed = await me(m, g);
    expect(closed.status).toBe(403);
    expect(leaks(await surfaceOf(closed), fx.forms)).toEqual([]);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    const revoked = await me(m, g);
    expect(revoked.status).toBe(401);
    expect(leaks(await surfaceOf(revoked), fx.forms)).toEqual([]);
  });

  it("discord_linked is false without a stored Discord ID (even next to a linked member), true with the ID alone", async () => {
    const g = await seedGuild(hub);
    const linked = await addMember(hub, g.guildId);
    const plain = await addMember(hub, g.guildId);
    await linkDiscord(hub, g.guildId, linked.memberId);
    expect([(await read(plain, g)).discord_linked, (await read(g.owner, g)).discord_linked, (await read(linked, g)).discord_linked]).toEqual([false, false, true]);
    const keys = await importHubKeys(hub.secrets);
    const raw = fakeSnowflake();
    await hub.tenant.query({ guildId: g.guildId, memberId: plain.memberId }, "memberSetDiscord", { discord_id_enc: await encryptAtRest(keys, { guildId: g.guildId, memberId: plain.memberId, column: "discord_id_enc" }, raw), discord_id_hmac: await lookupHash(keys, "discord-id", raw), updated_at: T0 });
    expect((await read(plain, g)).discord_linked).toBe(true);
  });

  it("memberDiscordLinked returns only a 0/1 count, never a Discord column", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const q = async (x: TestMember) => (await hub.tenant.query({ guildId: g.guildId, memberId: x.memberId }, "memberDiscordLinked", {})).rows;
    expect(await q(m)).toEqual([{ discord_linked: 0 }]);
    await linkDiscord(hub, g.guildId, m.memberId);
    expect(await q(m)).toEqual([{ discord_linked: 1 }]);
    expect(QUERIES.memberDiscordLinked.sql).toMatch(/^SELECT count\(discord_id_hmac\) AS discord_linked FROM member WHERE/);
  });

  it("contact: the signer's own opt-ins, stopped ones included, sorted by kind, exactly kind / opted_in_at / stopped_at", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    await hub.tenant.query(ctx, "contactOptIn", { kind: "linked_role", opted_in_at: T0 });
    await hub.tenant.query(ctx, "contactOptIn", { kind: "board", opted_in_at: T0 + MIN });
    await hub.tenant.query(ctx, "contactOptIn", { kind: "dm_weekly_recap", opted_in_at: T0 });
    await hub.tenant.query(ctx, "contactStop", { kind: "dm_weekly_recap", stopped_at: T0 + 2 * MIN });
    // Another member's opt-in is never shown.
    await hub.tenant.query({ guildId: g.guildId, memberId: g.owner.memberId }, "contactOptIn", { kind: "dm_raid_ready", opted_in_at: T0 });
    expect((await read(m, g)).contact).toEqual([
      { kind: "board", opted_in_at: T0 + MIN, stopped_at: null },
      { kind: "dm_weekly_recap", opted_in_at: T0, stopped_at: T0 + 2 * MIN },
      { kind: "linked_role", opted_in_at: T0, stopped_at: null },
    ]);
    expect((await read(g.owner, g)).contact).toEqual([{ kind: "dm_raid_ready", opted_in_at: T0, stopped_at: null }]);
  });
});

describe("GET /v1/me: who gets what", () => {
  it.each<[Status]>([["pending"], ["suspended"]])("a %s member reads its own rows", async (status) => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId, "member", status);
    await storeMarkedSection(hub, g.guildId, m.memberId, `own-${status}-mark`);
    const b = await read(m, g);
    expect([b.member.status, JSON.stringify(b.sections).includes(`own-${status}-mark`)]).toEqual([status, true]);
  });

  it("a frozen guild still serves the member's own rows; a closed guild is 403 guild_closed", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "frozen-closed-mark");
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    expect(JSON.stringify((await read(g.owner, g)).sections)).toContain("frozen-closed-mark");
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId);
    expect(await out(await me(g.owner, g))).toEqual(fail(403, "guild_closed"));
  });

  it("auth refusals: unknown device, bad signature, another guild, stale, missing headers", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    expect(await out(await me(await TestDevice.create(), a))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await me(await TestDevice.create(), a, { headerDeviceId: a.owner.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await me(a.owner, b))).toEqual(fail(401, "auth_invalid"));
    const stale = await me(a.owner, a, { timestamp: hub.now - 6 * MIN });
    expect([stale.status, await stale.json(), stale.headers.get("Date")]).toEqual([401, { ok: false, error: "auth_stale" }, new Date(hub.now).toUTCString()]);
    expect(await out(await hub.call(new Request(`${HOST}${ME}`)))).toEqual(fail(401, "auth_missing"));
  });
});

/** GET /v1/me under the cross-tenant harness: each identity sees its own rows only, or gets the stated refusal. */
const ME_PROBE: ReadProbe = {
  method: "GET",
  path: ME,
  expected(world: IsolationWorld, id: Identity) {
    if (id.kind === "unauthenticated") return [401, "auth_missing"];
    if (["revoked_device", "removed_member", "unknown_device", "other_guild", "header_guild_mismatch"].includes(id.kind)) return [401, "auth_invalid"];
    if (id.home && world.guilds[id.home].status === "closed") return [403, "guild_closed"];
    return [200, null];
  },
  visible: (_world, id) => (id.marker ? [id.marker] : []),
  complete: true,
};

describe("GET /v1/me: cross-tenant isolation (helpers-isolation)", () => {
  it("every identity in two guilds (plus a frozen and a closed one): own rows only, or the stated refusal; no ids, no other guild's rows", async () => {
    const world = await seedIsolationWorld(hub);
    expect(world.identities.map((i) => i.label)).toEqual([
      "A owner", "A officer", "A member", "A pending", "A suspended", "A revoked_device", "A removed_member",
      "A non_sharer (never)", "A non_sharer (revoked)", "A non_sharer (expired)",
      "B owner", "B officer", "B member", "B pending", "B suspended", "B revoked_device", "B removed_member",
      "F member (frozen guild)", "C member (closed guild)",
      "unknown device in A", "A member signing for B", "A member signing for A, B in the header", "unauthenticated",
    ]);
    const probed = await probeAll(world, ME_PROBE);
    expectNoFindings(isolationFindings(world, ME_PROBE, probed));
    // The harness itself catches a leak: a probe that lets nobody see anything flags every own-row read.
    const strict: ReadProbe = { ...ME_PROBE, visible: () => [] };
    expect(isolationFindings(world, strict, probed).filter((f) => f.includes("may not see")).length).toBe(probed.filter((p) => p.status === 200 && p.id.marker).length);
  });

  it("a revoked device and a removed member get nothing at once", async () => {
    const world = await seedIsolationWorld(hub);
    expectNoFindings(await cutOffFindings(world, ME_PROBE, { revoked: [401, "auth_invalid"], removed: [401, "auth_invalid"] }));
  });
});
