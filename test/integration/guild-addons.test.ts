// H-06b: GET /v1/guild/addons, the guild addon matrix (G1-SLICES H-06; MODULE rules 6, 10 and 11). A signed READ like
// GET /v1/me: verified KG-SIG-V1, empty body, no query, one clock read, nothing written. It lists the live, covered
// catalog sections of the active members of the signer's guild who share them, cut to what the viewer's role may see,
// each with source, observed_at, confidence, age and a stale band, and never lists a non-sharer. The cross-tenant harness
// (test/helpers-isolation.ts) runs every identity against it. All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { handle, hubDeps, SIGNED_READ_ROUTES } from "../../src/index.ts";
import { MATRIX_LIMIT } from "../../src/routes/read.ts";
import { ROOT } from "../helpers.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, HOST, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Role, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";
import {
  cutOffFindings, expectNoFindings, FORBIDDEN_KEYS, isolationFindings, leaks, linkDiscord, probeAll, seedIsolationWorld, SHARER_FORBIDDEN_KEYS, storeMarkedSection, surfaceOf,
  type Identity, type IsolationWorld, type ReadProbe,
} from "../helpers-isolation.ts";

const MATRIX = "/v1/guild/addons";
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

interface Sharer {
  member_id: string;
  is_self: boolean;
  sections: Record<string, unknown>[];
}
interface MatrixBody {
  ok: true;
  served_at: number;
  viewer: { role: string };
  sharers: Sharer[];
}
const out = async (res: Response) => [res.status, await res.json()] as const;
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const matrix = (m: TestMember | TestDevice, g: Seeded | string, opts = {}) => hub.signed("device" in m ? m.device : m, typeof g === "string" ? g : g.guildId, "GET", MATRIX, undefined, opts);
const read = async (m: TestMember, g: Seeded): Promise<MatrixBody> => {
  const res = await matrix(m, g);
  expect(res.status).toBe(200);
  return (await res.json()) as MatrixBody;
};
const ids = (b: MatrixBody) => b.sharers.map((s) => s.member_id);
const sorted = (...xs: string[]) => [...xs].sort((a, b) => a.localeCompare(b));
const writesBy = (log: ReturnType<typeof recordingD1>["log"]) => log.filter((r) => r.batch !== null || !/^SELECT /.test(r.sql));
function share(observedAt: string) {
  const d = structuredClone(VALID);
  d.generated_at = observedAt;
  for (const s of d.sections) s.observed_at = observedAt;
  return d;
}

describe("GET /v1/guild/addons: mounted as a signed read", () => {
  it("is a GET signed read; other methods are 405", async () => {
    expect(SIGNED_READ_ROUTES[MATRIX]?.[0]).toBe("GET");
    expect(SIGNED_READ_ROUTES[MATRIX]?.[1].name).toBe("readGuildAddons");
    const g = await seedGuild(hub);
    const res = await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", MATRIX, {}));
    expect([res.status, res.headers.get("Allow")]).toEqual([405, "GET"]);
  });

  it("refuses a query string (a bare ? too) and a body", async () => {
    const g = await seedGuild(hub);
    for (const q of ["?member_id=x", "?"]) {
      const req = await hub.sign(g.owner.device, g.guildId, "GET", MATRIX);
      expect(await out(await hub.call(new Request(`${HOST}${MATRIX}${q}`, { headers: req.headers })))).toEqual(fail(400, "bad_request"));
    }
  });
});

describe("GET /v1/guild/addons: the guild's sharers", () => {
  it("grant, upload, then read as an officer: the sharer by member id, catalog fields with source, observed_at, confidence, age and stale band; no-store", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const m = await addMember(hub, g.guildId);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 })).status).toBe(200);
    const observedAt = new Date(T0 - HOUR).toISOString().replace(".000Z", ".123456789Z");
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share(observedAt))).status).toBe(200);
    hub.now = T0 + 2 * HOUR;
    const res = await matrix(officer, g);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await out(res)).toEqual([200, {
      ok: true,
      served_at: T0 + 2 * HOUR,
      viewer: { role: "officer" },
      sharers: [{
        member_id: m.memberId,
        is_self: false,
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
          data: { entries: VALID.sections[0]?.entries },
        }],
      }],
    }]);
  });

  it("member, officer and owner all see the same guild-audience rows; each sees itself marked is_self", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const m = await addMember(hub, g.guildId);
    for (const [x, mark] of [[g.owner, "own-owner-mark"], [officer, "own-officer-mark"], [m, "own-member-mark"]] as const) await storeMarkedSection(hub, g.guildId, x.memberId, mark);
    const all = sorted(g.owner.memberId, officer.memberId, m.memberId);
    for (const [viewer, role] of [[g.owner, "owner"], [officer, "officer"], [m, "member"]] as const) {
      const b = await read(viewer, g);
      expect([b.viewer.role, ids(b)]).toEqual([role, all]);
      expect(b.sharers.filter((s) => s.is_self).map((s) => s.member_id)).toEqual([viewer.memberId]);
      for (const mark of ["own-owner-mark", "own-officer-mark", "own-member-mark"]) expect(JSON.stringify(b)).toContain(mark);
    }
  });

  it("R2 self rows: a live, covered core.confirmation (catalog audience self) is in no viewer's matrix (member, officer, owner, nor its owner's is_self row); a core-only member is not listed", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const b = await addMember(hub, g.guildId);
    const coreOnly = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, b.memberId, "self-only-b-mark");
    for (const x of [b, coreOnly]) {
      const ctx = { guildId: g.guildId, memberId: x.memberId };
      await hub.tenant.query(ctx, "consentGrant", { consent_group: "core.confirmation", audience: "self", catalog_version: 1, section_version: 1, granted_at: hub.now });
      const body = JSON.stringify({ kind: "core.confirmation", section_version: 1, consent_group: "core.confirmation", observed_at: new Date(hub.now - MIN).toISOString(), source: "saved_variables", confidence: "verified", core_revision: 4, result: "observed" });
      await hub.tenant.query(ctx, "sectionUpsert", { kind: "core.confirmation", observed_at: hub.now - MIN, expires_at: hub.now + RETENTION_MS, content_hash: crypto.getRandomValues(new Uint8Array(32)), body, consent_group: "core.confirmation", catalog_version: 1, section_version: 1 });
    }
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND kind = 'core.confirmation'", g.guildId)).toBe(2);
    for (const [viewer, role] of [[g.owner, "owner"], [officer, "officer"], [b, "member"], [coreOnly, "member"]] as const) {
      const body = await read(viewer, g);
      expect([body.viewer.role, ids(body), body.sharers[0]?.is_self], role).toEqual([role, [b.memberId], viewer === b]);
      expect(body.sharers[0]?.sections.map((s) => s["kind"])).toEqual([KIND]);
      expect(JSON.stringify(body)).toContain("self-only-b-mark");
      expect(JSON.stringify(body)).not.toMatch(/core|revision|result|saved_variables/);
    }
  });

  it("never lists a non-sharer: no section, revoked consent, expired, pending, suspended or removed members are absent, with no stub", async () => {
    const g = await seedGuild(hub);
    const sharer = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, sharer.memberId, "sharer-mark");
    const never = await addMember(hub, g.guildId);
    const revoked = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, revoked.memberId, "revoked-mark");
    await hub.tenant.query({ guildId: g.guildId, memberId: revoked.memberId }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });
    const expired = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, expired.memberId, "expired-mark", T0 - 31 * DAY);
    await hub.raw("UPDATE section SET received_at = ?, refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ?", T0 - RETENTION_MS, T0 - RETENTION_MS, T0, g.guildId, expired.memberId);
    const hidden: [string, TestMember][] = [];
    for (const status of ["pending", "suspended"] as const satisfies readonly Status[]) {
      const x = await addMember(hub, g.guildId, "member", status);
      await storeMarkedSection(hub, g.guildId, x.memberId, `${status}-mark`);
      hidden.push([`${status}-mark`, x]);
    }
    const removed = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, removed.memberId, "removed-mark");
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, removed.memberId);

    const res = await matrix(g.owner, g);
    const text = await res.text();
    const b = JSON.parse(text) as MatrixBody;
    expect(ids(b)).toEqual([sharer.memberId]);
    for (const x of [g.owner, never, revoked, expired, removed, ...hidden.map(([, x]) => x)]) expect(text).not.toContain(x.memberId);
    for (const mark of ["revoked-mark", "expired-mark", "removed-mark", ...hidden.map(([mk]) => mk)]) expect(text).not.toContain(mark);
    // No flag, count or placeholder for anyone else: the body is exactly these keys.
    expect(Object.keys(b).sort()).toEqual(["ok", "served_at", "sharers", "viewer"]);
    expect(Object.keys(b.sharers[0] ?? {}).sort()).toEqual(["is_self", "member_id", "sections"]);
  });

  it("an empty matrix is an empty list (a guild where nobody shares)", async () => {
    const g = await seedGuild(hub);
    expect((await read(g.owner, g)).sharers).toEqual([]);
  });

  it("only the signer's guild: another guild's sharers never appear", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    await storeMarkedSection(hub, a.guildId, a.owner.memberId, "guild-a-mark");
    await storeMarkedSection(hub, b.guildId, b.owner.memberId, "guild-b-mark");
    const text = await (await matrix(a.owner, a)).text();
    expect([text.includes("guild-a-mark"), text.includes("guild-b-mark"), text.includes(b.owner.memberId), text.includes(b.guildId), text.includes(a.guildId)]).toEqual([true, false, false, false, false]);
  });

  it("R1: a section of a kind outside the hub catalog (no catalog audience) is not listed for member, officer or owner, nor is a member who shares only that", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const officer = await addMember(hub, g.guildId, "officer");
    const plain = await addMember(hub, g.guildId);
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    await hub.tenant.query(ctx, "consentGrant", { consent_group: "addons.other", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    const body = JSON.stringify({ kind: "addons.other", observed_at: new Date(T0).toISOString(), entries: [{ family: "outside-catalog-mark" }] });
    await hub.tenant.query(ctx, "sectionStore", { kind: "addons.other", observed_at: T0, observed_sub_ns: 0, expires_at: T0 + RETENTION_MS, content_hash: new Uint8Array(32).fill(7), body, consent_group: "addons.other", catalog_version: 1, section_version: 1 });
    for (const viewer of [g.owner, officer, plain, m]) {
      const text = await (await matrix(viewer, g)).text();
      expect([text.includes(m.memberId), text.includes("outside-catalog-mark"), JSON.parse(text).sharers]).toEqual([false, false, []]);
    }
  });

  it("reads only: five SELECTs, no batch, no write, no request_nonce row; the same bytes again get the same answer", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "read-only-mark");
    const req = await hub.sign(g.owner.device, g.guildId, "GET", MATRIX);
    const copy = req.clone();
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(req, rec.db);
    expect(res.status).toBe(200);
    const first = await res.text();
    expect(rec.log.map((r) => r.sql)).toEqual([QUERIES.deviceFind.sql, QUERIES.guildGet.sql, QUERIES.memberGet.sql, QUERIES.memberListStatus.sql, QUERIES.sectionMatrixGuild.sql]);
    expect(writesBy(rec.log)).toEqual([]);
    expect(rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)).toBe(0);
    expect(await (await hub.call(copy)).text()).toBe(first);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(MATRIX_LIMIT).toBe(1000);
  });

  it("hits the cap: 1,000 active members is 500 matrix_too_large, not a truncated list; 999 still serves", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "under-cap-mark");
    const fill = async (n: number) => {
      const sql = QUERIES.memberInsert.sql;
      for (let i = 0; i < n; i += 100) {
        const chunk = Math.min(100, n - i);
        await hub.d1.members.batch(Array.from({ length: chunk }, () => hub.d1.members.prepare(sql).bind(g.guildId, newId(), "member", "active", T0, T0)));
      }
    };
    await fill(MATRIX_LIMIT - 2); // owner + 998 others = 999
    expect(ids(await read(g.owner, g))).toEqual([g.owner.memberId]);
    await fill(1); // 1,000 active members: memberListStatus hits the cap
    expect(await out(await matrix(g.owner, g))).toEqual(fail(500, "matrix_too_large"));
  });

  it("Lead boundary: 500 sharers of addons.inventory and core.confirmation (audience self) is 200 with 500 sharers and no core.confirmation rows; hidden rows never count toward the cap", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    const db = hub.d1.members;
    const members = Array.from({ length: 500 }, () => newId());
    const at = hub.now - MIN;
    const stmts = members.flatMap((id) => [
      db.prepare(QUERIES.memberInsert.sql).bind(g.guildId, id, "member", "active", T0, T0),
      ...[KIND, "core.confirmation"].flatMap((kind) => {
        const body = kind === KIND
          ? JSON.stringify(share(new Date(at).toISOString()).sections[0])
          : JSON.stringify({ kind, section_version: 1, consent_group: kind, observed_at: new Date(at).toISOString(), source: "saved_variables", confidence: "verified", core_revision: 2, result: "observed" });
        return [
          db.prepare(QUERIES.consentGrant.sql).bind(g.guildId, id, kind, kind === KIND ? "guild" : "self", 1, 1, hub.now),
          db.prepare(QUERIES.sectionUpsert.sql).bind(kind, at, hub.now, hub.now, hub.now + RETENTION_MS, new Uint8Array(32).fill(5), body, g.guildId, id, kind, 1, 1),
        ];
      }),
    ]);
    for (let i = 0; i < stmts.length; i += 100) await db.batch(stmts.slice(i, i + 100));
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g.guildId)).toBe(1000);
    const res = await matrix(g.owner, g);
    expect(res.status).toBe(200);
    const text = await res.text();
    const body = JSON.parse(text) as MatrixBody;
    expect(ids(body)).toEqual(sorted(...members));
    expect(body.sharers.flatMap((s) => s.sections.map((x) => x["kind"])).every((k) => k === KIND)).toBe(true);
    expect(text).not.toMatch(/core|revision|result|saved_variables/);
  });

  it("reads the hub clock once per request", async () => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "one-clock-mark");
    let reads = 0;
    const clock = { now: () => (reads++, hub.now) };
    const deps = await hubDeps({ members: hub.d1.members, ...hub.secrets }, clock, hub.idp.factory, hub.limits);
    const res = await handle(await hub.sign(g.owner.device, g.guildId, "GET", MATRIX), { hub: () => Promise.resolve(deps) });
    expect([res.status, reads]).toEqual([200, 1]);
  });

  it("stale bands from refreshed_at, age from observed_at; gone at expiry (the sharer with it), never 0", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, m.memberId, "band-mark", T0 - HOUR);
    const at = async (t: number) => {
      hub.now = t;
      return (await read(g.owner, g)).sharers.flatMap((s) => s.sections.map((x) => [x["stale_band"], x["age_ms"]]));
    };
    expect(await at(T0 + DAY)).toEqual([["fresh", DAY + HOUR]]);
    expect(await at(T0 + DAY + 1)).toEqual([["aging", DAY + HOUR + 1]]);
    expect(await at(T0 + 7 * DAY + 1)).toEqual([["stale", 7 * DAY + HOUR + 1]]);
    hub.now = T0 + RETENTION_MS;
    expect((await read(g.owner, g)).sharers).toEqual([]);
  });

  it("served through the catalog only; a copy that does not fit it is null with a reason, never a guess", async () => {
    const g = await seedGuild(hub);
    const a = await addMember(hub, g.guildId);
    const b = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, a.memberId, "catalog-only-mark");
    await storeMarkedSection(hub, g.guildId, b.memberId, "unreadable-mark", T0 - HOUR);
    const extra = JSON.stringify({ kind: KIND, section_version: 1, consent_group: KIND, observed_at: new Date(T0 - MIN).toISOString(), source: "addon_files", confidence: "likely", note_outside_catalog: "never-served", entries: [{ family: "catalog-only-mark", version: "1.0", managed: true, forever_compatible: true, path_outside_catalog: "never-served" }] });
    await hub.raw("UPDATE section SET body = ? WHERE guild_id = ? AND member_id = ?", extra, g.guildId, a.memberId);
    await hub.raw("UPDATE section SET body = ? WHERE guild_id = ? AND member_id = ?", JSON.stringify({ kind: KIND, entries: "unreadable-mark" }), g.guildId, b.memberId);
    const text = await (await matrix(g.owner, g)).text();
    expect(text).not.toContain("never-served");
    expect(text).not.toContain("unreadable-mark");
    const body = JSON.parse(text) as MatrixBody;
    const of = (x: TestMember) => body.sharers.find((s) => s.member_id === x.memberId)?.sections[0];
    expect(of(a)).toMatchObject({ confidence: "likely", data: { entries: [{ family: "catalog-only-mark", version: "1.0", managed: true, forever_compatible: true }] } });
    expect(of(b)).toMatchObject({ kind: KIND, audience: "guild", source: null, confidence: null, observed_at: new Date(T0 - HOUR).toISOString(), age_ms: HOUR, stale_band: "fresh", data: null, unknown_reason: "unreadable" });
  });

  it("no Discord identifier of any sharer or of the viewer appears, in any encoding", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await storeMarkedSection(hub, g.guildId, m.memberId, "discord-sharer-mark");
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "discord-viewer-mark");
    const forms = [...(await linkDiscord(hub, g.guildId, m.memberId)).forms, ...(await linkDiscord(hub, g.guildId, g.owner.memberId)).forms];
    const res = await matrix(g.owner, g);
    expect(res.status).toBe(200);
    expect(leaks(await surfaceOf(res), forms)).toEqual([]);
  });
});

describe("GET /v1/guild/addons: who gets what", () => {
  it.each<[Status, string]>([["pending", "member_pending"], ["suspended", "member_suspended"]])("a %s member gets 403 %s, nothing about any member", async (status, code) => {
    const g = await seedGuild(hub);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, `seen-by-${status}-mark`);
    const m = await addMember(hub, g.guildId, "member", status);
    expect(await out(await matrix(m, g))).toEqual(fail(403, code));
  });

  it.each<[Role]>([["member"], ["officer"], ["owner"]])("an active %s reads a frozen guild's matrix; a closed guild is 403 guild_closed", async (role) => {
    const g = await seedGuild(hub);
    const viewer = role === "owner" ? g.owner : await addMember(hub, g.guildId, role);
    await storeMarkedSection(hub, g.guildId, g.owner.memberId, "frozen-closed-mark");
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    expect(JSON.stringify((await read(viewer, g)).sharers)).toContain("frozen-closed-mark");
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId);
    expect(await out(await matrix(viewer, g))).toEqual(fail(403, "guild_closed"));
  });

  it("auth refusals: unknown device, bad signature, another guild, header mismatch, stale, missing headers, removed member", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    expect(await out(await matrix(await TestDevice.create(), a))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await matrix(await TestDevice.create(), a, { headerDeviceId: a.owner.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await matrix(a.owner, b))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await matrix(a.owner, a, { headerGuildId: b.guildId }))).toEqual(fail(401, "auth_invalid"));
    const stale = await matrix(a.owner, a, { timestamp: hub.now - 6 * MIN });
    expect([stale.status, await stale.json()]).toEqual([401, { ok: false, error: "auth_stale" }]);
    expect(await out(await hub.call(new Request(`${HOST}${MATRIX}`)))).toEqual(fail(401, "auth_missing"));
    const gone = await addMember(hub, a.guildId);
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", a.guildId, gone.memberId);
    expect(await out(await matrix(gone, a))).toEqual(fail(401, "auth_invalid"));
  });
});

const AUTH_INVALID = ["revoked_device", "removed_member", "unknown_device", "other_guild", "header_guild_mismatch"];
/** The sharers an identity may see: the active members of its own guild with a live, covered section. */
const sharersFor = (world: IsolationWorld, id: Identity) => world.stored.filter((s) => s.guildTag === id.home && s.status === "active");

/** GET /v1/guild/addons under the cross-tenant harness: each identity sees exactly its own guild's active sharers, or the stated refusal. */
const MATRIX_PROBE: ReadProbe = {
  method: "GET",
  path: MATRIX,
  expected(world: IsolationWorld, id: Identity) {
    if (id.kind === "unauthenticated") return [401, "auth_missing"];
    if (AUTH_INVALID.includes(id.kind)) return [401, "auth_invalid"];
    if (id.home && world.guilds[id.home].status === "closed") return [403, "guild_closed"];
    if (id.kind === "pending") return [403, "member_pending"];
    if (id.kind === "suspended") return [403, "member_suspended"];
    return [200, null];
  },
  visible: (world, id) => sharersFor(world, id).map((s) => s.marker),
  allowedIds: (world, id) => sharersFor(world, id).map((s) => s.memberId),
  complete: true,
  forbiddenKeys: SHARER_FORBIDDEN_KEYS,
};

describe("GET /v1/guild/addons: cross-tenant isolation (helpers-isolation)", () => {
  it("every identity: exactly its own guild's active sharers (markers and member ids), or the stated refusal; never a non-sharer or another guild", async () => {
    const world = await seedIsolationWorld(hub);
    const probed = await probeAll(world, MATRIX_PROBE);
    expectNoFindings(isolationFindings(world, MATRIX_PROBE, probed));
    expect(probed.map((p) => [p.id.label, p.status])).toEqual([
      ["A owner", 200], ["A officer", 200], ["A member", 200], ["A pending", 403], ["A suspended", 403], ["A revoked_device", 401], ["A removed_member", 401],
      ["A non_sharer (never)", 200], ["A non_sharer (revoked)", 200], ["A non_sharer (expired)", 200],
      ["B owner", 200], ["B officer", 200], ["B member", 200], ["B pending", 403], ["B suspended", 403], ["B revoked_device", 401], ["B removed_member", 401],
      ["F member (frozen guild)", 200], ["C member (closed guild)", 403],
      ["unknown device in A", 401], ["A member signing for B", 401], ["A member signing for A, B in the header", 401], ["unauthenticated", 401],
    ]);
    // Each sharer's marker sits under that sharer's member id, and the non-sharers of A (and F's owner) are absent.
    for (const p of probed.filter((x) => x.status === 200)) {
      const body = JSON.parse(p.text) as MatrixBody;
      const want = sharersFor(world, p.id);
      expect(body.sharers.map((s) => [s.member_id, JSON.stringify(s.sections).includes(want.find((w) => w.memberId === s.member_id)?.marker ?? "-")])).toEqual(
        sorted(...want.map((w) => w.memberId)).map((id) => [id, true]),
      );
    }
    // The harness itself catches a leak: without allowedIds every named sharer is a finding, and a probe that tries
    // to allow a guild id is refused.
    const noIds: ReadProbe = { ...MATRIX_PROBE, allowedIds: () => [] };
    expect(isolationFindings(world, noIds, probed).filter((f) => f.includes("an id appears")).length).toBe(probed.filter((p) => p.status === 200 && sharersFor(world, p.id).length > 0).length);
    const guildIds: ReadProbe = { ...MATRIX_PROBE, allowedIds: (w, id) => [...sharersFor(w, id).map((s) => s.memberId), w.guilds.A.guildId] };
    expect(isolationFindings(world, guildIds, probed).some((f) => f.includes("not a member id"))).toBe(true);
    // And the default (GET /v1/me's) forbidden keys still flag a member_id key here.
    const strictKeys: ReadProbe = { ...MATRIX_PROBE, forbiddenKeys: FORBIDDEN_KEYS };
    expect(isolationFindings(world, strictKeys, probed).some((f) => f.includes("forbidden key member_id"))).toBe(true);
  });

  it("a revoked device and a removed member get nothing at once", async () => {
    const world = await seedIsolationWorld(hub);
    expectNoFindings(await cutOffFindings(world, MATRIX_PROBE, { revoked: [401, "auth_invalid"], removed: [401, "auth_invalid"] }));
  });
});
