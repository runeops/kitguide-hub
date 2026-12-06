// H-03 fixup 1 on local D1: shared sections exist and are seen only under an active share consent for the same
// group and versions, and only until they expire (KITGUIDE §2 push only, opt-in, revocable; MODULE rules 7, 12).
// Time comparisons bind the tenant's injected clock, never a caller value. Ids and bytes are random, made here.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { Tenant, TenantError, type TenantContext } from "../../src/db/tenant.ts";
import { MAX_NOW_MS, MIN_NOW_MS } from "../../src/time.ts";
import { bytes, localD1s, newId, sqlError, type LocalD1s } from "../helpers-d1.ts";

const T0 = 1_800_000_000_000;
let nowMs = T0;
let clockCalls = 0;
const clock = { now: () => (clockCalls++, nowMs) };
let d1: LocalD1s;
let db: Tenant;

const G = newId();
const guild: TenantContext = { guildId: G };
const member = (): TenantContext => ({ guildId: G, memberId: newId() });

interface Up { group?: string; cv?: number; sv?: number; expires?: number }
const upload = (ctx: TenantContext, kind: string, o: Up = {}) =>
  db.query(ctx, "sectionUpsert", {
    kind,
    consent_group: o.group ?? kind,
    catalog_version: o.cv ?? 1,
    section_version: o.sv ?? 1,
    observed_at: T0,
    expires_at: o.expires ?? nowMs + RETENTION_MS,
    content_hash: bytes(32),
    body: JSON.stringify({ kind }),
  });
const grant = (ctx: TenantContext, group: string, cv = 1, sv = 1) =>
  db.query(ctx, "consentGrant", { consent_group: group, audience: "guild", catalog_version: cv, section_version: sv, granted_at: T0 });
const revoke = (ctx: TenantContext, group: string) => db.query(ctx, "consentRevoke", { consent_group: group, revoked_at: nowMs });
const get = async (ctx: TenantContext, kind: string) => (await db.query(ctx, "sectionGet", { kind })).rows;
const list = async (kind: string) => (await db.query(guild, "sectionListGuild", { kind, limit: 1000 })).rows.map((r) => r.member_id);

/** Stored sections for a member, read directly (bypasses the tenant layer; tests only). */
async function stored(ctx: TenantContext): Promise<string[]> {
  const r = await d1.members.prepare("SELECT kind FROM section WHERE guild_id = ? AND member_id = ? ORDER BY kind").bind(ctx.guildId, ctx.memberId ?? "").all<{ kind: string }>();
  return r.results.map((x) => x.kind);
}
async function enroll(): Promise<TenantContext> {
  const ctx = member();
  await db.query(ctx, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 });
  return ctx;
}
const code = async (p: Promise<unknown>) => {
  try {
    await p;
    return "ok";
  } catch (e) {
    return e instanceof TenantError ? e.code : `other: ${e instanceof Error ? e.message : String(e)}`;
  }
};
const at = async <T>(t: number, fn: () => Promise<T>): Promise<T> => {
  const before = nowMs;
  nowMs = t;
  try {
    return await fn();
  } finally {
    nowMs = before;
  }
};

beforeAll(async () => {
  d1 = await localD1s();
  db = new Tenant(d1.members, clock);
  await db.query(guild, "guildInsert", { status: "active", created_at: T0 });
});
afterAll(() => d1?.dispose());

describe("sectionUpsert writes only under an active consent for the same group and versions", () => {
  it.each<[string, (m: TenantContext) => Promise<unknown>, Up]>([
    ["no consent row", async () => undefined, {}],
    ["a revoked consent", async (m) => { await grant(m, "addons.inventory"); await revoke(m, "addons.inventory"); }, {}],
    ["consent for another group", (m) => grant(m, "addons.other"), {}],
    ["another catalog version", (m) => grant(m, "addons.inventory", 2, 1), {}],
    ["another section version", (m) => grant(m, "addons.inventory", 1, 2), {}],
    ["consent held by another member only", async () => grant(await enroll(), "addons.inventory"), {}],
  ])("writes 0 rows with %s", async (_case, setup, o) => {
    const m = await enroll();
    await setup(m);
    const r = await upload(m, "addons.inventory", o);
    expect([r.rowsWritten, r.changes]).toEqual([0, 0]);
    expect(await stored(m)).toEqual([]);
  });

  it("writes under an active matching consent, stamping received and refreshed times from the clock", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory", 3, 2);
    const r = await at(T0 + 500, () => upload(m, "addons.inventory", { cv: 3, sv: 2, expires: T0 + 500 + RETENTION_MS }));
    expect(r.changes).toBe(1);
    expect(r.rowsWritten).toBeGreaterThan(0);
    const [row] = await get(m, "addons.inventory");
    expect(row).toMatchObject({ consent_group: "addons.inventory", catalog_version: 3, section_version: 2, received_at: T0 + 500, refreshed_at: T0 + 500 });
  });

  it("an expiry more than 30 days past the clock is refused by the schema (the caller cannot pick refreshed_at)", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    expect(await code(upload(m, "addons.inventory", { expires: nowMs + RETENTION_MS + 1 }))).toMatch(/CHECK constraint failed/);
  });

  it("the time binds come from the clock only", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    const p = { kind: "addons.inventory", consent_group: "addons.inventory", catalog_version: 1, section_version: 1, observed_at: T0, expires_at: T0 + 1, content_hash: bytes(32), body: "{}" };
    expect(await code(db.query(m, "sectionUpsert", { ...p, now: T0 } as never))).toBe("ctx_only");
    expect(await code(db.query(m, "sectionUpsert", { ...p, received_at: T0 } as never))).toBe("unknown_param");
    expect(await code(db.query(guild, "sectionListGuild", { kind: "addons.inventory", expires_at: 0, limit: 10 } as never))).toBe("unknown_param");
  });
});

describe("revoking a consent group removes the member's sections in that group in the same statement", () => {
  it("deletes only that member's sections in that group", async () => {
    const m = await enroll();
    const other = await enroll();
    for (const ctx of [m, other]) await grant(ctx, "addons");
    await grant(m, "raid");
    await upload(m, "addons.inventory", { group: "addons" });
    await upload(m, "addons.bags", { group: "addons" });
    await upload(m, "raid.ready", { group: "raid" });
    await upload(other, "addons.inventory", { group: "addons" });
    expect(await stored(m)).toEqual(["addons.bags", "addons.inventory", "raid.ready"]);

    const r = await revoke(m, "addons");
    expect(r.changes).toBe(3); // the consent row and its two sections, in one statement
    expect(await stored(m)).toEqual(["raid.ready"]);
    expect(await stored(other)).toEqual(["addons.inventory"]);
    expect(await list("addons.inventory")).toContain(other.memberId);
    expect(await list("addons.inventory")).not.toContain(m.memberId);
  });

  it("re-granting does not bring revoked sections back", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    await upload(m, "addons.inventory");
    await revoke(m, "addons.inventory");
    await grant(m, "addons.inventory");
    expect(await stored(m)).toEqual([]);
    expect(await get(m, "addons.inventory")).toEqual([]);
  });

  it("re-granting at other versions drops sections stored at the old versions", async () => {
    const m = await enroll();
    await grant(m, "addons");
    await upload(m, "addons.inventory", { group: "addons" });
    await grant(m, "addons", 1, 2);
    expect(await stored(m)).toEqual([]);
    await upload(m, "addons.inventory", { group: "addons", sv: 2 });
    await grant(m, "addons", 1, 2); // same versions: kept
    expect(await stored(m)).toEqual(["addons.inventory"]);
  });

  it("deleting a consent row (forget, H-07) takes its sections too", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    await upload(m, "addons.inventory");
    expect(await sqlError(d1.members, "DELETE FROM consent WHERE guild_id = ? AND member_id = ?", G, m.memberId ?? "")).toBeNull();
    expect(await stored(m)).toEqual([]);
  });

  it("the member D1 has exactly the two consent triggers on consent (H-04b's signed-write triggers are elsewhere)", async () => {
    const r = await d1.members.prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'consent' ORDER BY name").all();
    expect(r.results).toEqual([
      { name: "consent_delete_drops_sections", tbl_name: "consent" },
      { name: "consent_update_drops_uncovered_sections", tbl_name: "consent" },
    ]);
  });
});

describe("reads and refreshes need an active matching consent (defense in depth)", () => {
  // Rows planted with raw SQL, as if a write path had skipped the guard: the reads must still hide them.
  const plant = async (m: TenantContext, kind: string, group: string, sv: number) => {
    const sql = "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, '{}')";
    expect(await sqlError(d1.members, sql, G, m.memberId ?? "", kind, sv, group, T0, T0, T0, T0 + RETENTION_MS, bytes(32))).toBeNull();
  };
  const consentRow = (m: TenantContext, group: string, revokedAt: number | null) =>
    sqlError(d1.members, "INSERT INTO consent (guild_id, member_id, consent_group, audience, catalog_version, section_version, granted_at, revoked_at) VALUES (?, ?, ?, 'guild', 1, 1, ?, ?)", G, m.memberId ?? "", group, T0, revokedAt);

  it.each<[string, (m: TenantContext) => Promise<unknown>, number]>([
    ["no consent row", async () => undefined, 1],
    ["a revoked consent", (m) => consentRow(m, "stale.kind", T0 + 1), 1],
    ["a consent at another section version", (m) => consentRow(m, "stale.kind", null), 2],
  ])("hides a stored section with %s from sectionGet, sectionListGuild and sectionHeartbeat", async (_case, setup, sv) => {
    const m = await enroll();
    await setup(m);
    await plant(m, "stale.kind", "stale.kind", sv);
    expect(await stored(m)).toEqual(["stale.kind"]);
    expect(await get(m, "stale.kind")).toEqual([]);
    expect(await list("stale.kind")).not.toContain(m.memberId);
    const hb = await db.query(m, "sectionHeartbeat", { expires_at: nowMs + RETENTION_MS });
    expect(hb.changes).toBe(0);
  });
});

describe("expired sections are never read or revived", () => {
  it("sectionGet and sectionListGuild stop returning a row once the clock reaches expires_at", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    await upload(m, "addons.inventory", { expires: T0 + 1000 });
    expect(await at(T0 + 999, () => get(m, "addons.inventory"))).toHaveLength(1);
    expect(await at(T0 + 999, () => list("addons.inventory"))).toContain(m.memberId);
    expect(await at(T0 + 1000, () => get(m, "addons.inventory"))).toEqual([]);
    expect(await at(T0 + 1000, () => list("addons.inventory"))).not.toContain(m.memberId);
    expect(await at(T0 + RETENTION_MS * 2, () => get(m, "addons.inventory"))).toEqual([]);
  });

  it("a heartbeat does not revive an expired row, and refreshes a live one to the clock", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    await upload(m, "addons.inventory", { expires: T0 + 1000 });
    const late = await at(T0 + 1000, () => db.query(m, "sectionHeartbeat", { expires_at: T0 + 1000 + RETENTION_MS }));
    expect(late.changes).toBe(0);
    const ok = await at(T0 + 900, () => db.query(m, "sectionHeartbeat", { expires_at: T0 + 900 + RETENTION_MS }));
    expect(ok.changes).toBe(1);
    expect((await get(m, "addons.inventory"))[0]).toMatchObject({ refreshed_at: T0 + 900, expires_at: T0 + 900 + RETENTION_MS });
  });
});

describe("the tenant clock", () => {
  it.each<[string, unknown]>([
    ["zero", 0],
    ["negative", -1],
    ["NaN", Number.NaN],
    ["a fraction", T0 + 0.5],
    ["beyond safe integers", 2 ** 60],
    ["a string", String(T0)],
    ["just before 2026-01-01", MIN_NOW_MS - 1],
    ["just after 2100-01-01", MAX_NOW_MS + 1],
  ])("refuses %s before touching the database", async (_case, bad) => {
    const m = await enroll();
    const broken = new Tenant(d1.members, { now: () => bad as number });
    expect(await code(broken.query(m, "sectionGet", { kind: "addons.inventory" }))).toBe("bad_clock");
    expect(await code(broken.query(guild, "sectionListGuild", { kind: "addons.inventory", limit: 1 }))).toBe("bad_clock");
    expect(await code(broken.query(m, "sectionHeartbeat", { expires_at: T0 + 1 }))).toBe("bad_clock");
    // Statements that bind no time still run.
    expect(await code(broken.query(m, "memberGet", {}))).toBe("ok");
  });

  it("accepts the bounds themselves", async () => {
    for (const t of [MIN_NOW_MS, MAX_NOW_MS]) {
      const edge = new Tenant(d1.members, { now: () => t });
      expect(await code(edge.query(guild, "sectionListGuild", { kind: "addons.inventory", limit: 1 }))).toBe("ok");
    }
  });

  it("a batch reads the clock once and binds the same now everywhere", async () => {
    const m = await enroll();
    await grant(m, "addons.inventory");
    clockCalls = 0;
    await db.batch(m, [
      ["sectionUpsert", { kind: "addons.inventory", consent_group: "addons.inventory", catalog_version: 1, section_version: 1, observed_at: T0, expires_at: nowMs + RETENTION_MS, content_hash: bytes(32), body: "{}" }],
      ["sectionHeartbeat", { expires_at: nowMs + RETENTION_MS }],
    ]);
    expect(clockCalls).toBe(1);
  });
});

describe("sibling statements: revoked devices and expired invites", () => {
  it("deviceGet does not return a revoked device", async () => {
    const m = await enroll();
    const device = newId();
    await db.query(m, "deviceInsert", { device_id: device, key_alg: "ed25519", public_key: bytes(32), created_at: T0 });
    expect((await db.query(m, "deviceGet", { device_id: device })).rows).toHaveLength(1);
    await db.query(m, "deviceRevoke", { device_id: device, revoked_at: T0 + 1 });
    expect((await db.query(m, "deviceGet", { device_id: device })).rows).toEqual([]);
  });

  it("inviteRedeem refuses an expired invite and stamps redeemed_at from the clock", async () => {
    const officer = await enroll();
    const make = async () => {
      const id = newId();
      await db.query(guild, "inviteInsert", { invite_id: id, code_hash: bytes(32), role: "member", created_by: officer.memberId ?? "", created_at: T0, expires_at: T0 + 1000 });
      return id;
    };
    const expired = await make();
    const late = await at(T0 + 1000, () => db.query(guild, "inviteRedeem", { invite_id: expired, redeemed_by: newId() }));
    expect(late.changes).toBe(0);
    const live = await make();
    const ok = await at(T0 + 999, () => db.query(guild, "inviteRedeem", { invite_id: live, redeemed_by: newId() }));
    expect(ok.changes).toBe(1);
    const row = await d1.members.prepare("SELECT redeemed_at FROM invite WHERE guild_id = ? AND invite_id = ?").bind(G, live).all<{ redeemed_at: number }>();
    expect(row.results[0]?.redeemed_at).toBe(T0 + 999);
  });
});
