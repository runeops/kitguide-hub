// src/db/tenant.ts on local D1: guild scoping, member isolation, context-only ids, bytes-only Discord binds.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { Tenant, TenantError, type TenantContext } from "../../src/db/tenant.ts";
import { bytes, localD1s, newId, type LocalD1s } from "../helpers-d1.ts";

const T0 = 1_800_000_000_000;
let nowMs = T0;
const clock = { now: () => nowMs };
let d1: LocalD1s;
let db: Tenant;
const A = { guildId: newId(), memberId: newId() };
const A2 = { guildId: A.guildId, memberId: newId() };
const B = { guildId: newId(), memberId: newId() };

// received_at and refreshed_at are the tenant clock's now; the group and versions must match an active consent.
const section = (kind: string, n: number) => ({
  kind,
  section_version: 1,
  catalog_version: 1,
  consent_group: kind,
  observed_at: T0,
  expires_at: nowMs + RETENTION_MS,
  content_hash: bytes(32),
  body: JSON.stringify({ kind, n }),
});

beforeAll(async () => {
  d1 = await localD1s();
  db = new Tenant(d1.members, clock);
  for (const ctx of [A, A2, B]) {
    if (ctx !== A2) await db.query(ctx, "guildInsert", { status: "active", created_at: T0 });
    await db.query(ctx, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 });
    await db.query(ctx, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 });
  }
  await db.query(A, "sectionUpsert", section("addons.inventory", 1));
  await db.query(A2, "sectionUpsert", section("addons.inventory", 2));
  await db.query(B, "sectionUpsert", section("addons.inventory", 3));
});
afterAll(() => d1?.dispose());

const code = async (p: Promise<unknown>) => {
  try {
    await p;
    return "ok";
  } catch (e) {
    return e instanceof TenantError ? e.code : `other: ${e instanceof Error ? e.message : String(e)}`;
  }
};

describe("tenant isolation", () => {
  it("a guild read sees only that guild's rows", async () => {
    const a = await db.query({ guildId: A.guildId }, "sectionListGuild", { kind: "addons.inventory", limit: 100 });
    expect(a.rows.map((r) => r.member_id).sort()).toEqual([A.memberId, A2.memberId].sort());
    const b = await db.query({ guildId: B.guildId }, "sectionListGuild", { kind: "addons.inventory", limit: 100 });
    expect(b.rows.map((r) => r.member_id)).toEqual([B.memberId]);
  });

  it("a cross-guild member read returns nothing", async () => {
    expect((await db.query({ guildId: A.guildId, memberId: B.memberId }, "memberGet", {})).rows).toEqual([]);
    expect((await db.query({ guildId: B.guildId, memberId: A.memberId }, "sectionGet", { kind: "addons.inventory" })).rows).toEqual([]);
  });

  it("a member write touches only that member's rows", async () => {
    nowMs = T0 + 10;
    const r = await db.query(A, "sectionHeartbeat", { expires_at: T0 + 10 + RETENTION_MS });
    nowMs = T0;
    expect(r.changes).toBe(1);
    const rows = await db.query({ guildId: A.guildId }, "sectionListGuild", { kind: "addons.inventory", limit: 100 });
    const refreshed = Object.fromEntries(rows.rows.map((x) => [x.member_id, x.refreshed_at]));
    expect(refreshed).toEqual({ [A.memberId]: T0 + 10, [A2.memberId]: T0 });
  });

  it("a member cannot write into another guild by naming it in params", async () => {
    expect(await code(db.query(A, "sectionHeartbeat", { expires_at: T0 + 1, guild_id: B.guildId } as never))).toBe("ctx_only");
    expect(await code(db.query(A, "sectionHeartbeat", { expires_at: T0 + 1, member_id: B.memberId } as never))).toBe("ctx_only");
  });

  it("member scope needs a memberId; the context ids must be hub ids", async () => {
    expect(await code(db.query({ guildId: A.guildId } as TenantContext, "memberGet", {}))).toBe("bad_context");
    expect(await code(db.query({ guildId: "Guild Name" }, "guildGet", {}))).toBe("bad_context");
    expect(await code(db.query({ guildId: A.guildId, memberId: "123456789012345678" }, "memberGet", {}))).toBe("bad_context");
  });
});

describe("bound values", () => {
  it("*_enc and *_hmac refuse a JS string (raw Discord id) and take bytes", async () => {
    const raw = "123456789012345678";
    expect(await code(db.query(A, "memberSetDiscord", { discord_id_enc: raw, discord_id_hmac: bytes(32), updated_at: T0 }))).toBe("binary_only");
    expect(await code(db.query(A, "memberSetDiscord", { discord_id_enc: bytes(48), discord_id_hmac: raw, updated_at: T0 }))).toBe("binary_only");
    expect(await code(db.query(A, "memberSetRoleConnection", { role_connection_enc: raw, updated_at: T0 }))).toBe("binary_only");
    expect(await code(db.query({ guildId: A.guildId }, "memberFindByDiscord", { discord_id_hmac: raw }))).toBe("binary_only");
    expect(await code(db.query(A, "memberSetDiscord", { discord_id_enc: 2 ** 60, discord_id_hmac: bytes(32), updated_at: T0 }))).toBe("binary_only");

    const enc = bytes(48);
    const hmac = bytes(32);
    expect(await code(db.query(A, "memberSetDiscord", { discord_id_enc: enc.buffer as ArrayBuffer, discord_id_hmac: hmac, updated_at: T0 }))).toBe("ok");
    const got = await db.query(A, "memberGetDiscord", {});
    expect(got.rows[0]?.discord_id_enc).toEqual(enc);
    const found = await db.query({ guildId: A.guildId }, "memberFindByDiscord", { discord_id_hmac: hmac });
    expect(found.rows.map((r) => r.member_id)).toEqual([A.memberId]);
    expect((await db.query({ guildId: B.guildId }, "memberFindByDiscord", { discord_id_hmac: hmac })).rows).toEqual([]);
  });

  it("refuses unknown, missing and off-type params", async () => {
    expect(await code(db.query(A, "memberMarkUpload", { last_upload_at: T0, updated_at: T0, note: "x" } as never))).toBe("unknown_param");
    expect(await code(db.query(A, "memberMarkUpload", { last_upload_at: T0 } as never))).toBe("missing_param");
    expect(await code(db.query(A, "memberMarkUpload", { last_upload_at: "2026-12-02", updated_at: T0 } as never))).toBe("bad_value");
    expect(await code(db.query(A, "contactOptIn", { kind: "dm_anything", opted_in_at: T0 }))).toBe("bad_value");
    expect(await code(db.query(A, "consentGrant", { consent_group: "C:/WTF", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 }))).toBe("bad_value");
    expect(await code(db.query(A, "sectionUpsert", { ...section("addons.inventory", 1), content_hash: bytes(31) }))).toBe("bad_value");
    expect(await code(db.query({ guildId: A.guildId }, "auditListGuild", { limit: 1_000_000 }))).toBe("bad_value");
  });

  it("H-04d: an attempt limit binds only an integer 1..65535; a counter's first count binds only 1", async () => {
    const G = { guildId: A.guildId };
    const put = (n_limit: unknown, n: unknown = 1) =>
      code(db.query(G, "attemptCount", { bucket: "oauth", expires_at: T0 + 60_000, scope: "client", key_hash: bytes(32), created_at: T0, n, n_limit } as never));
    for (const bad of [0, -1, 65_536, 1.5, "5", null]) expect([bad, await put(bad)]).toEqual([bad, "bad_value"]);
    for (const bad of [0, 2, 65_535, -1, 1.5, "1", null]) expect([bad, await put(5, bad)]).toEqual([bad, "bad_value"]);
    expect(await put(1)).toBe("ok");
    expect(await put(65_535)).toBe("ok");
  });

  it("enforces per-kind contact opt-in with a one-step stop", async () => {
    await db.query(A, "contactOptIn", { kind: "dm_weekly_recap", opted_in_at: T0 });
    await db.query(A, "contactStop", { kind: "dm_weekly_recap", stopped_at: T0 + 1 });
    const rows = (await db.query(A, "contactList", {})).rows;
    expect(rows).toEqual([{ kind: "dm_weekly_recap", opted_in_at: T0, stopped_at: T0 + 1 }]);
  });

  it("a batch is atomic: a failing statement rolls the whole batch back", async () => {
    const before = (await db.query(A, "memberGet", {})).rows[0]?.last_upload_at;
    const r = await code(db.batch(A, [
      ["memberMarkUpload", { last_upload_at: T0 + 99, updated_at: T0 + 99 }],
      ["sectionUpsert", { ...section("addons.inventory", 9), expires_at: T0 + RETENTION_MS * 2 }],
    ]));
    expect(r).toMatch(/CHECK constraint failed/);
    expect((await db.query(A, "memberGet", {})).rows[0]?.last_upload_at).toBe(before);
  });

  it("MemberCall (H-04b): a batch call runs as another member of the same guild, never another guild", async () => {
    const before = (await db.query(A2, "memberGet", {})).rows[0]?.last_upload_at;
    nowMs = T0 + 50;
    await db.batch(A, [
      ["memberMarkUpload", { last_upload_at: T0 + 50, updated_at: T0 + 50 }],
      { memberId: A2.memberId, call: ["memberMarkUpload", { last_upload_at: T0 + 51, updated_at: T0 + 51 }] },
    ]);
    nowMs = T0;
    expect((await db.query(A, "memberGet", {})).rows[0]?.last_upload_at).toBe(T0 + 50);
    expect((await db.query(A2, "memberGet", {})).rows[0]?.last_upload_at).toBe(T0 + 51);
    expect(before).not.toBe(T0 + 51);
    // B's member id, named in a MemberCall of a batch in A's guild, is pinned to A's guild: it touches nothing.
    const r = await db.batch(A, [{ memberId: B.memberId, call: ["memberMarkUpload", { last_upload_at: T0 + 52, updated_at: T0 + 52 }] }]);
    expect(r[0]?.changes).toBe(0);
    expect((await db.query(B, "memberGet", {})).rows[0]?.last_upload_at).not.toBe(T0 + 52);
    expect(await code(db.batch(A, [{ memberId: "123456789012345678", call: ["memberGet", {}] }]))).toBe("bad_context");
    expect(await code(db.batch(A, [{ memberId: A2.memberId, call: ["memberGet", { guild_id: B.guildId } as never] }]))).toBe("ctx_only");
  });

  it("errors never echo the bound value", async () => {
    const raw = "123456789012345678";
    const err = await db.query(A, "memberSetDiscord", { discord_id_enc: raw, discord_id_hmac: bytes(32), updated_at: T0 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TenantError);
    expect(String(err)).not.toContain(raw);
  });
});
