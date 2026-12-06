// H-04d member migration 0005 on local D1: its objects are IF NOT EXISTS (the one ADD COLUMN cannot be, and the
// d1_migrations record keeps the file from running twice), each of its two triggers is gated on its own guard_policy
// row and replaced without DROP (ADR 0001, Consequences), and each refuses what it must even when a row is written
// directly: the invite redemption guard and the pairing guard (on both paths of the upsert). The limiter (fixup 0) is
// attempt_counter, whose named CHECKs refuse a count past its limit (client first, then the guild backstop; nothing
// counted when refused) at O(1) rows. The CHECKs bound the new rows. H-04c's attempt table is retired: no statement in
// src/ names it, and 0005 holds no DML but its guard_policy rows (fixup 1: no unscoped DELETE in a migration).
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { dmlFinding, lintMigration, splitSql, tokenize } from "../../scripts/apply-migrations.mjs";
import { QUERIES } from "../../src/db/queries.ts";
import { APPEND_SQL } from "../../src/forget/log.ts";
import { bytes, localD1s, newId, schemaOf, sqlError, type LocalD1s } from "../helpers-d1.ts";
import { ROOT } from "../helpers.ts";

const T0 = 1_800_000_000_000;
const MIN = 60_000;
const SQL_0005 = readFileSync(join(ROOT, "migrations/members/0005_oauth_callback.sql"), "utf8");

let d1: LocalD1s;
const g = newId();
const other = newId();
const officer = newId();
const invite = newId();
const otherInvite = newId();

type V = string | number | null | Uint8Array;
const run = (sql: string, ...b: V[]) => d1.members.prepare(sql).bind(...b).run();
const n = async (sql: string, ...b: V[]) => ((await d1.members.prepare(sql).bind(...b).all<{ n: number }>()).results[0]?.n ?? -1);
beforeEach(async () => {
  d1 = await localD1s();
  for (const id of [g, other]) await run("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)", id, T0);
  const inv = "INSERT INTO invite (guild_id, invite_id, code_hash, role, created_by, created_at, expires_at) VALUES (?, ?, ?, 'member', ?, ?, ?)";
  await run(inv, g, invite, bytes(32), officer, T0, T0 + 60 * MIN);
  await run(inv, other, otherInvite, bytes(32), officer, T0, T0 + 60 * MIN);
});
afterEach(() => d1?.dispose());

const addMember = async (status = "pending", role = "member", login: Uint8Array | null = bytes(32), guildId = g) => {
  const id = newId();
  await run("INSERT INTO member (guild_id, member_id, role, status, discord_login_hmac, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)", guildId, id, role, status, login, T0, T0);
  return id;
};
const setPolicy = (policy: string, version: number, state: string) => sqlError(d1.members, "UPDATE guard_policy SET state = ? WHERE policy = ? AND version = ?", state, policy, version);

describe("member migration 0005", () => {
  it("is IF NOT EXISTS objects, its policy rows and one ADD COLUMN; no DELETE or other DML, no DROP; lints clean", () => {
    const stmts = splitSql(SQL_0005);
    for (const stmt of stmts) expect(stmt).toMatch(/^(CREATE (UNIQUE INDEX|INDEX|TABLE|TRIGGER) IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy |ALTER TABLE member ADD COLUMN )/);
    expect(stmts.filter((s) => s.startsWith("ALTER TABLE"))).toHaveLength(1);
    expect(stmts.filter((s) => /^(DELETE|UPDATE|REPLACE|WITH)\b/i.test(s))).toEqual([]);
    expect(stmts.map(dmlFinding).filter((f) => f !== undefined)).toEqual([]);
    expect(lintMigration("0005_oauth_callback.sql", SQL_0005)).toEqual([]);
  });

  it("re-running everything but the ADD COLUMN changes nothing; an ADD COLUMN cannot re-run (d1_migrations prevents it)", async () => {
    const policies = async () => (await d1.members.prepare("SELECT policy, version, state FROM guard_policy ORDER BY policy, version").all()).results;
    const before = [await schemaOf(d1.members), await policies()];
    for (const stmt of splitSql(SQL_0005)) {
      const e = await sqlError(d1.members, stmt);
      if (stmt.startsWith("ALTER TABLE")) expect(e).toMatch(/duplicate column/);
      else expect([stmt.slice(0, 60), e]).toEqual([stmt.slice(0, 60), null]);
    }
    expect([await schemaOf(d1.members), await policies()]).toEqual(before);
  });

  it("has two triggers, each gated on its own enabled version-1 policy row; the limiter is CHECKs, not a trigger", async () => {
    const mine = (await d1.members.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN ('audit_invite_redeem_guard_v1', 'pairing_guard_v1') ORDER BY name").all<{ name: string; sql: string }>()).results;
    const gate = (p: string) => `EXISTS (SELECT 1 FROM guard_policy WHERE policy = '${p}' AND version = 1 AND state = 'enabled')`;
    expect(mine.map((t) => [t.name, t.sql.includes(gate({ audit_invite_redeem_guard_v1: "invite_redeem_guard", pairing_guard_v1: "pairing_guard" }[t.name] ?? "?"))])).toEqual([
      ["audit_invite_redeem_guard_v1", true],
      ["pairing_guard_v1", true],
    ]);
    expect(splitSql(SQL_0005).filter((s) => s.startsWith("CREATE TRIGGER"))).toHaveLength(2);
    expect((await d1.members.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN ('attempt', 'attempt_counter')").all()).results).toEqual([]);
    expect((await d1.members.prepare("SELECT policy, state FROM guard_policy WHERE policy IN ('attempt_limit_guard', 'invite_redeem_guard', 'pairing_guard') ORDER BY policy").all()).results).toEqual([
      { policy: "invite_redeem_guard", state: "enabled" },
      { policy: "pairing_guard", state: "enabled" },
    ]);
  });

  it("indexes: member_discord_login (unique); pairing has only pairing_code beyond its primary key", async () => {
    const idx = (await d1.members.prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND name IN ('member_discord_login', 'pairing_code') OR (type = 'index' AND tbl_name = 'pairing' AND sql IS NOT NULL) ORDER BY name").all()).results;
    expect(idx).toEqual([{ name: "member_discord_login", tbl_name: "member" }, { name: "pairing_code", tbl_name: "pairing" }]);
  });

  it("one Discord account per guild: a second member with the same login hash is refused; members without one are not", async () => {
    const h = bytes(32);
    await addMember("pending", "member", h);
    expect(await sqlError(d1.members, "INSERT INTO member (guild_id, member_id, role, status, discord_login_hmac, created_at, updated_at) VALUES (?, ?, 'member', 'pending', ?, ?, ?)", g, newId(), h, T0, T0)).toMatch(/UNIQUE constraint failed: member\.guild_id, member\.discord_login_hmac/);
    await addMember("pending", "member", h, other);
    await addMember("active", "member", null);
    await addMember("active", "member", null);
  });
});

describe("attempt_counter: the limiter's named CHECKs (per-client first, then the guild backstop)", () => {
  const W = 15 * MIN;
  const ZERO = new Uint8Array(32);
  /** attemptCount's own SQL (src/db/queries.ts), bound in its declared order. */
  const count = (scope: "client" | "guild", key: Uint8Array, limit: number, end = T0 + W, bucket = "oauth") =>
    d1.members.prepare(QUERIES.attemptCount.sql).bind(g, bucket, end, scope, key, end - W, 1, limit);
  const one = async (scope: "client" | "guild", key: Uint8Array, limit: number, end = T0 + W, bucket = "oauth") => {
    try {
      await count(scope, key, limit, end, bucket).run();
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  };
  /** One reservation, as the limiter batches it: the client's count, then the guild's. */
  const reserve = async (key: Uint8Array, clientLimit: number, guildLimit: number, end = T0 + W, bucket = "oauth") => {
    try {
      await d1.members.batch([count("client", key, clientLimit, end, bucket), count("guild", ZERO, guildLimit, end, bucket)]);
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  };
  const nOf = (scope: string, key: Uint8Array, end = T0 + W, bucket = "oauth") => n("SELECT n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ?", g, bucket, end, scope, key);
  const guildN = (end = T0 + W, bucket = "oauth") => nOf("guild", ZERO, end, bucket);

  it("counts up to the client's limit in one row, then refuses with kg_limit_client and counts nothing", async () => {
    const key = bytes(32);
    for (let i = 0; i < 3; i++) expect(await reserve(key, 3, 10)).toBeNull();
    expect(await reserve(key, 3, 10)).toMatch(/CHECK constraint failed: kg_limit_client/);
    expect([await nOf("client", key), await guildN()]).toEqual([3, 3]);
    expect(await n("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ?", g)).toBe(2);
    expect(await reserve(bytes(32), 3, 10)).toBeNull();
  });

  it("checks the client first; a new client at the guild cap is refused with kg_limit_guild and its client count rolls back", async () => {
    const key = bytes(32);
    for (let i = 0; i < 2; i++) expect(await reserve(key, 2, 4)).toBeNull();
    const second = bytes(32);
    for (let i = 0; i < 2; i++) expect(await reserve(second, 2, 4)).toBeNull();
    expect(await reserve(key, 2, 4)).toMatch(/kg_limit_client/);
    const late = bytes(32);
    expect(await reserve(late, 2, 4)).toMatch(/kg_limit_guild/);
    expect([await nOf("client", late), await guildN()]).toEqual([-1, 4]);
  });

  it("each window, bucket and guild counts apart (fixed windows named by their end)", async () => {
    const key = bytes(32);
    expect(await reserve(key, 1, 1)).toBeNull();
    expect(await reserve(key, 1, 1)).toMatch(/kg_limit_client/);
    expect(await reserve(key, 1, 1, T0 + 2 * W)).toBeNull();
    expect(await reserve(key, 1, 1, T0 + W, "invite")).toBeNull();
    expect([await guildN(), await guildN(T0 + 2 * W), await guildN(T0 + W, "invite")]).toEqual([1, 1, 1]);
  });

  it("a refusal aborts its whole batch (an earlier bucket's counts roll back)", async () => {
    const key = bytes(32);
    expect(await reserve(key, 1, 9, T0 + W, "invite")).toBeNull();
    const batch = [count("client", key, 1, T0 + W, "oauth"), count("guild", ZERO, 9, T0 + W, "oauth"), count("client", key, 1, T0 + W, "invite"), count("guild", ZERO, 9, T0 + W, "invite")];
    await expect(d1.members.batch(batch)).rejects.toThrow(/kg_limit_client/);
    expect([await guildN(), await guildN(T0 + W, "invite"), await nOf("client", key, T0 + W, "invite")]).toEqual([-1, 1, 1]);
  });

  it("every count re-binds the limit: a lower limit applies at once", async () => {
    const key = bytes(32);
    for (let i = 0; i < 3; i++) expect(await reserve(key, 5, 10)).toBeNull();
    expect(await reserve(key, 3, 10)).toMatch(/kg_limit_client/);
    expect(await reserve(key, 4, 10)).toBeNull();
  });

  it("an uncount never takes a counter below 0; a direct negative count is refused", async () => {
    const key = bytes(32);
    expect(await reserve(key, 2, 2)).toBeNull();
    const uncount = () => d1.members.prepare(QUERIES.attemptUncount.sql).bind(g, "oauth", T0 + W, "client", key).run();
    expect((await uncount()).meta.changes).toBe(1);
    expect((await uncount()).meta.changes).toBe(0);
    expect(await nOf("client", key)).toBe(0);
    expect(await sqlError(d1.members, "UPDATE attempt_counter SET n = -1 WHERE guild_id = ? AND scope = 'client'", g)).toMatch(/CHECK constraint failed/);
  });

  it("CHECKs: the guild's row has the zero key and a client's any 32 bytes; limits 1..65535; a window ends after its first count and within a day", async () => {
    expect(await one("guild", bytes(32), 5)).toMatch(/CHECK constraint failed/);
    expect(await one("client", ZERO, 5)).toBeNull();
    expect(await one("client", bytes(31), 5)).toMatch(/CHECK constraint failed/);
    for (const bad of [0, 65_536]) expect(await one("client", bytes(32), bad)).toMatch(/CHECK constraint failed/);
    const at = (created: number, end: number) => sqlError(d1.members, "INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth', ?, 'client', ?, ?, 1, 5)", g, end, bytes(32), created);
    expect(await at(T0, T0)).toMatch(/CHECK constraint failed/);
    expect(await at(T0, T0 + 24 * 60 * MIN + 1)).toMatch(/CHECK constraint failed/);
    expect(await at(T0, T0 + 24 * 60 * MIN)).toBeNull();
    expect(await sqlError(d1.members, "INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth', ?, 'everyone', ?, ?, 1, 5)", g, T0 + W, bytes(32), T0)).toMatch(/CHECK constraint failed/);
    expect(await sqlError(d1.members, "INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth', ?, 'client', ?, ?, 1, 5)", newId(), T0 + W, bytes(32), T0)).toMatch(/FOREIGN KEY constraint failed/);
  });

  it("no statement in src/ names H-04c's retired attempt table (the limiter's table is attempt_counter)", () => {
    // Every member-D1 statement is a QUERIES entry (tenant.ts runs nothing else) and the forget_log one is APPEND_SQL;
    // only those two files reach prepare (test/unit/db-call-ban.test.ts).
    const ident = (t: string) => (/^["`[]/.test(t) ? t.slice(1, -1) : t).toLowerCase();
    const sql: [string, string][] = [...Object.entries(QUERIES).map(([k, q]): [string, string] => [k, q.sql]), ["APPEND_SQL", APPEND_SQL]];
    expect(sql.filter(([, q]) => tokenize(q).map(ident).includes("attempt")).map(([k]) => k)).toEqual([]);
    expect(sql.filter(([, q]) => tokenize(q).map(ident).includes("attempt_counter")).map(([k]) => k).sort()).toEqual(["attemptCount", "attemptCountGet", "attemptCountTrim", "attemptUncount"]);
    // Belt and braces: no SQL-shaped text anywhere in src/ or discord/ names it as a table either.
    const files = ["src", "discord"].flatMap((d) => readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name)));
    const named = /\b(FROM|INTO|UPDATE|JOIN|TABLE)\s+["`[]?attempt(?![A-Za-z0-9_])/i;
    expect(files.filter((f) => named.test(readFileSync(f, "utf8"))).map((f) => relative(ROOT, f))).toEqual([]);
    expect(named.test("DELETE FROM attempt;")).toBe(true);
    expect(named.test("DELETE FROM attempt_counter WHERE guild_id = ?")).toBe(false);
  });
});

describe("audit_invite_redeem_guard_v1", () => {
  const redeem = (inviteId: string, memberId: string, guildId = g) => run("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE guild_id = ? AND invite_id = ?", memberId, T0 + MIN, guildId, inviteId);
  const audit = (memberId: string, action = "invite_redeem", guildId = g) => sqlError(d1.members, "INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, ?, ?)", guildId, T0 + MIN, memberId, action, memberId);

  it("passes when this guild's invite is now redeemed by the new pending member of the invite's role", async () => {
    const m = await addMember();
    await redeem(invite, m);
    expect(await audit(m)).toBeNull();
  });

  it.each<[string, () => Promise<string>]>([
    ["the invite was not redeemed (the UPDATE matched nothing)", () => addMember()],
    ["the invite is redeemed by someone else", async () => (await redeem(invite, newId()), addMember())],
    ["the redeemed invite is revoked", async () => {
      const m = await addMember();
      await redeem(invite, m);
      await run("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0 + MIN, invite);
      return m;
    }],
    ["another guild's invite is redeemed by the member", async () => {
      const m = await addMember();
      await redeem(otherInvite, m, other);
      return m;
    }],
    ["the member is active, not pending", async () => {
      const m = await addMember("active");
      await redeem(invite, m);
      return m;
    }],
    ["the member's role differs from the invite's", async () => {
      const m = await addMember("pending", "officer");
      await redeem(invite, m);
      return m;
    }],
    ["the member has no Discord login hash", async () => {
      const m = await addMember("pending", "member", null);
      await redeem(invite, m);
      return m;
    }],
  ])("refuses the invite_redeem row when %s: kg_redeem_invite", async (_what, setup) => {
    const m = await setup();
    expect(await audit(m)).toMatch(/kg_redeem_invite/);
  });

  it("other audit actions are not affected", async () => {
    expect(await audit(newId(), "member_enroll")).toBeNull();
  });

  it("an abort rolls back the member insert and the redeem of its batch", async () => {
    const m = newId();
    const stmts = [
      d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, discord_login_hmac, created_at, updated_at) VALUES (?, ?, 'member', 'pending', ?, ?, ?)").bind(g, m, bytes(32), T0, T0),
      d1.members.prepare("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE guild_id = ? AND invite_id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?").bind(m, T0 + 61 * MIN, g, invite, T0 + 61 * MIN),
      d1.members.prepare("INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, 'invite_redeem', ?)").bind(g, T0 + 61 * MIN, m, m),
    ];
    await expect(d1.members.batch(stmts)).rejects.toThrow(/kg_redeem_invite/);
    expect(await n("SELECT count(*) AS n FROM member WHERE member_id = ?", m)).toBe(0);
    expect(await n("SELECT count(*) AS n FROM invite WHERE invite_id = ? AND redeemed_at IS NULL", invite)).toBe(1);
  });

  it("is replaced without DROP", async () => {
    const m = await addMember();
    expect(await setPolicy("invite_redeem_guard", 1, "disabled")).toMatch(/kg_policy_keep/);
    await run("INSERT INTO guard_policy (policy, version, state) VALUES ('invite_redeem_guard', 2, 'enabled')");
    expect(await setPolicy("invite_redeem_guard", 1, "disabled")).toBeNull();
    expect(await audit(m)).toBeNull();
  });
});

describe("pairing_guard_v1 and the pairing table", () => {
  const upsert = "INSERT INTO pairing (guild_id, member_id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (guild_id, member_id) DO UPDATE SET code_hash = excluded.code_hash, created_at = excluded.created_at, expires_at = excluded.expires_at";
  const pair = (memberId: string, at = T0, ttl = 10 * MIN, code = bytes(32), guildId = g) => sqlError(d1.members, upsert, guildId, memberId, code, at, at + ttl);

  it("passes a pending or an active member of an active guild", async () => {
    expect(await pair(await addMember("pending"))).toBeNull();
    expect(await pair(await addMember("active"))).toBeNull();
  });

  it.each<[string, () => Promise<string>, RegExp]>([
    ["a suspended member", () => addMember("suspended"), /kg_pairing_status/],
    ["an unknown member", () => Promise.resolve(newId()), /kg_pairing_member/],
    ["another guild's member", () => addMember("active", "member", bytes(32), other), /kg_pairing_member/],
    ["a frozen guild", async () => (await run("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g), addMember("active")), /kg_pairing_frozen/],
    ["a closed guild", async () => (await run("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g), addMember("active")), /kg_pairing_closed/],
  ])("refuses %s", async (_what, setup, token) => {
    expect(await pair(await setup())).toMatch(token);
    expect(await n("SELECT count(*) AS n FROM pairing")).toBe(0);
  });

  it("fires on the upsert's DO UPDATE path too: a suspended member's old code is not replaced", async () => {
    const m = await addMember("active");
    const old = bytes(32);
    expect(await pair(m, T0, 10 * MIN, old)).toBeNull();
    await run("UPDATE member SET status = 'suspended' WHERE member_id = ?", m);
    expect(await pair(m, T0 + MIN)).toMatch(/kg_pairing_status/);
    const row = (await d1.members.prepare("SELECT code_hash, created_at FROM pairing WHERE member_id = ?").bind(m).all()).results[0];
    expect([new Uint8Array(row?.["code_hash"] as number[]), row?.["created_at"]]).toEqual([old, T0]);
  });

  it("one code per member (a new one replaces it); a code hash is unique per guild; lifetime > 0 and at most 10 minutes", async () => {
    const m = await addMember("active");
    expect(await pair(m)).toBeNull();
    expect(await pair(m, T0 + MIN)).toBeNull();
    expect(await n("SELECT count(*) AS n FROM pairing WHERE member_id = ?", m)).toBe(1);
    const code = bytes(32);
    expect(await pair(await addMember("active"), T0, 10 * MIN, code)).toBeNull();
    expect(await pair(await addMember("active"), T0, 10 * MIN, code)).toMatch(/UNIQUE constraint failed: pairing\.guild_id, pairing\.code_hash/);
    expect(await pair(await addMember("active"), T0, 10 * MIN + 1)).toMatch(/CHECK constraint failed/);
    expect(await pair(await addMember("active"), T0, 0)).toMatch(/CHECK constraint failed/);
  });

  it("is deleted with its member (cascade)", async () => {
    const m = await addMember("active");
    expect(await pair(m)).toBeNull();
    await run("DELETE FROM member WHERE member_id = ?", m);
    expect(await n("SELECT count(*) AS n FROM pairing")).toBe(0);
  });

  it("is replaced without DROP", async () => {
    const m = await addMember("suspended");
    expect(await setPolicy("pairing_guard", 1, "disabled")).toMatch(/kg_policy_keep/);
    await run("INSERT INTO guard_policy (policy, version, state) VALUES ('pairing_guard', 2, 'enabled')");
    expect(await setPolicy("pairing_guard", 1, "disabled")).toBeNull();
    expect(await pair(m)).toBeNull();
  });
});
