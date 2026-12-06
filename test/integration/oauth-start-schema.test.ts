// H-04c member migration 0004 on local D1: it re-applies as a no-op, its one trigger is gated on its own
// guard_policy row and replaced without DROP (ADR 0001, Consequences), the trigger refuses a state for a dead
// invite, an invite that does not outlive the state, or a guild that is not active even when written directly, and the CHECKs bound both tables' lifetimes.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { lintMigration, splitSql } from "../../scripts/apply-migrations.mjs";
import { bytes, localD1s, newId, schemaOf, sqlError, type LocalD1s } from "../helpers-d1.ts";
import { ROOT } from "../helpers.ts";

const T0 = 1_800_000_000_000;
const MIN = 60_000;
const SQL_0004 = readFileSync(join(ROOT, "migrations/members/0004_oauth_start.sql"), "utf8");

let d1: LocalD1s;
const g = newId();
const other = newId();
const officer = newId();
const invite = newId();
const otherInvite = newId();

const run = (sql: string, ...b: (string | number | null | Uint8Array)[]) => d1.members.prepare(sql).bind(...b).run();
beforeEach(async () => {
  d1 = await localD1s();
  for (const id of [g, other]) await run("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)", id, T0);
  const inv = "INSERT INTO invite (guild_id, invite_id, code_hash, role, created_by, created_at, expires_at) VALUES (?, ?, ?, 'member', ?, ?, ?)";
  await run(inv, g, invite, bytes(32), officer, T0, T0 + 60 * MIN);
  await run(inv, other, otherInvite, bytes(32), officer, T0, T0 + 60 * MIN);
});
afterEach(() => d1?.dispose());

/** A direct oauth_state insert at `at`, living `ttl` ms. */
const putState = (guildId: string, inviteId: string | null, at = T0 + MIN, ttl = 10 * MIN) =>
  sqlError(d1.members, "INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, ?, 'identify', ?, ?)", guildId, bytes(32), bytes(32), inviteId, at, at + ttl);
// H-04d retired `attempt` (nothing writes it; the limiter counts in member migration 0005's attempt_counter), but its
// 0004 CHECKs stand.
const putAttempt = (ttl: number) => sqlError(d1.members, "INSERT INTO attempt (attempt_id, guild_id, bucket, key_hash, created_at, expires_at) VALUES (?, ?, 'invite', ?, ?, ?)", Math.floor(Math.random() * 1e12) + 1, g, bytes(32), T0, T0 + ttl);
const setPolicy = (version: number, state: string) => sqlError(d1.members, "UPDATE guard_policy SET state = ? WHERE policy = 'oauth_state_guard' AND version = ?", state, version);

describe("member migration 0004", () => {
  it("re-applies cleanly: running every statement again changes no table, index, trigger or policy row", async () => {
    const policies = async () => (await d1.members.prepare("SELECT policy, version, state FROM guard_policy ORDER BY policy, version").all()).results;
    const before = [await schemaOf(d1.members), await policies()];
    for (const stmt of splitSql(SQL_0004)) expect([stmt.slice(0, 60), await sqlError(d1.members, stmt)]).toEqual([stmt.slice(0, 60), null]);
    expect([await schemaOf(d1.members), await policies()]).toEqual(before);
  });

  it("creates only IF NOT EXISTS objects and its policy row, and no DROP", () => {
    for (const stmt of splitSql(SQL_0004)) expect(stmt).toMatch(/^(CREATE (INDEX|TABLE|TRIGGER) IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy )/);
    expect(lintMigration("0004_oauth_start.sql", SQL_0004)).toEqual([]);
  });

  it("has one trigger, on oauth_state, gated on an enabled ('oauth_state_guard', 1) row", async () => {
    const r = (await d1.members.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'oauth_state'").all<{ name: string; sql: string }>()).results;
    expect(r.map((t) => t.name)).toEqual(["oauth_state_guard_v1"]);
    expect(r[0]?.sql).toContain("WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'oauth_state_guard' AND version = 1 AND state = 'enabled')");
    expect((await d1.members.prepare("SELECT state FROM guard_policy WHERE policy = 'oauth_state_guard'").all()).results).toEqual([{ state: "enabled" }]);
  });

  it("attempt has exactly one index; oauth_state one beyond its primary key, member migration 0005's expiry index", async () => {
    const idx = (await d1.members.prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND tbl_name IN ('attempt', 'oauth_state') AND sql IS NOT NULL ORDER BY name").all()).results;
    expect(idx).toEqual([{ name: "attempt_guild_bucket_key", tbl_name: "attempt" }, { name: "oauth_state_guild_expiry", tbl_name: "oauth_state" }]);
  });
});

describe("oauth_state_guard_v1", () => {
  it("passes a login state and a live invite of the same guild", async () => {
    expect(await putState(g, null)).toBeNull();
    expect(await putState(g, invite)).toBeNull();
  });

  it.each<[string, () => Promise<unknown>, () => Promise<string | null>, RegExp]>([
    ["a redeemed invite", () => run("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE invite_id = ?", newId(), T0, invite), () => putState(g, invite), /kg_oauth_invite/],
    ["a revoked invite", () => run("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0, invite), () => putState(g, invite), /kg_oauth_invite/],
    ["an invite expired at the state's time", () => Promise.resolve(), () => putState(g, invite, T0 + 60 * MIN), /kg_oauth_invite/],
    ["an invite live at created_at but expiring 1 ms later", () => Promise.resolve(), () => putState(g, invite, T0 + 60 * MIN - 1), /kg_oauth_invite/],
    ["an invite expiring exactly when the state does", () => Promise.resolve(), () => putState(g, invite, T0 + 50 * MIN), /kg_oauth_invite/],
    ["another guild's invite", () => Promise.resolve(), () => putState(g, otherInvite), /kg_oauth_invite/],
    ["an unknown invite", () => Promise.resolve(), () => putState(g, newId()), /kg_oauth_invite/],
    ["a frozen guild (login)", () => run("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g), () => putState(g, null), /kg_oauth_frozen/],
    ["a closed guild (enroll)", () => run("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g), () => putState(g, invite), /kg_oauth_closed/],
  ])("refuses %s, and stores nothing", async (_what, setup, put, token) => {
    await setup();
    expect(await put()).toMatch(token);
    expect((await d1.members.prepare("SELECT count(*) AS n FROM oauth_state").all()).results).toEqual([{ n: 0 }]);
  });

  it("an invite expiring 1 ms after the state does passes (the invite must outlive the state)", async () => {
    expect(await putState(g, invite, T0 + 50 * MIN - 1)).toBeNull();
  });

  it("an abort rolls back the earlier statements of its batch", async () => {
    await run("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0, invite);
    // H-04d: the invite slot's release is a counter step (attempt_counter); the abort must roll it back.
    const key = bytes(32);
    await run("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'invite', ?, 'client', ?, ?, 1, 5)", g, T0 + 15 * MIN, key, T0);
    const stmts = [
      d1.members.prepare("UPDATE attempt_counter SET n = n - 1 WHERE guild_id = ? AND bucket = 'invite' AND expires_at = ? AND scope = 'client' AND key_hash = ? AND n > 0").bind(g, T0 + 15 * MIN, key),
      d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, ?, 'identify', ?, ?)").bind(g, bytes(32), bytes(32), invite, T0 + MIN, T0 + 11 * MIN),
    ];
    await expect(d1.members.batch(stmts)).rejects.toThrow(/kg_oauth_invite/);
    expect((await d1.members.prepare("SELECT n FROM attempt_counter WHERE guild_id = ? AND key_hash = ?").bind(g, key).all()).results).toEqual([{ n: 1 }]);
  });

  it("is replaced without DROP: add v2, disable v1 → v1 stops firing; v1 cannot be disabled first", async () => {
    await run("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0, invite);
    expect(await setPolicy(1, "disabled")).toMatch(/kg_policy_keep/);
    expect(await sqlError(d1.members, "DELETE FROM guard_policy WHERE policy = 'oauth_state_guard'")).toMatch(/kg_policy_keep/);
    expect(await sqlError(d1.members, "INSERT INTO guard_policy (policy, version, state) VALUES ('oauth_state_guard', 2, 'enabled')")).toBeNull();
    expect(await setPolicy(1, "disabled")).toBeNull();
    expect(await putState(g, invite)).toBeNull();
    expect((await d1.members.prepare("SELECT name FROM sqlite_master WHERE name = 'oauth_state_guard_v1'").all()).results).toHaveLength(1);
  });
});

describe("lifetimes (CHECK)", () => {
  it("an oauth_state row lives more than 0 and at most 10 minutes", async () => {
    expect(await putState(g, null, T0, 10 * MIN)).toBeNull();
    expect(await putState(g, null, T0, 10 * MIN + 1)).toMatch(/CHECK constraint failed/);
    expect(await putState(g, null, T0, 0)).toMatch(/CHECK constraint failed/);
  });

  it("an attempt row lives more than 0 and at most 1 day", async () => {
    expect(await putAttempt(24 * 60 * MIN)).toBeNull();
    expect(await putAttempt(24 * 60 * MIN + 1)).toMatch(/CHECK constraint failed/);
    expect(await putAttempt(0)).toMatch(/CHECK constraint failed/);
  });

  it("oauth_state.scope_set is one of the two D-025 scope sets", async () => {
    const put = (set: string) => sqlError(d1.members, "INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, ?, ?, ?)", g, bytes(32), bytes(32), set, T0, T0 + MIN);
    expect(await put("identify_linked_roles")).toBeNull();
    for (const bad of ["identify email", "guilds", "bot", "identify_role_connections"]) expect([bad, await put(bad)]).toEqual([bad, expect.stringMatching(/CHECK constraint failed/)]);
  });
});
