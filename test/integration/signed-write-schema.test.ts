// H-04b member migration 0003 on local D1: it re-applies as a no-op (every object IF NOT EXISTS, policy rows
// INSERT OR IGNORE), and each trigger is switched off by its versioned guard_policy row, never by DROP
// (Kitguide Lead ruling 2026-12-03 #2). The v2 procedure (docs/adr/0001 Consequences) is exercised here: add the
// successor row enabled, then disable v1; the last enabled version of a policy cannot be disabled or deleted.
// H-07b: member migration 0008 runs that procedure for real on request_nonce_guard (v2: a closed guild lets
// self_forget through) and adds audit_member_remove_guard_v1 (remove_needs_rank); both are pinned below.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { lintMigration, splitSql } from "../../scripts/apply-migrations.mjs";
import { GUARD_POLICIES } from "../../src/db/columns.ts";
import type { D1PreparedStatement } from "../../src/db/d1.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { checkStatement } from "../../src/db/tenant.ts";
import { bytes, localD1s, newId, schemaOf, sqlError, type LocalD1s } from "../helpers-d1.ts";
import { MEMBER_MIGRATIONS } from "../helpers-migrations.ts";
import { ROOT } from "../helpers.ts";

const T0 = 1_800_000_000_000;
const SQL_0003 = readFileSync(join(ROOT, "migrations/members/0003_signed_writes.sql"), "utf8");
const SQL_0008 = readFileSync(join(ROOT, "migrations/members/0008_forget_guard_v2.sql"), "utf8");
const TRIGGERS = [
  { name: "audit_member_approve_needs_pending_v1", tbl_name: "audit", policy: "approve_needs_pending" },
  { name: "guard_policy_keep_enabled_v1", tbl_name: "guard_policy", policy: "guard_policy_rules" },
  { name: "guard_policy_no_delete_v1", tbl_name: "guard_policy", policy: "guard_policy_rules" },
  { name: "request_nonce_guard_v1", tbl_name: "request_nonce", policy: "request_nonce_guard" },
];

let d1: LocalD1s;
const g = newId();
const m = newId();
const dev = newId();
const pending = newId();
let ts = T0;

beforeEach(async () => {
  d1 = await localD1s();
  const run = (sql: string, ...b: (string | number | Uint8Array)[]) => d1.members.prepare(sql).bind(...b).run();
  await run("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)", g, T0);
  await run("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'officer', 'active', ?, ?)", g, m, T0, T0);
  await run("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?)", g, pending, T0, T0);
  await run("INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at, revoked_at) VALUES (?, ?, ?, 'ed25519', ?, ?, ?)", g, m, dev, bytes(32), T0, T0 + 1);
});
afterEach(() => d1?.dispose());

const policies = async () => (await d1.members.prepare("SELECT policy, version, state FROM guard_policy ORDER BY policy, version").all()).results;
const setPolicy = (policy: string, version: number, state: string) => sqlError(d1.members, "UPDATE guard_policy SET state = ? WHERE policy = ? AND version = ?", state, policy, version);
const addPolicy = (policy: string, version: number) => sqlError(d1.members, "INSERT INTO guard_policy (policy, version, state) VALUES (?, ?, 'enabled')", policy, version);
/** A guard row signed by m's REVOKED device: refused while the v1 guard is on. */
const nonceByRevokedDevice = () =>
  sqlError(d1.members, "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'invite_member', 'officer', 'active', 'refuse', ?, ?)", g, m, dev, bytes(32), ++ts, T0, T0 + 900_000);
/** A member_approve audit row for an ACTIVE member: refused while the v1 approve trigger is on. */
const approveActive = () => sqlError(d1.members, "INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, 'member_approve', ?)", g, T0, m, pending);

describe("member migration 0003", () => {
  it("re-applies cleanly: running every statement again changes no table, index, trigger or policy row", async () => {
    const before = [await schemaOf(d1.members), await policies()];
    for (const stmt of splitSql(SQL_0003)) expect([stmt.slice(0, 60), await sqlError(d1.members, stmt)]).toEqual([stmt.slice(0, 60), null]);
    expect([await schemaOf(d1.members), await policies()]).toEqual(before);
  });

  it("creates only IF NOT EXISTS objects and no DROP", () => {
    for (const stmt of splitSql(SQL_0003)) expect(stmt).toMatch(/^(CREATE (UNIQUE INDEX|TABLE|TRIGGER) IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy )/);
    expect(lintMigration("0003_signed_writes.sql", SQL_0003)).toEqual([]); // no DROP outside comments
  });

  it("has the four documented triggers, each gated on a version-1 policy row", async () => {
    // 0002's consent triggers, 0004's oauth_state trigger (test/integration/oauth-start-schema.test.ts) and 0005's
    // three (test/integration/oauth-callback-schema.test.ts), 0006's pair_claim guard (test/integration/pair.test.ts),
    // 0007's four (test/integration/upload-transaction.test.ts) and 0008's two (below) aside.
    const r = (await d1.members.prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name NOT IN ('consent', 'oauth_state', 'attempt', 'pairing', 'pair_claim', 'upload_claim') AND name NOT IN ('audit_invite_redeem_guard_v1', 'device_upload_sequence_v1', 'member_upload_throttle_v1', 'member_slot_refresh_v1', 'request_nonce_guard_v2', 'audit_member_remove_guard_v1', 'audit_character_decide_guard_v1', 'audit_replay_consent_revoke_guard_v1', 'audit_bnet_verify_guard_v1') ORDER BY name").all<{ name: string; tbl_name: string; sql: string }>()).results;
    expect(r.map(({ name, tbl_name }) => ({ name, tbl_name }))).toEqual(TRIGGERS.map(({ name, tbl_name }) => ({ name, tbl_name })));
    for (const t of TRIGGERS) {
      const sql = r.find((x) => x.name === t.name)?.sql ?? "";
      expect(sql).toContain(`WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = '${t.policy}' AND version = 1 AND state = 'enabled')`.replace("WHEN EXISTS", t.policy === "approve_needs_pending" ? "AND EXISTS" : "WHEN EXISTS"));
    }
    // Every family's v1 is enabled but request_nonce_guard's, which member migration 0008 replaced by its v2.
    const head = [...GUARD_POLICIES.map((policy) => ({ policy, version: 1, state: policy === "request_nonce_guard" ? "disabled" : "enabled" })), { policy: "request_nonce_guard", version: 2, state: "enabled" }];
    expect(await policies()).toEqual(head.sort((a, b) => a.policy.localeCompare(b.policy) || a.version - b.version));
  });

  it("the guard reads its requirements from the row: it hard-codes no member or guild status but 'closed'", () => {
    const guard = /CREATE TRIGGER IF NOT EXISTS request_nonce_guard_v1[\s\S]*?\nEND;/.exec(SQL_0003)?.[0] ?? "";
    expect(guard).not.toMatch(/member\.status = 'active'/);
    expect(guard).not.toMatch(/guild\.status = 'active'/);
    expect(guard).toMatch(/NEW\.member_statuses/);
    expect(guard).toMatch(/NEW\.min_role/);
    expect(guard).toMatch(/NEW\.on_freeze/);
  });

  it("no declared statement may name guard_policy; only migrations write it", () => {
    expect(Object.values(QUERIES).filter((q) => q.sql.includes("guard_policy"))).toEqual([]);
    expect(checkStatement("x", { scope: "guild", sql: "UPDATE guard_policy SET state = ? WHERE policy = ?", binds: ["state", "policy"] })).toEqual([
      "x: guard_policy is hub configuration, written only by migrations; no statement may name it",
    ]);
  });
});

describe("member migration 0008 (H-07b)", () => {
  const trigger = (sql: string, name: string) => new RegExp(`CREATE TRIGGER IF NOT EXISTS ${name}[\\s\\S]*?\\nEND;`).exec(sql)?.[0] ?? "";
  const body = (t: string) => t.slice(t.indexOf("BEGIN"));
  const guardRow = (action: string, minRole: string, statuses: string, onFreeze: string, device = dev2, member = m2) =>
    sqlError(d1.members, "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", g, member, device, bytes(32), ++ts, action, minRole, statuses, onFreeze, T0, T0 + 900_000);
  const m2 = newId();
  const dev2 = newId();
  const setGuild = (status: string) => d1.members.prepare("UPDATE guild SET status = ? WHERE guild_id = ?").bind(status, g).run();
  beforeEach(async () => {
    await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'member', 'suspended', ?, ?)").bind(g, m2, T0, T0).run();
    await d1.members.prepare("INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at) VALUES (?, ?, ?, 'ed25519', ?, ?)").bind(g, m2, dev2, bytes(32), T0).run();
  });

  it("forward-only and re-runnable: IF NOT EXISTS triggers, INSERT OR IGNORE policy rows and ADR 0001's guard switch; no DROP; re-running changes nothing", async () => {
    const stmts = splitSql(SQL_0008);
    for (const stmt of stmts) expect(stmt).toMatch(/^(CREATE TRIGGER IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy |UPDATE guard_policy SET state = 'disabled' WHERE policy = 'request_nonce_guard' AND version = 1;?$)/);
    expect(lintMigration("0008_forget_guard_v2.sql", SQL_0008)).toEqual([]);
    expect(stmts.join("\n")).not.toMatch(/\bDROP\b/);
    // ADR 0001's order: the v2 trigger, then its row enabled, then v1's row disabled.
    const at = (re: RegExp) => stmts.findIndex((x) => re.test(x));
    expect(at(/request_nonce_guard_v2/)).toBeLessThan(at(/VALUES\s+\('request_nonce_guard', 2, 'enabled'\)/));
    expect(at(/VALUES\s+\('request_nonce_guard', 2, 'enabled'\)/)).toBeLessThan(at(/^UPDATE guard_policy/));
    const before = [await schemaOf(d1.members), await policies()];
    for (const stmt of stmts) expect([stmt.slice(0, 60), await sqlError(d1.members, stmt)]).toEqual([stmt.slice(0, 60), null]);
    expect([await schemaOf(d1.members), await policies()]).toEqual(before);
  });

  it("request_nonce_guard v2 is v1 with one change: a closed guild lets self_forget through; v1 stays in the schema, inert", async () => {
    const v1 = trigger(SQL_0003, "request_nonce_guard_v1");
    const v2 = trigger(SQL_0008, "request_nonce_guard_v2");
    expect(v2).toContain("WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'request_nonce_guard' AND version = 2 AND state = 'enabled')");
    const closedV1 = "guild.status IN ('active', 'frozen'));";
    const closedV2 = "(guild.status IN ('active', 'frozen') OR (guild.status = 'closed' AND NEW.action = 'self_forget')));";
    expect(body(v1)).toContain(closedV1);
    expect(body(v2).replace(closedV2, closedV1)).toBe(body(v1));
    const names = (await d1.members.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'request_nonce' ORDER BY name").all<{ name: string }>()).results.map((r) => r.name);
    expect(names).toEqual(["request_nonce_guard_v1", "request_nonce_guard_v2"]);
  });

  it("v2 on the row: closed refuses every action but self_forget; frozen refuses all but on_freeze = allow; device, status and role checks unchanged", async () => {
    // m2: a suspended plain member with a live device.
    expect(await guardRow("self_forget", "member", "active_pending_suspended", "allow")).toBeNull();
    expect(await guardRow("consent_grant", "member", "active", "refuse")).toMatch(/kg_guard_status/);
    await setGuild("frozen");
    expect(await guardRow("self_forget", "member", "active_pending_suspended", "allow")).toBeNull();
    expect(await guardRow("unfreeze", "officer", "active_pending_suspended", "allow")).toMatch(/kg_guard_role/);
    expect(await guardRow("upload", "member", "active_pending_suspended", "refuse")).toMatch(/kg_guard_frozen/);
    await setGuild("closed");
    expect(await guardRow("self_forget", "member", "active_pending_suspended", "allow")).toBeNull();
    for (const action of ["unfreeze", "upload", "consent_revoke", "member_remove", "invite_member"]) expect([action, await guardRow(action, "member", "active_pending_suspended", "allow")]).toEqual([action, expect.stringMatching(/kg_guard_closed/)]);
    // The device check still comes first, closed guild or not.
    expect(await guardRow("self_forget", "member", "active_pending_suspended", "allow", dev, m)).toMatch(/kg_guard_device/);
    // A self_forget row of a plain member with a pending-excluding status set is still refused by status, closed or not.
    expect(await guardRow("self_forget", "member", "active", "allow")).toMatch(/kg_guard_status/);
  });

  it("audit_member_remove_guard_v1: gated on remove_needs_rank v1; missing, self and rank refusals; switched off by the v2 procedure", async () => {
    const t = (await d1.members.prepare("SELECT tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND name = 'audit_member_remove_guard_v1'").all<{ tbl_name: string; sql: string }>()).results[0];
    expect(t?.tbl_name).toBe("audit");
    expect(t?.sql).toContain("WHEN NEW.action = 'member_remove' AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'remove_needs_rank' AND version = 1 AND state = 'enabled')");
    const owner = newId();
    await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'owner', 'active', ?, ?)").bind(g, owner, T0, T0).run();
    const remove = (actor: string | null, subject: string | null) => sqlError(d1.members, "INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, 'member_remove', ?)", g, T0, actor, subject);
    // m: an active officer; pending: an active plain member (despite its name); m2: a suspended plain member.
    expect(await remove(m, newId())).toMatch(/kg_remove_missing/);
    expect(await remove(m, null)).toMatch(/kg_remove_missing/);
    expect(await remove(m, m)).toMatch(/kg_remove_self/);
    expect(await remove(null, m2)).toMatch(/kg_remove_self/);
    expect(await remove(owner, owner)).toMatch(/kg_remove_self/);
    expect(await remove(m, owner)).toMatch(/kg_remove_rank/); // nobody removes an owner
    expect(await remove(pending, m2)).toMatch(/kg_remove_rank/); // a plain member removes nobody
    expect(await remove(m, m2)).toBeNull(); // an officer removes a plain member (any status)
    expect(await remove(owner, m)).toBeNull(); // an owner removes an officer
    const officer2 = newId();
    await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'officer', 'active', ?, ?)").bind(g, officer2, T0, T0).run();
    expect(await remove(m, officer2)).toMatch(/kg_remove_rank/); // an officer never removes an officer
    // Another guild's member is missing here.
    const g2 = newId();
    const other = newId();
    await d1.members.prepare("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)").bind(g2, T0).run();
    await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?)").bind(g2, other, T0, T0).run();
    expect(await remove(owner, other)).toMatch(/kg_remove_missing/);
    expect(await addPolicy("remove_needs_rank", 2)).toBeNull();
    expect(await setPolicy("remove_needs_rank", 1, "disabled")).toBeNull();
    expect(await remove(m, owner)).toBeNull();
  });
});

describe("member migration 0013 (hub-hardening-replay-audit-guard)", () => {
  const NAME = "0013_replay_consent_revoke_guard.sql";
  const SQL_0013 = readFileSync(join(ROOT, "migrations/members", NAME), "utf8");
  const KIND = "addons.inventory";
  // Replay's group-off batch [consentRevokeReplay, auditInsert]: the revoke pinned to the grant the pre-read saw, then its audit row.
  const revoke = (member: string, grantedAt: number) => d1.members.prepare(QUERIES.consentRevokeReplay.sql).bind(T0 + 10, g, member, KIND, grantedAt);
  const audit = (actor: string | null, subject: string | null, action = "consent_revoke") => d1.members.prepare("INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, ?, ?)").bind(g, T0 + 10, actor, action, subject);
  const run = async (stmts: D1PreparedStatement[]) => { try { await d1.members.batch(stmts); return null; } catch (e) { return e instanceof Error ? `${e.message} ${String(e.cause)}` : String(e); } };
  const count = async (sql: string) => (await d1.members.prepare(sql).bind(g).all<{ n: number }>()).results[0]?.n;
  const revokeAudits = () => count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'consent_revoke'");
  const active = () => count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND revoked_at IS NULL");

  it("contiguous after 0012, forward-only and re-runnable: one IF NOT EXISTS trigger and one INSERT OR IGNORE policy row; no DROP; re-running changes nothing", async () => {
    expect(MEMBER_MIGRATIONS.indexOf(NAME)).toBe(MEMBER_MIGRATIONS.indexOf("0012_character_decide_guard.sql") + 1);
    const stmts = splitSql(SQL_0013);
    expect(stmts.map((s) => /^(CREATE TRIGGER IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy )/.exec(s)?.[1])).toEqual(["INSERT OR IGNORE INTO guard_policy ", "CREATE TRIGGER IF NOT EXISTS "]);
    expect([lintMigration(NAME, SQL_0013), /\bDROP\b/.test(stmts.join("\n"))]).toEqual([[], false]);
    const before = [await schemaOf(d1.members), await policies()];
    for (const stmt of stmts) expect([stmt.slice(0, 60), await sqlError(d1.members, stmt)]).toEqual([stmt.slice(0, 60), null]);
    expect([await schemaOf(d1.members), await policies()]).toEqual(before);
    const t = (await d1.members.prepare("SELECT tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND name = 'audit_replay_consent_revoke_guard_v1'").all<{ tbl_name: string; sql: string }>()).results[0];
    expect([t?.tbl_name, t?.sql]).toEqual(["audit", expect.stringContaining("BEFORE INSERT ON audit\nWHEN NEW.action = 'consent_revoke' AND NEW.actor_member_id IS NULL AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'replay_revoke_needs_consent' AND version = 1 AND state = 'enabled')")]);
  });

  it("audit_replay_consent_revoke_guard_v1: kg_replay_gone for a non-member subject, kg_replay_superseded when the revoke before it changed nothing; the whole batch rolls back", async () => {
    await d1.members.prepare("INSERT INTO consent (guild_id, member_id, consent_group, audience, catalog_version, section_version, granted_at) VALUES (?, ?, ?, 'guild', 1, 1, ?)").bind(g, pending, KIND, T0).run();
    expect(await run([revoke(pending, T0 - 1), audit(null, pending)])).toMatch(/kg_replay_superseded/); // the pin matches nothing (a re-grant since)
    expect(await run([revoke(pending, T0), audit(null, newId())])).toMatch(/kg_replay_gone/); // the revoke applied, but no such member
    expect(await run([audit(null, null)])).toMatch(/kg_replay_gone/);
    expect([await active(), await revokeAudits()]).toEqual([1, 0]); // rolled back: the revoke too
    // Interactive POST /v1/consent/revoke (actor = the member) and every other action pass, even after an UPDATE that changed nothing.
    expect(await run([revoke(pending, T0 - 1), audit(pending, pending)])).toBeNull();
    for (const action of ["forget_complete", "member_suspend", "consent_grant"]) expect([action, await run([revoke(pending, T0 - 1), audit(null, pending, action)])]).toEqual([action, null]);
    // An applied revoke (no sections here) passes: one replay audit row, the consent off.
    expect(await run([revoke(pending, T0), audit(null, pending)])).toBeNull();
    expect([await active(), await revokeAudits()]).toEqual([0, 2]);
    expect(await run([revoke(pending, T0), audit(null, pending)])).toMatch(/kg_replay_superseded/); // already off: changes() = 0
    // Switched off without DROP (ADR 0001's procedure): inert.
    expect([await addPolicy("replay_revoke_needs_consent", 2), await setPolicy("replay_revoke_needs_consent", 1, "disabled")]).toEqual([null, null]);
    expect(await run([revoke(pending, T0), audit(null, newId())])).toBeNull();
  });
});

describe("replacing a trigger without DROP (guard_policy)", () => {
  it("request_nonce_guard: v2 is on (member migration 0008); add v3, disable v2 → no guard version fires; v1 back on → it fires again", async () => {
    expect(await nonceByRevokedDevice()).toMatch(/kg_guard_device/); // v2
    expect(await setPolicy("request_nonce_guard", 2, "disabled")).toMatch(/kg_policy_keep/); // last enabled version
    expect(await addPolicy("request_nonce_guard", 3)).toBeNull();
    expect(await setPolicy("request_nonce_guard", 2, "disabled")).toBeNull();
    expect(await nonceByRevokedDevice()).toBeNull(); // v1 and v2 off (a real v3 migration ships its own v3 trigger)
    expect(await setPolicy("request_nonce_guard", 1, "enabled")).toBeNull();
    expect(await nonceByRevokedDevice()).toMatch(/kg_guard_device/); // v1, inert since 0008, still works when switched on
  });

  it("approve_needs_pending: add v2, disable v1 → the v1 trigger stops firing", async () => {
    expect(await approveActive()).toMatch(/kg_approve_active/);
    expect(await addPolicy("approve_needs_pending", 2)).toBeNull();
    expect(await setPolicy("approve_needs_pending", 1, "disabled")).toBeNull();
    expect(await approveActive()).toBeNull();
  });

  it("guard_policy_rules protects itself: v1 can be retired only after v2 is enabled", async () => {
    expect(await setPolicy("guard_policy_rules", 1, "disabled")).toMatch(/kg_policy_keep/);
    expect(await addPolicy("guard_policy_rules", 2)).toBeNull();
    expect(await setPolicy("guard_policy_rules", 1, "disabled")).toBeNull();
    // With rules v1 off (and no v2 trigger in this test), its rules no longer apply.
    expect(await sqlError(d1.members, "DELETE FROM guard_policy WHERE policy = 'guard_policy_rules' AND version = 2")).toBeNull();
  });

  it("policy rows cannot be deleted, renamed or renumbered", async () => {
    expect(await sqlError(d1.members, "DELETE FROM guard_policy WHERE policy = 'request_nonce_guard'")).toMatch(/kg_policy_keep/);
    expect(await addPolicy("request_nonce_guard", 3)).toBeNull();
    expect(await sqlError(d1.members, "UPDATE guard_policy SET policy = 'approve_needs_pending' WHERE policy = 'request_nonce_guard' AND version = 3")).toMatch(/kg_policy_keep|UNIQUE/);
    expect(await sqlError(d1.members, "UPDATE guard_policy SET version = 4 WHERE policy = 'request_nonce_guard' AND version = 3")).toMatch(/kg_policy_keep/);
    expect(await policies()).toContainEqual({ policy: "request_nonce_guard", version: 1, state: "disabled" });
    expect(await policies()).toContainEqual({ policy: "request_nonce_guard", version: 2, state: "enabled" });
  });
});

describe("request_nonce rows", () => {
  it("go with their device, and so with their member (forget)", async () => {
    const live = newId();
    await d1.members.prepare("INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at) VALUES (?, ?, ?, 'ed25519', ?, ?)").bind(g, pending, live, bytes(32), T0).run();
    const ins = "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'self_forget', 'member', 'active_pending_suspended', 'allow', ?, ?)";
    expect(await sqlError(d1.members, ins, g, pending, live, bytes(32), T0, T0, T0 + 600_000)).toBeNull();
    const count = async () => (await d1.members.prepare("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?").bind(g).all<{ n: number }>()).results[0]?.n;
    expect(await count()).toBe(1);
    await d1.members.prepare("DELETE FROM member WHERE guild_id = ? AND member_id = ?").bind(g, pending).run();
    expect(await count()).toBe(0);
  });

  it("must name a device of that member (foreign key)", async () => {
    expect(await sqlError(d1.members, "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'self_forget', 'member', 'active_pending_suspended', 'allow', ?, ?)", g, pending, dev, bytes(32), T0, T0, T0 + 600_000)).toMatch(/kg_guard_device|FOREIGN KEY/);
  });
});
