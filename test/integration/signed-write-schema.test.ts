// H-04b member migration 0003 on local D1: it re-applies as a no-op (every object IF NOT EXISTS, policy rows
// INSERT OR IGNORE), and each trigger is switched off by its versioned guard_policy row, never by DROP
// (Kitguide Lead ruling 2026-12-03 #2). The v2 procedure (docs/adr/0001 Consequences) is exercised here: add the
// successor row enabled, then disable v1; the last enabled version of a policy cannot be disabled or deleted.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { lintMigration, splitSql } from "../../scripts/apply-migrations.mjs";
import { GUARD_POLICIES } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { checkStatement } from "../../src/db/tenant.ts";
import { bytes, localD1s, newId, schemaOf, sqlError, type LocalD1s } from "../helpers-d1.ts";
import { ROOT } from "../helpers.ts";

const T0 = 1_800_000_000_000;
const SQL_0003 = readFileSync(join(ROOT, "migrations/members/0003_signed_writes.sql"), "utf8");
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

  it("has the four documented triggers, each gated on an enabled version-1 policy row", async () => {
    // 0002's consent triggers, 0004's oauth_state trigger (test/integration/oauth-start-schema.test.ts) and 0005's
    // three (test/integration/oauth-callback-schema.test.ts), 0006's pair_claim guard (test/integration/pair.test.ts) and
    // 0007's four (test/integration/upload-transaction.test.ts) aside.
    const r = (await d1.members.prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name NOT IN ('consent', 'oauth_state', 'attempt', 'pairing', 'pair_claim', 'upload_claim') AND name NOT IN ('audit_invite_redeem_guard_v1', 'device_upload_sequence_v1', 'member_upload_throttle_v1', 'member_slot_refresh_v1') ORDER BY name").all<{ name: string; tbl_name: string; sql: string }>()).results;
    expect(r.map(({ name, tbl_name }) => ({ name, tbl_name }))).toEqual(TRIGGERS.map(({ name, tbl_name }) => ({ name, tbl_name })));
    for (const t of TRIGGERS) {
      const sql = r.find((x) => x.name === t.name)?.sql ?? "";
      expect(sql).toContain(`WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = '${t.policy}' AND version = 1 AND state = 'enabled')`.replace("WHEN EXISTS", t.policy === "approve_needs_pending" ? "AND EXISTS" : "WHEN EXISTS"));
    }
    expect(await policies()).toEqual(GUARD_POLICIES.map((policy) => ({ policy, version: 1, state: "enabled" })).sort((a, b) => a.policy.localeCompare(b.policy)));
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

describe("replacing a trigger without DROP (guard_policy)", () => {
  it("request_nonce_guard: v1 is on; add v2, disable v1 → the v1 trigger stops firing", async () => {
    expect(await nonceByRevokedDevice()).toMatch(/kg_guard_device/);
    expect(await setPolicy("request_nonce_guard", 1, "disabled")).toMatch(/kg_policy_keep/); // last enabled version
    expect(await addPolicy("request_nonce_guard", 2)).toBeNull();
    expect(await setPolicy("request_nonce_guard", 1, "disabled")).toBeNull();
    expect(await nonceByRevokedDevice()).toBeNull(); // v1 is off (a real v2 migration ships its own v2 trigger)
    expect(await setPolicy("request_nonce_guard", 1, "enabled")).toBeNull();
    expect(await nonceByRevokedDevice()).toMatch(/kg_guard_device/);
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
    expect(await addPolicy("request_nonce_guard", 2)).toBeNull();
    expect(await sqlError(d1.members, "UPDATE guard_policy SET policy = 'approve_needs_pending' WHERE policy = 'request_nonce_guard' AND version = 2")).toMatch(/kg_policy_keep|UNIQUE/);
    expect(await sqlError(d1.members, "UPDATE guard_policy SET version = 3 WHERE policy = 'request_nonce_guard' AND version = 2")).toMatch(/kg_policy_keep/);
    expect(await policies()).toContainEqual({ policy: "request_nonce_guard", version: 1, state: "enabled" });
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
