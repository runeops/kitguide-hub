// Migrations apply from empty to head on both local D1s, are forward-only, and are re-run safely.
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { applyMigrations, dmlFinding, lintMigration, listMigrations, MIGRATION_DIRS, MIGRATION_UPDATE_TABLES, splitSql } from "../../scripts/apply-migrations.mjs";
import { HUB_CONFIG_TABLES } from "../../src/db/columns.ts";
import { localD1s, schemaOf } from "../helpers-d1.ts";
import { ROOT, runScript, tempDir } from "../helpers.ts";

const FORGET_LOG_MIGRATIONS = ["0001_init.sql", "0002_consent_group.sql"];
const MEMBER_MIGRATIONS = ["0001_init.sql", "0002_consent_drops_sections.sql", "0003_signed_writes.sql", "0004_oauth_start.sql", "0005_oauth_callback.sql", "0006_device_pair.sql", "0007_upload.sql", "0008_forget_guard_v2.sql", "0009_replay_cursor.sql", "0010_login_throttle.sql", "0011_character_claim.sql"];

describe("migrations", () => {
  it("apply from empty to head on both local D1s, then re-apply as a no-op", async () => {
    const d1 = await localD1s(false);
    try {
      expect((await schemaOf(d1.members)).tables).toEqual([]);
      expect(await applyMigrations(d1.members as never, MIGRATION_DIRS.members)).toEqual(MEMBER_MIGRATIONS);
      expect(await applyMigrations(d1.forgetLog as never, MIGRATION_DIRS.forget_log)).toEqual(FORGET_LOG_MIGRATIONS);
      expect((await schemaOf(d1.members)).tables).toHaveLength(19);
      expect((await schemaOf(d1.forgetLog)).tables.map((t) => t.name)).toEqual(["forget_event"]);
      expect(await applyMigrations(d1.members as never, MIGRATION_DIRS.members)).toEqual([]);
      expect(await applyMigrations(d1.forgetLog as never, MIGRATION_DIRS.forget_log)).toEqual([]);
      const applied = await d1.members.prepare("SELECT name FROM d1_migrations ORDER BY id").all();
      expect(applied.results).toEqual(MEMBER_MIGRATIONS.map((name) => ({ name })));
    } finally {
      await d1.dispose();
    }
  });

  it("a later migration applies on top, in order", async () => {
    const dir = tempDir();
    cpSync(MIGRATION_DIRS.members, dir, { recursive: true });
    writeFileSync(join(dir, "0012_add.sql"), "CREATE INDEX audit_guild_action ON audit (guild_id, action);\n");
    const d1 = await localD1s(false);
    try {
      expect(await applyMigrations(d1.members as never, dir)).toEqual([...MEMBER_MIGRATIONS, "0012_add.sql"]);
    } finally {
      await d1.dispose();
    }
  });

  it("the CLI applies both sets and exits 0", () => {
    const r = runScript("apply-migrations.mjs");
    expect(r.output).toMatch(/members: applied 0001_init\.sql, 0002_consent_drops_sections\.sql, 0003_signed_writes\.sql, 0004_oauth_start\.sql, 0005_oauth_callback\.sql, 0006_device_pair\.sql, 0007_upload\.sql, 0008_forget_guard_v2\.sql, 0009_replay_cursor\.sql, 0010_login_throttle\.sql, 0011_character_claim\.sql; tables attempt, attempt_counter, audit, character_claim, consent/);
    expect(r.output).toMatch(/forget_log: applied 0001_init\.sql, 0002_consent_group\.sql; tables forget_event/);
    expect(r.code).toBe(0);
  });

  it("every committed migration lints clean", () => {
    for (const dir of Object.values(MIGRATION_DIRS)) expect(listMigrations(dir).length).toBeGreaterThan(0);
  });

  it.each([
    ["DROP TABLE", "DROP TABLE audit;", "DROP is not allowed"],
    ["DROP COLUMN", "ALTER TABLE audit DROP COLUMN action;", "DROP is not allowed"],
    ["transaction control", "BEGIN TRANSACTION; CREATE TABLE x (a INT); COMMIT;", "BEGIN TRANSACTION is not allowed"],
    ["PRAGMA", "PRAGMA foreign_keys = OFF;", "PRAGMA is not allowed"],
    ["ATTACH", "ATTACH DATABASE 'x' AS y;", "ATTACH is not allowed"],
    ["an empty file", "-- nothing\n", "no statements"],
    ["an unterminated string", "CREATE TABLE x (a TEXT CHECK (a = 'x));", "unterminated"],
  ])("lint refuses %s", (_name, sql, expected) => {
    expect(lintMigration("0002_x.sql", sql)).toContainEqual(expect.stringContaining(expected));
  });

  // H-04d fixup 1 (review round 1): 0005 ran `DELETE FROM attempt` with no guild_id, outside the tenant layer. A
  // migration is never guild-scoped, so its only DML is INSERT OR IGNORE INTO a hub config table, with VALUES, and
  // (fixup 2) ADR 0001's guard switch, UPDATE guard_policy SET state = '<enabled|disabled>' WHERE ….
  const POLICY_ROW = "(policy, version, state) VALUES ('x_guard', 1, 'enabled')";
  it.each([
    ["an unscoped DELETE", "DELETE FROM attempt;"],
    ["a DELETE even with a guild_id", "DELETE FROM attempt WHERE guild_id = '00000000000000000000000000000000';"],
    ["an UPDATE", "UPDATE member SET status = 'active';"],
    ["an UPDATE of a member table with a WHERE", "UPDATE member SET status = 'active' WHERE guild_id = '00000000000000000000000000000000';"],
    ["an UPDATE of a member table setting state", "UPDATE member SET state = 'disabled' WHERE member_id = 'x';"],
    ["an UPDATE of the counters", "UPDATE attempt_counter SET n = 0 WHERE bucket = 'oauth';"],
    ["an UPDATE of a config table with no WHERE", "UPDATE guard_policy SET state = 'disabled';"],
    ["an UPDATE of a schema-qualified config table", "UPDATE main.guard_policy SET state = 'disabled' WHERE policy = 'x_guard' AND version = 1;"],
    ["an UPDATE of an aliased config table", "UPDATE guard_policy AS g SET state = 'disabled' WHERE g.policy = 'x_guard';"],
    ["an UPDATE of an aliased config table (bare alias)", "UPDATE guard_policy g SET state = 'disabled' WHERE policy = 'x_guard';"],
    ["UPDATE OR REPLACE", "UPDATE OR REPLACE guard_policy SET state = 'disabled' WHERE policy = 'x_guard' AND version = 1;"],
    ["UPDATE OR IGNORE", "UPDATE OR IGNORE guard_policy SET state = 'disabled' WHERE policy = 'x_guard' AND version = 1;"],
    ["UPDATE … INDEXED BY", "UPDATE guard_policy INDEXED BY sqlite_autoindex_guard_policy_1 SET state = 'disabled' WHERE policy = 'x_guard';"],
    ["UPDATE … FROM", "UPDATE guard_policy SET state = 'disabled' FROM guild WHERE guild.status = 'frozen';"],
    ["UPDATE with a sub-select", "UPDATE guard_policy SET state = 'disabled' WHERE policy IN (SELECT status FROM guild);"],
    ["UPDATE … RETURNING", "UPDATE guard_policy SET state = 'disabled' WHERE policy = 'x_guard' RETURNING policy;"],
    ["a CTE leading to a config UPDATE", "WITH x AS (SELECT 1) UPDATE guard_policy SET state = 'disabled' WHERE policy = 'x_guard';"],
    ["an UPDATE renaming a policy", "UPDATE guard_policy SET policy = 'y_guard' WHERE policy = 'x_guard';"],
    ["an UPDATE setting state and another column", "UPDATE guard_policy SET state = 'disabled', version = 9 WHERE policy = 'x_guard';"],
    ["an UPDATE setting state to another value", "UPDATE guard_policy SET state = 'off' WHERE policy = 'x_guard';"],
    ["an UPDATE setting state from a column", "UPDATE guard_policy SET state = policy WHERE policy = 'x_guard';"],
    ["a DELETE of a config table", "DELETE FROM guard_policy WHERE policy = 'x_guard';"],
    ["a plain INSERT", `INSERT INTO guard_policy ${POLICY_ROW};`],
    ["INSERT OR REPLACE", `INSERT OR REPLACE INTO guard_policy ${POLICY_ROW};`],
    ["REPLACE", `REPLACE INTO guard_policy ${POLICY_ROW};`],
    ["INSERT OR IGNORE into a guild table", "INSERT OR IGNORE INTO guild (guild_id, status, created_at) VALUES ('00000000000000000000000000000000', 'active', 0);"],
    ["INSERT OR IGNORE copying from a table", "INSERT OR IGNORE INTO guard_policy (policy, version, state) SELECT 'x', 1, status FROM guild;"],
    ["INSERT OR IGNORE with an upsert", `INSERT OR IGNORE INTO guard_policy ${POLICY_ROW} ON CONFLICT DO UPDATE SET state = 'disabled';`],
    ["INSERT OR IGNORE into a schema-qualified table", `INSERT OR IGNORE INTO main.guard_policy ${POLICY_ROW};`],
    ["a CTE leading to a DELETE", "WITH x AS (SELECT 1) DELETE FROM audit;"],
    ["a forget_log DELETE", "DELETE FROM forget_event;"],
    ["lower case", "delete from attempt;"],
  ])("lint refuses DML: %s", (_name, sql) => {
    expect(lintMigration("0002_x.sql", `CREATE TABLE t (a INT) STRICT;\n${sql}\n`)).toEqual([expect.stringMatching(/^0002_x\.sql: statement 2: DML other than INSERT OR IGNORE INTO a hub config table \(guard_policy\) with VALUES, or UPDATE guard_policy SET state = … WHERE …, is not allowed/)]);
  });

  it("guard_policy is the only table a migration may UPDATE (fixup 2), and its only column set is state", () => {
    expect(MIGRATION_UPDATE_TABLES).toEqual(["guard_policy"]);
    const sw = (table: string) => `UPDATE ${table} SET state = 'disabled' WHERE policy = 'x_guard' AND version = 1;`;
    expect(lintMigration("0002_x.sql", sw("guard_policy"))).toEqual([]);
    expect(lintMigration("0002_x.sql", sw('"guard_policy"'))).toEqual([]);
    expect(lintMigration("0002_x.sql", "update guard_policy set state = 'enabled' where policy = 'x_guard' and version = 2;")).toEqual([]);
    // Every other member-D1 table, tenant or not, is refused.
    const tables = ["guild", "member", "device", "invite", "consent", "contact_consent", "section", "tombstone", "audit", "request_nonce", "attempt", "attempt_counter", "oauth_state", "pairing", "forget_event"];
    for (const t of tables) expect([t, lintMigration("0002_x.sql", sw(t))]).toEqual([t, [expect.stringContaining("DML other than")]]);
  });

  it("ADR 0001's trigger-replacement procedure (create v2 trigger, add the v2 row, switch v1 off) lints clean and applies", async () => {
    // The three steps as ADR 0001 ("Replacing trigger X v1 with v2") states them, for a real family.
    const adr = readFileSync(join(ROOT, "docs/adr/0001-d1-schema-and-local-d1.md"), "utf8");
    expect(adr).toContain("3. `UPDATE guard_policy SET state = 'disabled' WHERE policy = 'X' AND version = 1`.");
    const migration = [
      "CREATE TRIGGER IF NOT EXISTS pairing_guard_v2 BEFORE INSERT ON pairing WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'pairing_guard' AND version = 2 AND state = 'enabled') BEGIN SELECT RAISE(ABORT, 'kg_pairing_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'active'); END;",
      "INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES ('pairing_guard', 2, 'enabled');",
      "UPDATE guard_policy SET state = 'disabled' WHERE policy = 'pairing_guard' AND version = 1;",
    ].join("\n");
    expect(lintMigration("0012_pairing_guard_v2.sql", migration)).toEqual([]);
    const dir = tempDir();
    cpSync(MIGRATION_DIRS.members, dir, { recursive: true });
    writeFileSync(join(dir, "0012_pairing_guard_v2.sql"), migration);
    const d1 = await localD1s(false);
    try {
      expect(await applyMigrations(d1.members as never, dir)).toEqual([...MEMBER_MIGRATIONS, "0012_pairing_guard_v2.sql"]);
      const rows = await d1.members.prepare("SELECT version, state FROM guard_policy WHERE policy = 'pairing_guard' ORDER BY version").all();
      expect(rows.results).toEqual([{ version: 1, state: "disabled" }, { version: 2, state: "enabled" }]);
    } finally {
      await d1.dispose();
    }
    // Step 3 without step 2 is refused by the table's own guard (guard_policy_keep_enabled_v1), not by the lint.
    const bad = [migration.split("\n")[0], migration.split("\n")[2]].join("\n");
    expect(lintMigration("0012_pairing_guard_v2.sql", bad)).toEqual([]);
    writeFileSync(join(dir, "0012_pairing_guard_v2.sql"), bad);
    const d2 = await localD1s(false);
    try {
      await expect(applyMigrations(d2.members as never, dir)).rejects.toThrow(/kg_policy_keep/);
    } finally {
      await d2.dispose();
    }
  });

  it("lint allows INSERT OR IGNORE INTO a hub config table with VALUES, and DML inside a trigger body", () => {
    expect(HUB_CONFIG_TABLES).toEqual(["guard_policy"]);
    expect(lintMigration("0002_x.sql", `INSERT OR IGNORE INTO guard_policy ${POLICY_ROW};\ninsert or ignore into "guard_policy" ${POLICY_ROW};`)).toEqual([]);
    expect(lintMigration("0002_x.sql", "CREATE TRIGGER IF NOT EXISTS t AFTER UPDATE ON consent BEGIN DELETE FROM section WHERE guild_id = NEW.guild_id; END;")).toEqual([]);
  });

  it("lint refuses member migration 0005 as review round 1 found it (with DELETE FROM attempt) and passes it now", () => {
    const now = readFileSync(join(MIGRATION_DIRS.members, "0005_oauth_callback.sql"), "utf8");
    // The fixup removed exactly this statement, which stood just before the oauth_state expiry index.
    const asReviewed = now.replace("-- OAuth state expiry", "DELETE FROM attempt;\n\n-- OAuth state expiry");
    expect(asReviewed).not.toBe(now);
    expect(lintMigration("0005_oauth_callback.sql", asReviewed)).toEqual([expect.stringMatching(/^0005_oauth_callback\.sql: statement \d+: DML other than .* \(DELETE FROM attempt \.\.\.\)$/)]);
    expect(lintMigration("0005_oauth_callback.sql", now)).toEqual([]);
  });

  it("no committed members or forget_log migration holds DML but INSERT OR IGNORE INTO a hub config table (or the guard switch)", () => {
    for (const dir of Object.values(MIGRATION_DIRS)) {
      for (const m of listMigrations(dir)) expect([m.name, splitSql(m.sql).map(dmlFinding).filter((f) => f !== undefined)]).toEqual([m.name, []]);
    }
  });

  it("the CLI exits 1 on a migration with unscoped DML", () => {
    const dir = tempDir();
    cpSync(MIGRATION_DIRS.members, dir, { recursive: true });
    writeFileSync(join(dir, "0006_purge.sql"), "DELETE FROM attempt;\n");
    const r = runScript("apply-migrations.mjs", ["--members", dir]);
    expect(r.output).toMatch(/0006_purge\.sql: statement 1: DML other than INSERT OR IGNORE/);
    expect(r.code).toBe(1);
  });

  it("lint ignores banned words inside comments and strings", () => {
    expect(lintMigration("0002_x.sql", "-- never DROP\nCREATE TABLE x (a TEXT CHECK (a <> 'DROP')) STRICT;")).toEqual([]);
  });

  it.each([
    ["a bad name", ["0001_init.sql", "2_bad.sql"], "not a migration"],
    ["a gap", ["0001_init.sql", "0003_skip.sql"], "expected number 0002"],
    ["a repeat", ["0001_init.sql", "0001_again.sql"], "expected number 0002"],
    ["a stray file", ["0001_init.sql", "notes.txt"], "not a migration"],
  ])("the directory check refuses %s", (_name, names, expected) => {
    const dir = tempDir();
    for (const n of names) writeFileSync(join(dir, n), "CREATE TABLE t (a INT);\n");
    expect(() => listMigrations(dir)).toThrow(expected);
  });

  it("the CLI exits 1 on a bad migrations directory", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "m"));
    writeFileSync(join(dir, "m", "0001_init.sql"), "DROP TABLE audit;\n");
    expect(runScript("apply-migrations.mjs", ["--members", join(dir, "m")]).code).toBe(1);
  });

  it("splitSql keeps trigger bodies, strings and comments with ; whole", () => {
    const sql = [
      "CREATE TABLE a (x TEXT CHECK (x <> ';')) STRICT; -- a; comment",
      "CREATE TRIGGER t BEFORE DELETE ON a BEGIN SELECT RAISE(ABORT, 'no; never'); SELECT CASE WHEN 1 THEN 2 END; END;",
      "/* block; */ CREATE INDEX i ON a (x);",
    ].join("\n");
    const parts = splitSql(sql);
    expect(parts).toHaveLength(3);
    expect(parts[1]).toMatch(/^CREATE TRIGGER t .* END$/s);
    expect(parts[2]).toBe("CREATE INDEX i ON a (x)");
  });

  it("each committed migration is in its own numbered directory per D1", () => {
    expect(listMigrations(join(ROOT, "migrations/members")).map((m) => m.name)).toEqual(MEMBER_MIGRATIONS);
    expect(listMigrations(join(ROOT, "migrations/forget-log")).map((m) => m.name)).toEqual(FORGET_LOG_MIGRATIONS);
  });
});
