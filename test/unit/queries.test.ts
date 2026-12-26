// Every declared member-D1 statement is guild-scoped, member-scoped when it writes a member-owned table,
// and in the `?`-only, single-table dialect; bad statements are refused (H-03 packet decision 5).
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { COLUMNS } from "../../src/db/columns.ts";
import { CONSENT_GUARD, QUERIES, type Statement } from "../../src/db/queries.ts";
import { checkStatement, describeStatement, GUILD_PAGE_SQL, SYSTEM_EXPIRY_TABLES } from "../../src/db/tenant.ts";
import { ROOT } from "../helpers.ts";

const entries = Object.entries(QUERIES) as [string, Statement][];
const memberOwned = (table: string) => Object.hasOwn((COLUMNS.members as Record<string, object>)[table] ?? {}, "member_id");

describe("declared statements", () => {
  it.each(entries)("%s passes the statement check", (name, stmt) => {
    expect(checkStatement(name, stmt)).toEqual([]);
  });

  it.each(entries)("%s is guild-scoped: WHERE guild_id = ? (or inserts guild_id)", (_name, stmt) => {
    const shape = describeStatement(stmt.sql);
    if (Array.isArray(shape)) throw new Error(shape.join("; "));
    // H-07c: the guild cursor is the one statement that is not guild-scoped (pinned in "system scope" below).
    if (stmt.scope === "system" && shape.verb === "SELECT") return void expect(GUILD_PAGE_SQL).toContain(stmt.sql);
    expect(Object.keys(COLUMNS.members)).toContain(shape.table);
    if (shape.verb === "INSERT") expect(shape.insertColumns).toContain("guild_id");
    else expect(stmt.sql).toMatch(/\bWHERE\b(.*\bAND\b)?\s*guild_id = \?/);
    expect(stmt.binds).toContain("guild_id");
  });

  it.each(entries)("%s: a write to a member-owned table is member-scoped with member_id = ?", (_name, stmt) => {
    const shape = describeStatement(stmt.sql);
    if (Array.isArray(shape)) throw new Error(shape.join("; "));
    if (shape.verb === "SELECT" || !memberOwned(shape.table)) return;
    // H-07c: a system expiry delete is the one exception (guild-scoped, expired rows only, LIMIT-bounded; pinned below).
    if (stmt.scope === "system") return void expect([shape.verb, SYSTEM_EXPIRY_TABLES]).toEqual(["DELETE", expect.arrayContaining([shape.table])]);
    expect(stmt.scope).toBe("member");
    if (shape.verb === "INSERT") expect(shape.insertColumns).toContain("member_id");
    else expect(stmt.sql).toMatch(/\bWHERE\b.*\bmember_id = \?/);
  });

  it("declares no DELETE but the expiry trims, the OAuth state take, the pair batch's code take and claim clear, the upload batch's claim clear and (H-07b) the full-member forget's deletes (purge is H-07c), and never selects Discord ciphertext outside memberGetDiscord", () => {
    expect(entries.filter(([, s]) => s.sql.startsWith("DELETE")).map(([n]) => n)).toEqual([
      "characterClaimDrop", "requestNonceTrim", "attemptCountTrim", "oauthStateTake", "oauthStateTrim", "pairingTake", "pairClaimClear", "uploadClaimClear",
      "sectionForget", "consentForget", "contactForget", "characterClaimForget", "pairingForget", "inviteForgetCreator", "inviteForgetRedeemer", "auditForgetActor", "auditForgetSubject", "requestNonceForget", "deviceForget", "memberForget",
      // H-07c: the expiry purge (src/forget/purge.ts).
      "tombstoneExpire", "sectionExpire",
      // H-07c review 1 High 1: the replay member cursor's clear (one row per guild, guild-scoped).
      "replayCursorClear",
    ]);
    // H-07b: every forget delete is an unconditional delete of one member's rows in the context's guild: no LIMIT, no
    // time or other filter, so nothing of the member is left behind by a cap.
    for (const [n, s] of entries.filter(([n]) => n.endsWith("Forget") || n.startsWith("inviteForget") || n.startsWith("auditForget"))) {
      expect([n, s.sql]).toEqual([n, expect.stringMatching(/^DELETE FROM [a-z_]+ WHERE guild_id = \? AND [a-z_]+ = \?$/)]);
    }
    const enc = entries.filter(([, s]) => s.sql.startsWith("SELECT") && /_enc\b/.test(s.sql)).map(([n]) => n);
    expect(enc).toEqual(["memberGetDiscord"]);
    // H-06b: the only other statements naming a Discord column are writes, the keyed-hash lookups (which select
    // member rows, not the hash), and memberDiscordLinked, which returns a count, never the column.
    const discordReads = entries.filter(([, s]) => s.sql.startsWith("SELECT") && /\bdiscord_|role_connection/.test(s.sql.slice(0, s.sql.indexOf(" FROM ")))).map(([n]) => n);
    expect(discordReads).toEqual(["memberGetDiscord", "memberDiscordLinked"]);
    expect(QUERIES.memberDiscordLinked.sql.slice(0, QUERIES.memberDiscordLinked.sql.indexOf(" FROM "))).toBe("SELECT count(discord_id_hmac) AS discord_linked");
  });

  it("the expiry trims delete a bounded number of rows (each ends in LIMIT ?: H-04d fixup 2 CLEANUP_CAP for the unsigned start's; H-05b2 review 1 F2 NONCE_TRIM_CAP for the signed-write nonce trim)", () => {
    for (const name of ["attemptCountTrim", "oauthStateTrim", "requestNonceTrim", "tombstoneExpire", "sectionExpire"] as const) {
      expect(QUERIES[name].sql).toMatch(/ LIMIT \?$/);
      expect(QUERIES[name].binds.at(-1)).toBe("limit");
    }
  });

  it("no route or bot code creates a guild (the start budget's 3-guild write bound relies on it; guilds are the owner's)", () => {
    const files = ["src/routes", "src/auth", "discord"].flatMap((d) => readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith(".ts")).map((e) => join(e.parentPath, e.name)));
    files.push(join(ROOT, "src/index.ts"));
    expect(files.filter((f) => readFileSync(f, "utf8").includes("guildInsert")).map((f) => relative(ROOT, f))).toEqual([]);
  });
});

describe("the statement check refuses", () => {
  const g = (sql: string, binds: string[], scope: "guild" | "member" = "guild") => checkStatement("t", { scope, sql, binds });

  it.each<[string, string, string[], "guild" | "member", string]>([
    ["no guild scope", "SELECT kind FROM section WHERE kind = ?", ["kind"], "guild", "must be guild-scoped"],
    ["guild_id under a comparison other than =", "SELECT kind FROM section WHERE guild_id > ?", ["guild_id"], "guild", "must be guild-scoped"],
    ["OR (could widen past the guild)", "SELECT kind FROM section WHERE guild_id = ? OR kind = ?", ["guild_id", "kind"], "guild", "OR is not allowed"],
    ["JOIN", "SELECT kind FROM section JOIN member WHERE guild_id = ?", ["guild_id"], "guild", "JOIN is not allowed"],
    ["a second table", "SELECT kind FROM section, member WHERE guild_id = ?", ["guild_id"], "guild", "exactly one table"],
    ["a sub-select", "UPDATE section SET kind = (SELECT kind FROM section) WHERE guild_id = ?", ["guild_id"], "guild", "sub-selects"],
    ["a string literal", "SELECT kind FROM section WHERE guild_id = ? AND kind = 'x'", ["guild_id"], "guild", "is not allowed"],
    ["SELECT *", "SELECT * FROM section WHERE guild_id = ?", ["guild_id"], "guild", "is not allowed"],
    ["a numbered param", "SELECT kind FROM section WHERE guild_id = ?1", ["guild_id"], "guild", "numbered params"],
    ["a named param", "SELECT kind FROM section WHERE guild_id = :g", [], "guild", "is not allowed"],
    ["two statements", "SELECT kind FROM section WHERE guild_id = ?; DELETE FROM section WHERE guild_id = ?", ["guild_id", "guild_id"], "guild", "is not allowed"],
    ["a comment", "SELECT kind FROM section WHERE guild_id = ? -- x", ["guild_id"], "guild", "is not allowed"],
    ["binds that do not match the SQL", "SELECT kind FROM section WHERE guild_id = ? AND kind = ?", ["kind", "guild_id"], "guild", "do not match the SQL"],
    ["an unknown table", "SELECT a FROM notes WHERE guild_id = ?", ["guild_id"], "guild", "not a member-D1 table"],
    ["an unknown column", "SELECT kind FROM section WHERE guild_id = ? AND note = ?", ["guild_id", "note"], "guild", "column note is not in section"],
    ["guild scope binding member_id", "SELECT kind FROM section WHERE guild_id = ? AND member_id = ?", ["guild_id", "member_id"], "guild", "only member-scope statements may bind member_id"],
    ["a guild-scope write to a member-owned table", "UPDATE section SET expires_at = ? WHERE guild_id = ? AND kind = ?", ["expires_at", "guild_id", "kind"], "guild", "must be member-scoped"],
    ["member scope without member_id = ?", "UPDATE section SET expires_at = ? WHERE guild_id = ?", ["expires_at", "guild_id"], "member", "member scope must use WHERE member_id = ?"],
    ["moving a row to another guild", "UPDATE section SET guild_id = ? WHERE guild_id = ? AND member_id = ?", ["guild_id", "guild_id", "member_id"], "member", "must not SET guild_id"],
    ["moving a row to another member", "UPDATE section SET member_id = ? WHERE guild_id = ? AND member_id = ?", ["member_id", "guild_id", "member_id"], "member", "must not SET member_id"],
    ["UPDATE without WHERE", "UPDATE guild SET status = ?", ["status"], "guild", "needs a WHERE"],
    ["INSERT OR REPLACE", "INSERT OR REPLACE INTO guild (guild_id, status, created_at) VALUES (?, ?, ?)", ["guild_id", "status", "created_at"], "guild", "OR is not allowed"],
    ["an upsert that moves the row", "INSERT INTO guild (guild_id, status, created_at) VALUES (?, ?, ?) ON CONFLICT (guild_id) DO UPDATE SET guild_id = excluded.status", ["guild_id", "status", "created_at"], "guild", "must not SET guild_id"],
    ["RETURNING", "INSERT INTO guild (guild_id, status, created_at) VALUES (?, ?, ?) RETURNING guild_id", ["guild_id", "status", "created_at"], "guild", "RETURNING is not allowed"],
    ["a ? with no column", "SELECT kind FROM section WHERE guild_id = ? AND ? = kind", ["guild_id", "x"], "guild", "cannot name the ?"],
    ["DDL", "DROP TABLE section", [], "guild", "DROP is not allowed"],
    ["guild_id = ? outside WHERE (ORDER BY)", "SELECT kind FROM section ORDER BY guild_id = ?", ["guild_id"], "guild", "outside VALUES, SET, WHERE and LIMIT"],
    ["guild_id = ? only after ORDER BY", "SELECT kind FROM section WHERE kind = ? ORDER BY guild_id = ?", ["kind", "guild_id"], "guild", "outside VALUES, SET, WHERE and LIMIT"],
    ["NOT guild_id = ?", "SELECT kind FROM section WHERE NOT guild_id = ?", ["guild_id"], "guild", "NOT is not allowed"],
    ["CASE around guild_id = ?", "SELECT kind FROM section WHERE CASE WHEN guild_id = ? THEN 1 ELSE 1 END", ["guild_id"], "guild", "CASE is not allowed"],
    ["a function around guild_id = ?", "SELECT kind FROM section WHERE coalesce(guild_id = ?, 1) = 1", ["guild_id"], "guild", "must be guild-scoped"],
    ["guild_id = ? inside parentheses with a comparison", "SELECT kind FROM section WHERE (guild_id = ?) = 0", ["guild_id"], "guild", "must be guild-scoped"],
    ["a chained comparison", "SELECT kind FROM section WHERE kind = guild_id = ?", ["guild_id"], "guild", "must be guild-scoped"],
    ["member_id = ? not a conjunct", "UPDATE section SET expires_at = ? WHERE guild_id = ? AND max(member_id = ?, 1)", ["expires_at", "guild_id", "member_id"], "member", "member scope must use WHERE member_id = ?"],
    ["a ? in the SELECT list", "SELECT ? FROM section WHERE guild_id = ?", ["guild_id"], "guild", "every ? must be a named bind"],
    ["BETWEEN (its AND would hide a non-conjunct)", "SELECT kind FROM tombstone WHERE kind BETWEEN 1 AND guild_id = ?", ["guild_id"], "guild", "BETWEEN is not allowed"],
  ])("%s", (_case, sql, binds, scope, expected) => {
    expect(g(sql, binds, scope)).toContainEqual(expect.stringContaining(expected));
  });
});

// H-04d fixup 0: the only arithmetic is a counter step on a count column (the attempt counters).
describe("counter steps", () => {
  const g = (sql: string, binds: string[]) => checkStatement("t", { scope: "guild", sql, binds });
  const KEY = "WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ?";
  const KEY_BINDS = ["guild_id", "bucket", "expires_at", "scope", "key_hash"];

  it("the declared counter statements are the only ones with a step, each on attempt_counter.n", () => {
    const stepped = entries.map(([n, s]) => [n, describeStatement(s.sql)] as const).filter(([, sh]) => !Array.isArray(sh) && sh.steps.length > 0);
    expect(stepped.map(([n, sh]) => [n, Array.isArray(sh) ? [] : sh.steps])).toEqual([["memberLoginCount", ["login_day_n"]], ["attemptCount", ["n"]], ["attemptUncount", ["n"]]]);
  });

  it("accepts c = c + 1 and c = c - 1 as a whole SET assignment, in an UPDATE or an upsert", () => {
    expect(g(`UPDATE attempt_counter SET n = n - 1 ${KEY} AND n > 0`, KEY_BINDS)).toEqual([]);
    expect(g(`UPDATE attempt_counter SET n = n + 1, n_limit = ? ${KEY}`, ["n_limit", ...KEY_BINDS])).toEqual([]);
  });

  it.each<[string, string, string[], string]>([
    ["a step on a non-count column", `UPDATE attempt_counter SET n_limit = n_limit + 1 ${KEY}`, KEY_BINDS, "allowed only on a count column"],
    ["a step on a time column", "UPDATE invite SET expires_at = expires_at + 1 WHERE guild_id = ? AND invite_id = ?", ["guild_id", "invite_id"], "allowed only on a count column"],
    ["a step by more than 1", `UPDATE attempt_counter SET n = n + 2 ${KEY}`, KEY_BINDS, "is not allowed"],
    ["a step by a bind", `UPDATE attempt_counter SET n = n + ? ${KEY}`, ["n", ...KEY_BINDS], "is not allowed"],
    ["another column on the right", `UPDATE attempt_counter SET n = n_limit + 1 ${KEY}`, KEY_BINDS, "is not allowed"],
    ["arithmetic in a WHERE", "UPDATE attempt_counter SET n = n + 1 WHERE guild_id = ? AND n + 1 > n_limit", ["guild_id"], "is not allowed"],
    ["arithmetic in a SELECT list", "SELECT n + 1 FROM attempt_counter WHERE guild_id = ?", ["guild_id"], "is not allowed"],
    ["a step inside parentheses", `UPDATE attempt_counter SET n = (n + 1) ${KEY}`, KEY_BINDS, "is not allowed"],
    ["a step followed by more arithmetic", `UPDATE attempt_counter SET n = n + 1 - 1 ${KEY}`, KEY_BINDS, "is not allowed"],
    ["a step on a qualified column", `UPDATE attempt_counter SET n = excluded.n + 1 ${KEY}`, KEY_BINDS, "is not allowed"],
    ["a multiplication", `UPDATE attempt_counter SET n = n * 1 ${KEY}`, KEY_BINDS, "is not allowed"],
  ])("refuses %s", (_case, sql, binds, expected) => {
    expect(g(sql, binds)).toContainEqual(expect.stringContaining(expected));
  });
});

// Fixup 1: consent revocation and expiry are enforced by the statements themselves (KITGUIDE §2; MODULE 7, 12).
describe("consent and expiry rules", () => {
  const g = (sql: string, binds: string[], scope: "guild" | "member" = "guild") => checkStatement("t", { scope, sql, binds });
  const GUARD = CONSENT_GUARD;
  const UPSERT_COLS = "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body)";
  const UPSERT_BINDS = ["kind", "observed_at", "now", "now", "expires_at", "content_hash", "body", "guild_id", "member_id", "consent_group", "catalog_version", "section_version"];
  const upsert = (list: string, where: string, binds = UPSERT_BINDS) => g(`${UPSERT_COLS} SELECT ${list} FROM consent WHERE ${where}`, binds, "member");
  const LIST = "guild_id, member_id, ?, section_version, catalog_version, consent_group, ?, ?, ?, ?, ?, ?";
  const WHERE = "guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL";

  it("the guard correlates on every consent key and version, requires revoked_at IS NULL, and binds nothing", () => {
    for (const c of ["guild_id", "member_id", "consent_group", "catalog_version", "section_version"]) expect(GUARD).toContain(`consent.${c} = section.${c}`);
    expect(GUARD).toContain("consent.revoked_at IS NULL");
    expect(GUARD).not.toMatch(/\?|\bOR\b|\bNOT\b|\bJOIN\b|'/);
  });

  it("the declared section statements carry the guard, the clock-bound expiry and the consent-sourced write", () => {
    for (const n of ["sectionGet", "sectionListGuild", "sectionListMember", "sectionMatrixGuild", "sectionHeartbeat", "sectionReceipt"] as const) {
      expect(QUERIES[n].sql).toContain(` AND expires_at > ? AND ${GUARD}`);
      expect(QUERIES[n].binds).toContain("now");
      expect(describeStatement(QUERIES[n].sql)).toMatchObject({ guarded: true });
    }
    expect(describeStatement(QUERIES.sectionUpsert.sql)).toMatchObject({ source: "consent", nullConjuncts: ["revoked_at"] });
    expect(QUERIES.deviceGet.sql).toMatch(/AND revoked_at IS NULL$/);
    expect(QUERIES.inviteRedeem.sql).toMatch(/AND expires_at > \?$/);
  });

  it("accepts the canonical forms", () => {
    expect(upsert(LIST, WHERE)).toEqual([]);
    expect(g(`SELECT kind FROM section WHERE guild_id = ? AND kind = ? AND expires_at > ? AND ${GUARD} LIMIT ?`, ["guild_id", "kind", "now", "limit"])).toEqual([]);
  });

  it.each<[string, string, string[], "guild" | "member", string]>([
    ["a section read without the guard", "SELECT kind FROM section WHERE guild_id = ? AND kind = ? AND expires_at > ?", ["guild_id", "kind", "now"], "guild", "must end its WHERE with AND CONSENT_GUARD"],
    ["a section read without an expiry", `SELECT kind FROM section WHERE guild_id = ? AND kind = ? AND ${GUARD}`, ["guild_id", "kind"], "guild", "expires_at > ? bound to now"],
    ["a section read with a caller-supplied cutoff", `SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND ${GUARD}`, ["guild_id", "expires_at"], "guild", "must bind now"],
    ["a section read with >= instead of >", `SELECT kind FROM section WHERE guild_id = ? AND expires_at >= ? AND ${GUARD}`, ["guild_id", "now"], "guild", "expires_at > ? bound to now"],
    ["a section refresh without the guard", "UPDATE section SET refreshed_at = ? WHERE guild_id = ? AND member_id = ? AND expires_at > ?", ["now", "guild_id", "member_id", "now"], "member", "must end its WHERE with AND CONSENT_GUARD"],
    ["a section refresh that revives expired rows", `UPDATE section SET refreshed_at = ? WHERE guild_id = ? AND member_id = ? AND ${GUARD}`, ["now", "guild_id", "member_id"], "member", "expires_at > ? bound to now"],
    ["the guard not last (an OR-free but nested position)", `SELECT kind FROM section WHERE guild_id = ? AND (expires_at > ? AND ${GUARD})`, ["guild_id", "now"], "guild", "must be the last top-level WHERE conjunct"],
    ["the guard inside a function", `SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND coalesce(1 AND ${GUARD}, 1)`, ["guild_id", "now"], "guild", "must be the last top-level WHERE conjunct"],
    ["the guard compared with something", `SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND ${GUARD} = 0`, ["guild_id", "now"], "guild", "must be the last top-level WHERE conjunct"],
    ["the guard in the SELECT list", `SELECT ${GUARD} FROM section WHERE guild_id = ?`, ["guild_id"], "guild", "must be the last top-level WHERE conjunct"],
    ["the guard twice", `SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND ${GUARD} AND ${GUARD}`, ["guild_id", "now"], "guild", "may appear once"],
    ["the guard on another table", `SELECT kind FROM tombstone WHERE guild_id = ? AND ${GUARD}`, ["guild_id"], "guild", "belongs only on reads and refreshes of section"],
    ["a hand-written guard without revoked_at IS NULL", "SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND EXISTS (SELECT 1 FROM consent WHERE consent.guild_id = section.guild_id)", ["guild_id", "now"], "guild", "EXISTS is not allowed"],
    ["now at a non-time column", "SELECT kind FROM tombstone WHERE guild_id = ? AND kind = ?", ["guild_id", "now"], "guild", "now may only bind a time column"],
    ["a caller-supplied time bound on another table", "SELECT kind FROM tombstone WHERE guild_id = ? AND expires_at > ?", ["guild_id", "expires_at"], "guild", "must bind now"],
    ["an invite redeem bound by a caller time", "UPDATE invite SET redeemed_at = ? WHERE guild_id = ? AND invite_id = ? AND expires_at > ?", ["now", "guild_id", "invite_id", "expires_at"], "guild", "must bind now"],
  ])("refuses %s", (_case, sql, binds, scope, expected) => {
    expect(g(sql, binds, scope)).toContainEqual(expect.stringContaining(expected));
  });

  it.each<[string, () => string[], string]>([
    ["a section INSERT … VALUES (no consent source)", () => g(`${UPSERT_COLS} VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, ["guild_id", "member_id", "kind", "section_version", "catalog_version", "consent_group", "observed_at", "now", "now", "expires_at", "content_hash", "body"], "member"), "written only by INSERT … SELECT … FROM consent"],
    ["a section INSERT sourced from another table", () => g(`${UPSERT_COLS} SELECT guild_id, member_id, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM member WHERE guild_id = ? AND member_id = ?`, ["kind", "section_version", "catalog_version", "consent_group", "observed_at", "now", "now", "expires_at", "content_hash", "body", "guild_id", "member_id"], "member"), "written only by INSERT … SELECT … FROM consent"],
    ["no revoked_at IS NULL", () => upsert(LIST, "guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ?"), "revoked_at IS NULL as a top-level conjunct"],
    ["versions bound by the caller, not copied from consent", () => upsert("guild_id, member_id, ?, ?, ?, consent_group, ?, ?, ?, ?, ?, ?", "guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL", ["kind", "section_version", "catalog_version", "observed_at", "now", "now", "expires_at", "content_hash", "body", "guild_id", "member_id", "consent_group"]), "must copy section_version from consent"],
    ["a consent version not pinned", () => upsert(LIST, "guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND revoked_at IS NULL", UPSERT_BINDS.slice(0, -1)), "must pin consent.section_version"],
    ["a copy into a differently named column", () => upsert("guild_id, member_id, ?, catalog_version, section_version, consent_group, ?, ?, ?, ?, ?, ?", WHERE), "same-named column"],
    ["a source read not guild-scoped (guild_id from a param)", () => upsert("?, member_id, ?, section_version, catalog_version, consent_group, ?, ?, ?, ?, ?, ?", "member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL", ["guild_id", "kind", "observed_at", "now", "now", "expires_at", "content_hash", "body", "member_id", "consent_group", "catalog_version", "section_version"]), "copy guild_id from a source row pinned by WHERE guild_id = ?"],
    ["a source read not member-scoped", () => upsert(LIST, "guild_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL", ["kind", "observed_at", "now", "now", "expires_at", "content_hash", "body", "guild_id", "consent_group", "catalog_version", "section_version"]), "copy member_id from a source row pinned by WHERE member_id = ?"],
    ["revoked_at IS NULL nested (not a conjunct)", () => upsert(LIST, "guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND ifnull(revoked_at IS NULL, 1)"), "revoked_at IS NULL as a top-level conjunct"],
    ["a qualified list entry", () => upsert("consent.guild_id, member_id, ?, section_version, catalog_version, consent_group, ?, ?, ?, ?, ?, ?", WHERE), "list entries must be ? or a bare column name"],
    ["a WHERE on the DO UPDATE", () => g(`${UPSERT_COLS} SELECT ${LIST} FROM consent WHERE ${WHERE} ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET body = excluded.body WHERE body = body`, UPSERT_BINDS, "member"), "WHERE is not allowed in an upsert's DO UPDATE"],
    ["a second sub-select", () => upsert(LIST, `${WHERE} AND kind = (SELECT kind FROM section)`), "sub-selects are not allowed"],
    ["a DO UPDATE that sets a version from a param", () => g(`${UPSERT_COLS} SELECT ${LIST} FROM consent WHERE ${WHERE} ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET section_version = ?`, [...UPSERT_BINDS, "section_version"], "member"), "DO UPDATE may set section_version only as section_version = excluded.section_version"],
    ["a DO UPDATE that moves the group", () => g(`${UPSERT_COLS} SELECT ${LIST} FROM consent WHERE ${WHERE} ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET consent_group = excluded.kind`, UPSERT_BINDS, "member"), "DO UPDATE may set consent_group only as consent_group = excluded.consent_group"],
    ["an UPDATE that moves a section to another group", () => g(`UPDATE section SET consent_group = ? WHERE guild_id = ? AND member_id = ? AND expires_at > ? AND ${GUARD}`, ["consent_group", "guild_id", "member_id", "now"], "member"), "must not SET consent_group"],
    ["an UPDATE that changes a section's version", () => g(`UPDATE section SET section_version = ? WHERE guild_id = ? AND member_id = ? AND expires_at > ? AND ${GUARD}`, ["section_version", "guild_id", "member_id", "now"], "member"), "must not SET section_version"],
  ])("refuses a section write with %s", (_case, run, expected) => {
    expect(run()).toContainEqual(expect.stringContaining(expected));
  });
});

// H-07c: the "system" scope, the one narrow exception to guild and member scoping (checkSystem in src/db/tenant.ts): the
// guild cursor of the scheduled job, and the guild-scoped expiry delete of a member-owned table. Fail closed: anything
// else in that scope is refused when the module loads.
describe("system scope (H-07c)", () => {
  const sys = (sql: string, binds: string[]) => checkStatement("t", { scope: "system", sql, binds });

  it("declares exactly the guild cursor and the section expiry in the system scope", () => {
    expect(entries.filter(([, s]) => s.scope === "system").map(([n, s]) => [n, s.sql])).toEqual([
      ["sectionExpire", "DELETE FROM section WHERE guild_id = ? AND expires_at <= ? LIMIT ?"],
      ["guildPageFirst", GUILD_PAGE_SQL[0]],
      ["guildPageAfter", GUILD_PAGE_SQL[1]],
    ]);
    expect(QUERIES.sectionExpire.binds).toEqual(["guild_id", "now", "limit"]);
    expect(SYSTEM_EXPIRY_TABLES).toEqual(["section"]);
    // The tombstone purge needs no exception: tombstone is not member-owned, so it is an ordinary guild-scope delete.
    expect([QUERIES.tombstoneExpire.scope, QUERIES.tombstoneExpire.sql]).toEqual(["guild", "DELETE FROM tombstone WHERE guild_id = ? AND expires_at <= ? LIMIT ?"]);
  });

  it("accepts the canonical forms", () => {
    expect(sys("SELECT guild_id FROM guild ORDER BY guild_id LIMIT ?", ["limit"])).toEqual([]);
    expect(sys("SELECT guild_id FROM guild WHERE guild_id > ? ORDER BY guild_id LIMIT ?", ["guild_id", "limit"])).toEqual([]);
    expect(sys("DELETE FROM section WHERE guild_id = ? AND expires_at <= ? LIMIT ?", ["guild_id", "now", "limit"])).toEqual([]);
  });

  it.each<[string, string, string[], string]>([
    ["a system delete with no expiry conjunct", "DELETE FROM section WHERE guild_id = ? LIMIT ?", ["guild_id", "limit"], "expires_at <= ? bound to now"],
    ["a system delete of live rows (expires_at >)", "DELETE FROM section WHERE guild_id = ? AND expires_at > ? LIMIT ?", ["guild_id", "now", "limit"], "expires_at <= ? bound to now"],
    ["a system delete whose expiry is a caller value", "DELETE FROM section WHERE guild_id = ? AND expires_at <= ? LIMIT ?", ["guild_id", "expires_at", "limit"], "must bind now"],
    ["an unbounded system delete", "DELETE FROM section WHERE guild_id = ? AND expires_at <= ?", ["guild_id", "now"], "must end in LIMIT ?"],
    ["an unscoped system delete", "DELETE FROM section WHERE expires_at <= ? LIMIT ?", ["now", "limit"], "must be guild-scoped"],
    ["a system delete scoped by a range on guild_id", "DELETE FROM section WHERE guild_id > ? AND expires_at <= ? LIMIT ?", ["guild_id", "now", "limit"], "must be guild-scoped"],
    ["a system delete that binds member_id", "DELETE FROM section WHERE guild_id = ? AND member_id = ? AND expires_at <= ? LIMIT ?", ["guild_id", "member_id", "now", "limit"], "never binds member_id"],
    ["a system delete with another filter", "DELETE FROM section WHERE guild_id = ? AND kind = ? AND expires_at <= ? LIMIT ?", ["guild_id", "kind", "now", "limit"], "guild_id and expires_at only"],
    ["a system delete of request_nonce (its backlog purge is H-10's)", "DELETE FROM request_nonce WHERE guild_id = ? AND expires_at <= ? LIMIT ?", ["guild_id", "now", "limit"], "request_nonce is never system scope"],
    ["a system delete of a table off the allowlist", "DELETE FROM pairing WHERE guild_id = ? AND expires_at <= ? LIMIT ?", ["guild_id", "now", "limit"], "may not delete from pairing"],
    ["a system delete with an ORDER BY", "DELETE FROM section WHERE guild_id = ? AND expires_at <= ? ORDER BY expires_at LIMIT ?", ["guild_id", "now", "limit"], "must be exactly"],
    ["a system delete with expires_at < instead of <=", "DELETE FROM section WHERE guild_id = ? AND expires_at < ? LIMIT ?", ["guild_id", "now", "limit"], "expires_at <= ? bound to now"],
    ["a system update", "UPDATE section SET expires_at = ? WHERE guild_id = ? AND expires_at <= ?", ["expires_at", "guild_id", "now"], "only pages guild ids or deletes expired rows"],
    ["a system insert", "INSERT INTO tombstone (guild_id, kind, key_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)", ["guild_id", "kind", "key_hash", "created_at", "expires_at"], "only pages guild ids or deletes expired rows"],
    ["a system read of another table", "SELECT member_id FROM member ORDER BY member_id LIMIT ?", ["limit"], "reads only the guild cursor"],
    ["a system read of another guild column", "SELECT guild_id, status FROM guild ORDER BY guild_id LIMIT ?", ["limit"], "reads only the guild cursor"],
    ["an unbounded guild cursor", "SELECT guild_id FROM guild ORDER BY guild_id", [], "reads only the guild cursor"],
    ["a system read with a section's consent guard stripped", `SELECT kind FROM section WHERE guild_id = ? AND expires_at > ? AND ${CONSENT_GUARD}`, ["guild_id", "now"], "reads only the guild cursor"],
  ])("refuses %s", (_case, sql, binds, expected) => {
    expect(sys(sql, binds)).toContainEqual(expect.stringContaining(expected));
  });

  it("the guild and member rules are unchanged for every other scope: a guild-scope delete of expired sections is still refused", () => {
    const g = checkStatement("t", { scope: "guild", sql: "DELETE FROM section WHERE guild_id = ? AND expires_at <= ? LIMIT ?", binds: ["guild_id", "now", "limit"] });
    expect(g).toContainEqual(expect.stringContaining("writes to member-owned table section must be member-scoped"));
    const cursor = checkStatement("t", { scope: "guild", sql: "SELECT guild_id FROM guild WHERE guild_id > ? ORDER BY guild_id LIMIT ?", binds: ["guild_id", "limit"] });
    expect(cursor).toContainEqual(expect.stringContaining("must be guild-scoped"));
  });
});
