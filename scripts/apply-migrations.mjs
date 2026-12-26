#!/usr/bin/env node
// D1 migrations (H-03). Applies migrations/members and migrations/forget-log, in order, to local D1s run by
// miniflare (in memory, loopback only, no Cloudflare account). Tests and check-forget-manifest use the same
// functions. Real databases are the owner's: `wrangler d1 migrations apply` per the H-10 runbook.
//   node scripts/apply-migrations.mjs [--members DIR] [--forget-log DIR]
// Applies both sets to fresh local D1s and lists the tables. Exits 1 on any bad file or failed statement.
// Migration files: NNNN_name.sql, numbered from 0001 with no gaps, forward-only (no DROP, no transaction
// control, no PRAGMA or ATTACH). Applied names are recorded in d1_migrations, as wrangler does.
// No unscoped DML (H-04d fixup 1; MODULE rule 10): a migration runs outside the tenant layer, so its only DML is
// `INSERT OR IGNORE INTO` a hub config table (HUB_CONFIG_TABLES) with VALUES, and (H-04d fixup 2) the guard switch
// of ADR 0001's trigger-replacement procedure, `UPDATE guard_policy SET state = '<enabled|disabled>' WHERE …`
// (MIGRATION_UPDATE_TABLES: guard_policy only). Trigger bodies are not checked here: they run per row, later, and
// are pinned by their own schema tests.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { HUB_CONFIG_TABLES } from "../src/db/columns.ts";

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const MIGRATION_DIRS = { members: join(ROOT, "migrations/members"), forget_log: join(ROOT, "migrations/forget-log") };

const FILE_RE = /^(\d{4})_[a-z0-9_]+\.sql$/;
const BANNED = ["DROP", "BEGIN TRANSACTION", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "PRAGMA", "ATTACH", "DETACH", "VACUUM"];
/** Statements that start with these words change rows (WITH can lead to any of them). */
const DML_HEADS = new Set(["INSERT", "REPLACE", "UPDATE", "DELETE", "WITH"]);
/** Words that may not appear in a config-table insert: no copying from tables, no upsert, no CTE, no RETURNING. */
const CONFIG_INSERT_BANNED = new Set(["SELECT", "UPDATE", "DELETE", "REPLACE", "WITH", "ON", "RETURNING", "FROM"]);

/**
 * The only table a migration may UPDATE (H-04d fixup 2): guard_policy, for step 3 of ADR 0001's trigger-replacement
 * procedure (switch a policy version off once its successor is enabled). A hub config table holds no guild, member
 * or device data, so an UPDATE of it needs no guild scope; guard_policy's own triggers (member migration 0003) keep
 * a family from losing its last enabled version and forbid renames and renumbering.
 */
export const MIGRATION_UPDATE_TABLES = /** @type {const} */ (["guard_policy"]);
/** Words that may not appear in the allowed UPDATE: no copying from tables, no CTE, no RETURNING, no other DML. */
const POLICY_UPDATE_BANNED = new Set(["SELECT", "FROM", "WITH", "RETURNING", "INSERT", "REPLACE", "DELETE", "ORDER", "LIMIT", "INDEXED"]);

/** Pure: an identifier token's name, unquoted ("x", `x`, [x] → x). @param {string} t */
const unquote = (t) => (/^["`[]/.test(t) ? t.slice(1, -1) : t);

/**
 * Pure: true for `UPDATE <a MIGRATION_UPDATE_TABLES table> SET state = '<enabled|disabled>' WHERE …`: an unqualified,
 * unaliased table name (no `main.`, no alias, no `UPDATE OR …`, no INDEXED BY), state as the only column set, a
 * WHERE, and none of POLICY_UPDATE_BANNED (so no sub-select, FROM, CTE or RETURNING). @param {string[]} tokens
 */
function isPolicyUpdate(tokens) {
  const [update, table, set, column, eq, value, where] = tokens;
  const words = tokens.slice(1).filter((t) => /^[A-Za-z_]/.test(t)).map((t) => t.toUpperCase());
  return update?.toUpperCase() === "UPDATE" && /** @type {readonly string[]} */ (MIGRATION_UPDATE_TABLES).includes(unquote(table ?? ""))
    && set?.toUpperCase() === "SET" && unquote(column ?? "").toLowerCase() === "state" && eq === "=" && (value === "'enabled'" || value === "'disabled'")
    && where?.toUpperCase() === "WHERE" && tokens.length > 7 && !words.some((w) => POLICY_UPDATE_BANNED.has(w));
}

/**
 * Pure: the DML finding for one top-level statement, or undefined. The only DML allowed is
 * `INSERT OR IGNORE INTO <a HUB_CONFIG_TABLES table> (...) VALUES (...)` and the guard switch
 * `UPDATE guard_policy SET state = '<enabled|disabled>' WHERE …` (isPolicyUpdate).
 * @param {string} stmt @returns {string | undefined}
 */
export function dmlFinding(stmt) {
  const tokens = tokenize(stmt);
  const words = tokens.filter((t) => /^[A-Za-z_]/.test(t)).map((t) => t.toUpperCase());
  if (!DML_HEADS.has(words[0] ?? "")) return undefined;
  const [insert, or, ignore, into, table] = tokens;
  const ok = insert?.toUpperCase() === "INSERT" && or?.toUpperCase() === "OR" && ignore?.toUpperCase() === "IGNORE" && into?.toUpperCase() === "INTO"
    && /** @type {readonly string[]} */ (HUB_CONFIG_TABLES).includes(unquote(table ?? "")) && tokens[5] !== "."
    && words.includes("VALUES") && !words.some((w) => CONFIG_INSERT_BANNED.has(w));
  if (ok || isPolicyUpdate(tokens)) return undefined;
  const head = tokens.slice(0, 4).join(" ");
  return `DML other than INSERT OR IGNORE INTO a hub config table (${HUB_CONFIG_TABLES.join(", ")}) with VALUES, or UPDATE ${MIGRATION_UPDATE_TABLES.join(", ")} SET state = … WHERE …, is not allowed: a migration is not guild-scoped (${head} ...)`;
}

/** Tables that are D1 or SQLite machinery, not schema: excluded from every schema check. */
export const INFRA_TABLE = /^(sqlite_|_cf_)|^d1_migrations$/;

/**
 * @typedef {{ prepare(sql: string): any, batch(stmts: any[]): Promise<any[]> }} D1Like
 * @typedef {{ name: string, path: string, sql: string }} Migration
 * @typedef {{ name: string, type: string, notnull: boolean, pk: number, def: string }} ColumnInfo
 * @typedef {{ name: string, unique: boolean, origin: string, partial: boolean, columns: string[] }} IndexInfo
 * @typedef {{ name: string, sql: string, strict: boolean, columns: ColumnInfo[], indexes: IndexInfo[], checks: string[] }} TableInfo
 * @typedef {{ tables: TableInfo[], triggers: { name: string, table: string, sql: string }[] }} SchemaInfo
 */

/**
 * Pure: lex SQL text into tokens with their offsets: words, numbers, operators, punctuation and literals
 * (strings keep their quotes). Comments are skipped. @param {string} sql
 * @returns {{ text: string, start: number, end: number }[]}
 */
export function lex(sql) {
  /** @type {{ text: string, start: number, end: number }[]} */
  const out = [];
  const push = (/** @type {number} */ start, /** @type {number} */ end) => void out.push({ text: sql.slice(start, end), start, end });
  let i = 0;
  while (i < sql.length) {
    const c = sql[i] ?? "";
    if (/\s/.test(c)) { i++; continue; }
    if (sql.startsWith("--", i)) { const nl = sql.indexOf("\n", i); i = nl < 0 ? sql.length : nl + 1; continue; }
    if (sql.startsWith("/*", i)) {
      const end = sql.indexOf("*/", i + 2);
      if (end < 0) throw new Error("unterminated /* comment");
      i = end + 2;
      continue;
    }
    // Blob literal x'..' is one token.
    const q = /^[xX]'/.test(sql.slice(i, i + 2)) ? i + 1 : i;
    const qc = sql[q] ?? "";
    if (qc === "'" || qc === '"' || qc === "`" || qc === "[") {
      const close = qc === "[" ? "]" : qc;
      let j = q + 1;
      for (;;) {
        if (j >= sql.length) throw new Error(`unterminated ${qc} literal`);
        if (sql[j] === close) { if (close !== "]" && sql[j + 1] === close) { j += 2; continue; } break; }
        j++;
      }
      push(i, j + 1);
      i = j + 1;
      continue;
    }
    const m = /^(?:[A-Za-z_][A-Za-z0-9_$]*|\d+(?:\.\d+)?|<=|>=|<>|!=|==|\|\||<<|>>)/.exec(sql.slice(i, i + 256));
    const len = m ? m[0].length : 1;
    push(i, i + len);
    i += len;
  }
  return out;
}

/** Pure: token texts of `sql` (see lex). @param {string} sql @returns {string[]} */
export const tokenize = (sql) => lex(sql).map((t) => t.text);

/**
 * Pure: split a migration into statements on top-level semicolons, keeping CREATE TRIGGER … BEGIN … END
 * and CASE … END bodies whole. Each statement is the original text, without the semicolon.
 * @param {string} sql @returns {string[]}
 */
export function splitSql(sql) {
  /** @type {string[]} */
  const out = [];
  /** @type {{ text: string, start: number, end: number }[]} */
  let cur = [];
  let depth = 0;
  const flush = () => {
    const first = cur[0];
    const last = cur.at(-1);
    if (first && last) out.push(sql.slice(first.start, last.end));
    cur = [];
  };
  for (const t of lex(sql)) {
    if (t.text === ";" && depth === 0) { flush(); continue; }
    cur.push(t);
    const u = t.text.toUpperCase();
    const head = cur.slice(0, 3).map((x) => x.text.toUpperCase());
    const isTrigger = head[0] === "CREATE" && (head[1] === "TRIGGER" || ((head[1] === "TEMP" || head[1] === "TEMPORARY") && head[2] === "TRIGGER"));
    if (u === "CASE" || (u === "BEGIN" && isTrigger)) depth++;
    else if (u === "END" && depth > 0) depth--;
  }
  if (depth !== 0) throw new Error("unbalanced BEGIN/CASE … END");
  flush();
  return out;
}

/** Normalised, single-spaced text of some tokens (for checks only). @param {string[]} tokens */
const join_ = (tokens) => tokens.join(" ").replace(/\( /g, "(").replace(/ ([,)])/g, "$1");

/**
 * Pure: findings for one migration file (name and text). Empty means it may be applied.
 * @param {string} name @param {string} sql @returns {string[]}
 */
export function lintMigration(name, sql) {
  const out = [];
  if (!FILE_RE.test(name)) out.push(`${name}: name must be NNNN_lowercase_name.sql`);
  let statements;
  try {
    statements = splitSql(sql);
  } catch (e) {
    return [...out, `${name}: ${e instanceof Error ? e.message : "unparseable"}`];
  }
  if (!statements.length) out.push(`${name}: no statements`);
  const words = tokenize(sql).filter((t) => /^[A-Za-z_]/.test(t)).map((t) => t.toUpperCase()).join(" ");
  for (const b of BANNED) {
    if (new RegExp(`(^| )${b}( |$)`).test(words)) out.push(`${name}: ${b} is not allowed (migrations are forward-only)`);
  }
  statements.forEach((stmt, i) => {
    const f = dmlFinding(stmt);
    if (f) out.push(`${name}: statement ${i + 1}: ${f}`);
  });
  return out;
}

/**
 * Read and check a migrations directory. Throws (fail closed) on any stray file, bad name, gap or lint
 * finding. @param {string} dir @returns {Migration[]}
 */
export function listMigrations(dir) {
  const names = readdirSync(dir).sort();
  /** @type {string[]} */
  const problems = [];
  const files = names.filter((n) => n !== ".gitkeep");
  files.forEach((name, i) => {
    const m = FILE_RE.exec(name);
    if (!m) return void problems.push(`${name}: not a migration (NNNN_name.sql)`);
    if (Number(m[1]) !== i + 1) problems.push(`${name}: expected number ${String(i + 1).padStart(4, "0")} (no gaps or repeats)`);
  });
  const migrations = files.map((name) => ({ name, path: join(dir, name), sql: readFileSync(join(dir, name), "utf8") }));
  for (const m of migrations) problems.push(...lintMigration(m.name, m.sql));
  if (!migrations.length) problems.push(`${dir}: no migrations`);
  if (problems.length) throw new Error(problems.join("\n"));
  return migrations;
}

/**
 * Apply pending migrations in order, each in one batch (atomic in D1) with its d1_migrations row.
 * @param {D1Like} db @param {string} dir @returns {Promise<string[]>} names applied now
 */
export async function applyMigrations(db, dir) {
  const migrations = listMigrations(dir);
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)"),
  ]);
  const done = new Set((await db.prepare("SELECT name FROM d1_migrations").all()).results.map((/** @type {any} */ r) => r.name));
  const applied = [];
  for (const m of migrations) {
    if (done.has(m.name)) continue;
    const stmts = splitSql(m.sql).map((s) => db.prepare(s));
    stmts.push(db.prepare("INSERT INTO d1_migrations (name) VALUES (?)").bind(m.name));
    await db.batch(stmts);
    applied.push(m.name);
  }
  return applied;
}

/**
 * Pure: split a CREATE TABLE statement into its top-level definitions (columns and table constraints).
 * @param {string} createSql @returns {string[]}
 */
export function tableDefinitions(createSql) {
  const tokens = tokenize(createSql);
  const start = tokens.indexOf("(");
  /** @type {string[][]} */
  const defs = [[]];
  let depth = 0;
  for (const t of tokens.slice(start + 1)) {
    if (t === "(") depth++;
    if (t === ")") { if (depth === 0) break; depth--; }
    if (t === "," && depth === 0) { defs.push([]); continue; }
    defs.at(-1)?.push(t);
  }
  return defs.map(join_);
}

/**
 * Read the schema of a D1: tables (STRICT flag, columns with their definition text, indexes, table-level
 * CHECKs) and triggers. D1/SQLite machinery tables are left out. @param {D1Like} db @returns {Promise<SchemaInfo>}
 */
export async function introspect(db) {
  const all = async (/** @type {string} */ sql) => /** @type {any[]} */ ((await db.prepare(sql).all()).results);
  const master = await all("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name");
  const strict = new Map((await all("PRAGMA table_list")).map((t) => [t.name, t.strict === 1]));
  /** @type {TableInfo[]} */
  const tables = [];
  for (const t of master.filter((r) => r.type === "table" && !INFRA_TABLE.test(r.name))) {
    const defs = tableDefinitions(t.sql);
    const defOf = (/** @type {string} */ col) => defs.find((d) => d.split(" ")[0] === col) ?? "";
    const columns = (await all(`PRAGMA table_info(${t.name})`)).map((c) => ({
      name: c.name, type: c.type, notnull: c.notnull === 1, pk: c.pk, def: defOf(c.name),
    }));
    const indexes = [];
    for (const ix of await all(`PRAGMA index_list(${t.name})`)) {
      const cols = (await all(`PRAGMA index_info(${ix.name})`)).sort((a, b) => a.seqno - b.seqno).map((c) => c.name);
      indexes.push({ name: ix.name, unique: ix.unique === 1, origin: ix.origin, partial: ix.partial === 1, columns: cols });
    }
    // A rowid alias (INTEGER PRIMARY KEY) has no index row; report it as the pk index it is.
    const rowidPk = columns.filter((c) => c.pk > 0);
    if (rowidPk.length === 1 && rowidPk[0]?.type === "INTEGER" && !indexes.some((i) => i.origin === "pk")) {
      indexes.push({ name: `${t.name}(rowid)`, unique: true, origin: "pk", partial: false, columns: [rowidPk[0].name] });
    }
    const checks = defs.filter((d) => /^CHECK\b/i.test(d));
    tables.push({ name: t.name, sql: t.sql, strict: strict.get(t.name) === true, columns, indexes, checks });
  }
  const triggers = master.filter((r) => r.type === "trigger").map((r) => ({ name: r.name, table: r.tbl_name, sql: r.sql }));
  return { tables, triggers };
}

/**
 * Two fresh, in-memory local D1s (`members`, `forget_log`) in one miniflare instance. Nothing persists;
 * workerd listens on loopback only. Call dispose() when done.
 */
export async function openLocalD1s() {
  const { Miniflare } = await import("miniflare");
  const mf = new Miniflare({
    modules: true,
    script: "export default { fetch() { return new Response(null, { status: 404 }); } };",
    d1Databases: { members: "local-members", forget_log: "local-forget-log" },
  });
  /** @type {D1Like} */
  const members = /** @type {any} */ (await mf.getD1Database("members"));
  /** @type {D1Like} */
  const forget_log = /** @type {any} */ (await mf.getD1Database("forget_log"));
  return { members, forget_log, dispose: () => mf.dispose() };
}

/** @param {string[]} argv @param {string} flag @param {string} fallback */
export function argValue(argv, flag, fallback) {
  const i = argv.indexOf(flag);
  if (i < 0) return fallback;
  const v = argv[i + 1];
  if (!v || v.startsWith("--")) throw new Error(`${flag} needs a value`);
  return v;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  /** @type {Awaited<ReturnType<typeof openLocalD1s>> | undefined} */
  let d1;
  try {
    const argv = process.argv.slice(2);
    const dirs = { members: argValue(argv, "--members", MIGRATION_DIRS.members), forget_log: argValue(argv, "--forget-log", MIGRATION_DIRS.forget_log) };
    d1 = await openLocalD1s();
    for (const key of /** @type {const} */ (["members", "forget_log"])) {
      const applied = await applyMigrations(d1[key], dirs[key]);
      const { tables } = await introspect(d1[key]);
      console.log(`apply-migrations: ${key}: applied ${applied.join(", ")}; tables ${tables.map((t) => t.name).join(", ")}`);
    }
  } catch (e) {
    console.error(`apply-migrations: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exitCode = 1;
  } finally {
    await d1?.dispose();
  }
}
