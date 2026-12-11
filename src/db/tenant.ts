// Tenant-scoped query layer (H-03): the only code that prepares member-D1 statements. "Tenant" means guild
// scoping plus member isolation (MODULE rule 10). Callers name a statement from src/db/queries.ts and pass
// a TenantContext; guild_id and member_id are bound from the context only, never from params. Every other
// bound value is checked against src/db/columns.ts; *_enc and *_hmac take bytes only. `now` binds come from
// the injected clock (src/time.ts), checked for plausibility, never from params. Errors name the statement
// and bind, never a value. src/forget/log.ts is the only other writer (forget_log D1, append-only).
// H-07c adds the "system" scope (checkSystem below): the guild cursor (Tenant.guildPage) and the guild-scoped expiry
// delete of a member-owned table (SYSTEM_EXPIRY_TABLES), for the scheduled purge and replay. Nothing else may use it.
import { isPlausibleNow, type Clock } from "../time.ts";
import { canonicalKey } from "../verify/names.ts";
import { COLUMNS, HUB_CONFIG_TABLES, MAX_SECTION_BYTES, type ColumnSpec, type MemberTable } from "./columns.ts";
import type { D1Database, D1PreparedStatement, D1Value } from "./d1.ts";
import { CONSENT_GUARD, QUERIES, type QueryName, type Statement } from "./queries.ts";

export interface TenantContext {
  readonly guildId: string;
  readonly memberId?: string;
}

export class TenantError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "TenantError";
    this.code = code;
  }
}

/** Binds the tenant layer fills itself: ids from the TenantContext, `now` from the injected clock. */
const CTX_BINDS = ["guild_id", "member_id", "now"] as const;
type CtxBind = (typeof CTX_BINDS)[number];
type BindOf<N extends QueryName> = (typeof QUERIES)[N]["binds"][number];
/** Params for statement N: every bind except guild_id, member_id and now, which the tenant layer fills. */
export type ParamsOf<N extends QueryName> = { readonly [K in Exclude<BindOf<N>, CtxBind>]: D1Value };
export type Call = { [N in QueryName]: readonly [N, ParamsOf<N>] }[QueryName];
/**
 * A batch call run as another member of the batch's guild (H-04b): a signed write's guard row is inserted, and
 * its expired rows trimmed, as the signer, while the rest of the batch may act on another member (approve).
 * The guild always comes from the batch's context; only member_id differs, and it is checked like any context.
 */
export interface MemberCall {
  readonly memberId: string;
  readonly call: Call;
}

export type RowValue = string | number | null | Uint8Array;
export type Row = Record<string, RowValue>;
export interface QueryResult {
  readonly rows: Row[];
  readonly rowsRead: number;
  readonly rowsWritten: number;
  readonly changes: number;
}

export const ID_RE = /^[0-9a-f]{32}$/;
/** H-02's catalog key shape (scripts/gen-schema.mjs KIND_RE). */
export const CATALOG_KEY_RE = /^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$/;
export const MAX_LIMIT = 1000;

// ---- statement checking (pure) ----

type Region = "values" | "set" | "where" | "limit" | "other";
interface BindSite {
  readonly name: string;
  /** The table whose column `name` is: the statement's table, or the INSERT … SELECT source in its WHERE. */
  readonly table: string;
  readonly region: Region;
  readonly op: string;
  /** "col = ?" is a top-level AND conjunct of the WHERE clause (so it really restricts the rows). */
  readonly conjunct: boolean;
}
export interface StatementShape {
  readonly verb: "SELECT" | "INSERT" | "UPDATE" | "DELETE";
  readonly table: string;
  readonly sites: readonly BindSite[];
  readonly insertColumns: readonly string[];
  readonly setColumns: readonly string[];
  /** INSERT … SELECT: the one table the inserted row is read from (else undefined). */
  readonly source: string | undefined;
  /** INSERT … SELECT: insert columns copied from the same-named source column. */
  readonly copied: readonly string[];
  /** Columns with a top-level WHERE conjunct "col IS NULL". */
  readonly nullConjuncts: readonly string[];
  /** The statement ends its WHERE with AND CONSENT_GUARD (stripped before parsing). */
  readonly guarded: boolean;
  /** Columns stepped by a counter assignment `SET c = c + 1` or `c = c - 1` (H-04d; see counterSteps). */
  readonly steps: readonly string[];
}

const TOKEN_RE = /[A-Za-z_][A-Za-z0-9_]*|\d+|<=|>=|<>|!=|==|[(),.=<>?]|\S/g;
const OPS = new Set(["=", "==", "<>", "!=", "<", "<=", ">", ">="]);
const RANGE_OPS = new Set(["<", "<=", ">", ">="]);
// BETWEEN … AND … would swallow the AND that makes the next term a conjunct.
const BANNED_WORDS = ["OR", "NOT", "CASE", "BETWEEN", "JOIN", "UNION", "INTERSECT", "EXCEPT", "WITH", "PRAGMA", "ATTACH", "DETACH", "DROP", "ALTER", "CREATE", "REPLACE", "VACUUM", "EXISTS", "RETURNING"];
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_CHAR = /^[A-Za-z0-9_(),.=<>?]$|^(<=|>=|<>|!=|==)$|^[A-Za-z_][A-Za-z0-9_]*$|^\d+$/;
const GUARD_JOIN = " AND ";

/** Region and paren depth after walking `tokens` (the same rules as the main parse). */
function regionAt(tokens: readonly string[]): { region: Region; depth: number } {
  let region: Region = "other";
  let depth = 0;
  for (const t of tokens) {
    const u = t.toUpperCase();
    if (u === "SET") region = "set";
    else if (u === "WHERE") region = "where";
    else if (u === "LIMIT") region = "limit";
    else if (u === "ORDER" || u === "GROUP" || u === "HAVING") region = "other";
    if (u === "(") depth++;
    else if (u === ")") depth--;
  }
  return { region, depth };
}

/**
 * Pure: the indices of the `+` and `-` tokens the dialect allows (H-04d, the attempt counters). The only arithmetic
 * is a counter step: a whole top-level SET assignment `c = c + 1` or `c = c - 1` (SET or ON CONFLICT ... DO UPDATE
 * SET), the same column on both sides and the literal 1. checkStatement then requires c to be a "count" column.
 */
function counterSteps(tokens: readonly string[]): Set<number> {
  const ok = new Set<number>();
  tokens.forEach((t, i) => {
    if (t !== "+" && t !== "-") return;
    const col = tokens[i - 1] ?? "";
    const before = (tokens[i - 4] ?? "").toUpperCase();
    const after = (tokens[i + 2] ?? "").toUpperCase();
    const at = regionAt(tokens.slice(0, i));
    const whole = (before === "SET" || before === ",") && (after === "" || after === "," || after === "WHERE");
    if (IDENT.test(col) && tokens[i - 2] === "=" && tokens[i - 3] === col && tokens[i + 1] === "1" && whole && at.region === "set" && at.depth === 0) ok.add(i);
  });
  return ok;
}

/**
 * Pure: parse one statement of the queries.ts dialect. Returns the shape, or findings when the SQL falls
 * outside the dialect.
 */
export function describeStatement(rawSql: string): StatementShape | string[] {
  const out: string[] = [];
  // The consent guard is fixed, bind-free text: strip it, then parse the rest. It must be the last top-level
  // WHERE conjunct, followed by nothing or LIMIT ?.
  let sql = rawSql;
  let guarded = false;
  const gi = rawSql.indexOf(CONSENT_GUARD);
  if (gi >= 0) {
    const head = rawSql.slice(0, gi);
    const tail = rawSql.slice(gi + CONSENT_GUARD.length);
    const before = head.slice(0, -GUARD_JOIN.length);
    const at = regionAt(before.match(TOKEN_RE) ?? []);
    if (tail.includes(CONSENT_GUARD)) out.push("CONSENT_GUARD may appear once");
    else if (!head.endsWith(GUARD_JOIN) || at.region !== "where" || at.depth !== 0 || !/^(| LIMIT \?)$/.test(tail)) {
      out.push("CONSENT_GUARD must be the last top-level WHERE conjunct (… AND CONSENT_GUARD, then nothing or LIMIT ?)");
    } else {
      sql = before + tail;
      guarded = true;
    }
  }
  if (sql.includes("--") || sql.includes("/*")) out.push("comments are not allowed");
  const tokens = sql.match(TOKEN_RE) ?? [];
  const stepAt = counterSteps(tokens);
  for (const [i, t] of tokens.entries()) {
    if (!SAFE_CHAR.test(t) && !stepAt.has(i)) out.push(`character ${JSON.stringify(t)} is not allowed (no ;, quotes, comments, *, or named/numbered params)`);
  }
  const U = tokens.map((t) => t.toUpperCase());
  for (const w of BANNED_WORDS) if (U.includes(w)) out.push(`${w} is not allowed`);
  U.forEach((t, i) => {
    if (t === "?" && /^\d/.test(tokens[i + 1] ?? "")) out.push("numbered params are not allowed");
  });
  const verb = U[0];
  if (verb !== "SELECT" && verb !== "INSERT" && verb !== "UPDATE" && verb !== "DELETE") return [...out, "statement must be SELECT, INSERT, UPDATE or DELETE"];

  let table: string;
  let bodyStart: number;
  let source: string | undefined;
  let allowedSelects = verb === "SELECT" ? 1 : 0;
  const insertColumns: string[] = [];
  const copied: string[] = [];
  const sites: BindSite[] = [];
  if (verb === "SELECT") {
    const from = U.indexOf("FROM");
    table = tokens[from + 1] ?? "";
    const after = U[from + 2];
    if (from < 0 || (after !== undefined && !["WHERE", "ORDER", "LIMIT"].includes(after))) out.push("SELECT must read exactly one table");
    bodyStart = from + 2;
  } else if (verb === "INSERT") {
    const form = "INSERT must be INSERT INTO t (columns) VALUES (…) or INSERT INTO t (columns) SELECT … FROM s WHERE …";
    if (U[1] !== "INTO" || tokens[3] !== "(") return [...out, form];
    table = tokens[2] ?? "";
    let i = 4;
    for (; i < tokens.length && tokens[i] !== ")"; i++) if (tokens[i] !== ",") insertColumns.push(tokens[i] ?? "");
    if (U[i + 1] === "VALUES" && tokens[i + 2] === "(") {
      const values: string[] = [];
      let j = i + 3;
      for (; j < tokens.length && tokens[j] !== ")"; j++) if (tokens[j] !== ",") values.push(U[j] ?? "");
      if (values.length !== insertColumns.length) out.push("VALUES must have one entry per column");
      values.forEach((v, k) => {
        if (v === "?") sites.push({ name: insertColumns[k] ?? "", table, region: "values", op: "=", conjunct: false });
        else if (v !== "NULL") out.push("VALUES entries must be ? or NULL");
      });
      bodyStart = j + 1;
      const rest = U.slice(bodyStart);
      if (rest.length && !(rest[0] === "ON" && rest[1] === "CONFLICT")) out.push("INSERT may only be followed by ON CONFLICT … DO UPDATE SET");
      if (rest.includes("WHERE")) out.push("WHERE is not allowed in an upsert");
    } else if (U[i + 1] === "SELECT") {
      // INSERT … SELECT <list> FROM <source> WHERE …: each list entry is ? (named by its insert column) or the
      // same-named column of the one source row, so a copied value is exactly what the source WHERE pinned.
      allowedSelects = 1;
      const from = U.indexOf("FROM", i + 2);
      const list = tokens.slice(i + 2, from < 0 ? tokens.length : from);
      const entries = list.filter((_, k) => k % 2 === 0);
      if (from < 0 || list.some((t, k) => (k % 2 === 1 ? t !== "," : !(t === "?" || IDENT.test(t)))) || list.length % 2 === 0) {
        out.push("INSERT … SELECT list entries must be ? or a bare column name");
      }
      if (entries.length !== insertColumns.length) out.push("INSERT … SELECT must have one list entry per column");
      entries.forEach((e, k) => {
        const col = insertColumns[k] ?? "";
        if (e === "?") sites.push({ name: col, table, region: "values", op: "=", conjunct: false });
        else if (e === col) copied.push(col);
        else out.push(`INSERT … SELECT may copy a column only into the same-named column (${col} ← ${e})`);
      });
      source = tokens[from + 1] ?? "";
      if (U[from + 2] !== "WHERE") out.push("INSERT … SELECT must read exactly one table, with a WHERE");
      bodyStart = from + 2;
      const conflict = U.findIndex((t, k) => k > bodyStart && t === "ON" && U[k + 1] === "CONFLICT");
      const rest = conflict < 0 ? [] : U.slice(conflict);
      if (rest.includes("WHERE")) out.push("WHERE is not allowed in an upsert's DO UPDATE");
    } else {
      return [...out, form];
    }
  } else if (verb === "UPDATE") {
    table = tokens[1] ?? "";
    if (U[2] !== "SET") out.push("UPDATE must be UPDATE t SET …");
    bodyStart = 2;
  } else {
    if (U[1] !== "FROM") out.push("DELETE must be DELETE FROM t WHERE …");
    table = tokens[2] ?? "";
    bodyStart = 3;
  }
  if (U.filter((t) => t === "SELECT").length !== allowedSelects) out.push("sub-selects are not allowed");
  if (!IDENT.test(table)) out.push("table name missing");
  if (source !== undefined && !IDENT.test(source)) out.push("source table name missing");
  if ((verb === "UPDATE" || verb === "DELETE") && !U.includes("WHERE")) out.push(`${verb} needs a WHERE`);

  // Regions start neutral: a "?" counts only inside VALUES, SET, WHERE or LIMIT.
  let region: Region = verb === "INSERT" ? "set" : "other";
  let depth = 0;
  const setColumns: string[] = [];
  const nullConjuncts: string[] = [];
  const ends = verb === "INSERT" ? ["AND", "ORDER", "LIMIT", "ON"] : ["AND", "ORDER", "LIMIT"];
  for (let i = bodyStart; i < tokens.length; i++) {
    const u = U[i];
    if (u === "SET") region = "set";
    else if (u === "WHERE") region = "where";
    else if (u === "LIMIT") region = "limit";
    else if (u === "ORDER" || u === "GROUP" || u === "HAVING") region = "other";
    if (u === "(") depth++;
    else if (u === ")") depth--;
    if (region === "set" && tokens[i + 1] === "=" && IDENT.test(tokens[i] ?? "") && U[i - 1] !== ".") setColumns.push(tokens[i] ?? "");
    if (region === "where" && depth === 0 && u === "IS" && U[i + 1] === "NULL" && IDENT.test(tokens[i - 1] ?? "") && (U[i - 2] === "WHERE" || U[i - 2] === "AND") && (U[i + 2] === undefined || ends.includes(U[i + 2] ?? ""))) {
      nullConjuncts.push(tokens[i - 1] ?? "");
    }
    if (tokens[i] !== "?") continue;
    const prev = tokens[i - 1] ?? "";
    const prev2 = tokens[i - 2] ?? "";
    const next = U[i + 1];
    const conjunct = region === "where" && depth === 0 && (U[i - 3] === "WHERE" || U[i - 3] === "AND") && (next === undefined || ends.includes(next));
    const siteTable = source !== undefined && region === "where" ? source : table;
    if (region === "other") out.push(`a ? at token ${i} is outside VALUES, SET, WHERE and LIMIT`);
    else if (U[i - 1] === "LIMIT") sites.push({ name: "limit", table: siteTable, region: "limit", op: "=", conjunct: false });
    else if (OPS.has(prev) && IDENT.test(prev2) && tokens[i - 3] !== ".") sites.push({ name: prev2, table: siteTable, region, op: prev, conjunct });
    else out.push(`cannot name the ? at token ${i}: write "column = ?" (or "column <op> ?", "LIMIT ?")`);
  }
  // Every placeholder must be one of the named sites (none hiding in a SELECT list or column list).
  if (tokens.filter((t) => t === "?").length !== sites.length) out.push("every ? must be a named bind in VALUES, SET, WHERE or LIMIT");
  if (out.length) return out;
  const steps = [...stepAt].map((i) => tokens[i - 1] ?? "");
  return { verb, table, sites, insertColumns, setColumns, source, copied, nullConjuncts, guarded, steps };
}

/**
 * Tables whose rows are shared member data that may exist and be seen only under an active share consent for
 * the same group and versions, and only until expiry (KITGUIDE §2; MODULE rules 7 and 12).
 */
const CONSENTED = {
  section: {
    consentTable: "consent",
    expiry: "expires_at",
    /** Copied from the consent row on write (and so equal to what the consent covers). */
    fromConsent: ["guild_id", "member_id", "consent_group", "catalog_version", "section_version"],
    revoked: "revoked_at",
  },
} as const;

type Cols = Record<string, ColumnSpec>;
const tableCols = (t: string): Cols | undefined => (COLUMNS.members as Record<string, Cols>)[t];

/**
 * H-07c system scope: the member-owned tables whose expired rows a system statement may delete without a member scope
 * (the scheduled purge: src/forget/purge.ts). Only section (RULINGS #3). request_nonce is never one: its expired
 * backlog's purge is H-10's (Kitguide Lead ruling 2026-12-04 10:33 AM CT #3), and the signer's own NONCE_TRIM_CAP trim
 * stays the only one.
 */
export const SYSTEM_EXPIRY_TABLES = ["section"] as const;
/** H-07c: the only system reads, the guild cursor (Tenant.guildPage): exactly these two texts. */
export const GUILD_PAGE_SQL = ["SELECT guild_id FROM guild ORDER BY guild_id LIMIT ?", "SELECT guild_id FROM guild WHERE guild_id > ? ORDER BY guild_id LIMIT ?"] as const;
/** Pure: the one shape of a system DELETE. */
const systemDeleteSql = (table: string) => `DELETE FROM ${table} WHERE guild_id = ? AND expires_at <= ? LIMIT ?`;

/**
 * Pure (H-07c): findings for a "system" statement. Fail closed: the scope allows exactly two shapes, and nothing else.
 *   * The guild cursor: one of GUILD_PAGE_SQL (SELECT guild_id FROM guild [WHERE guild_id > ?] ORDER BY guild_id LIMIT ?),
 *     the only statement that reads across guilds, and only guild ids.
 *   * An expiry delete: DELETE FROM t WHERE guild_id = ? AND expires_at <= ? LIMIT ?, t in SYSTEM_EXPIRY_TABLES,
 *     expires_at bound to now (the tenant clock), guild_id from the context. It is guild-scoped like every other
 *     statement; it only drops the member scope a write to a member-owned table otherwise needs. No member_id, no other
 *     filter, and always a LIMIT: never an unbounded delete, never a delete of a live row.
 */
function checkSystem(stmt: Statement, shape: StatementShape): string[] {
  const out: string[] = [];
  if (shape.verb === "SELECT") {
    if (!(GUILD_PAGE_SQL as readonly string[]).includes(stmt.sql)) out.push(`system scope reads only the guild cursor (${GUILD_PAGE_SQL.join(" | ")})`);
    return out;
  }
  if (shape.verb !== "DELETE") return ["system scope only pages guild ids or deletes expired rows (SELECT guild_id … or DELETE)"];
  if (shape.table === "request_nonce") out.push("request_nonce is never system scope (its expired backlog's purge is H-10's)");
  else if (!(SYSTEM_EXPIRY_TABLES as readonly string[]).includes(shape.table)) out.push(`system scope may not delete from ${shape.table} (SYSTEM_EXPIRY_TABLES: ${SYSTEM_EXPIRY_TABLES.join(", ")})`);
  const pinnedGuild = shape.sites.filter((s) => s.name === "guild_id" && s.region === "where" && s.conjunct && (s.op === "=" || s.op === "=="));
  if (pinnedGuild.length !== 1 || shape.sites.filter((s) => s.name === "guild_id").length !== 1) out.push("a system DELETE must be guild-scoped: WHERE guild_id = ?, bound once");
  if (shape.sites.some((s) => s.name === "member_id")) out.push("a system statement never binds member_id");
  const expiry = shape.sites.some((s, i) => s.name === "expires_at" && s.region === "where" && s.conjunct && s.op === "<=" && stmt.binds[i] === "now");
  if (!expiry) out.push("a system DELETE must have the top-level conjunct expires_at <= ? bound to now (expired rows only)");
  if (!/ LIMIT \?$/.test(stmt.sql) || stmt.binds.at(-1) !== "limit") out.push("a system DELETE must end in LIMIT ? (bounded)");
  if (shape.sites.length !== 3) out.push("a system DELETE filters on guild_id and expires_at only");
  if (!out.length && stmt.sql !== systemDeleteSql(shape.table)) out.push(`a system DELETE must be exactly: ${systemDeleteSql(shape.table)}`);
  return out;
}

/** Pure: findings for one declared statement (empty means it is well-formed and tenant-scoped). */
export function checkStatement(name: string, stmt: Statement): string[] {
  const shape = describeStatement(stmt.sql);
  if (Array.isArray(shape)) return shape.map((f) => `${name}: ${f}`);
  const out: string[] = [];
  const f = (msg: string) => void out.push(`${name}: ${msg}`);
  if ((HUB_CONFIG_TABLES as readonly string[]).includes(shape.table) || (HUB_CONFIG_TABLES as readonly string[]).includes(shape.source ?? "")) {
    return [`${name}: ${shape.table} is hub configuration, written only by migrations; no statement may name it`];
  }
  const cols = tableCols(shape.table);
  if (!cols) return [`${name}: table ${shape.table} is not a member-D1 table`];
  if (shape.source !== undefined && !tableCols(shape.source)) return [`${name}: source table ${shape.source} is not a member-D1 table`];
  const colsOf = (t: string): Cols => tableCols(t) ?? {};

  // binds name each ? by its column, except `now`, which the tenant layer binds from its clock at a time column.
  const derived = shape.sites.map((s) => s.name);
  const matches = derived.length === stmt.binds.length && derived.every((d, i) => stmt.binds[i] === d || stmt.binds[i] === "now");
  if (!matches) f(`binds [${stmt.binds.join(", ")}] do not match the SQL [${derived.join(", ")}]`);
  shape.sites.forEach((s, i) => {
    if (s.name !== "limit" && !Object.hasOwn(colsOf(s.table), s.name)) f(`column ${s.name} is not in ${s.table}`);
    const spec = colsOf(s.table)[s.name];
    const isNow = stmt.binds[i] === "now";
    if (isNow && spec?.class !== "time_ms") f(`now may only bind a time column, not ${s.name}`);
    if (s.region === "where" && RANGE_OPS.has(s.op) && spec?.class === "time_ms" && !isNow) f(`the time comparison ${s.name} ${s.op} ? must bind now (the tenant clock), never a caller value`);
  });
  for (const c of [...shape.insertColumns, ...shape.setColumns]) {
    if (!Object.hasOwn(cols, c)) f(`column ${c} is not in ${shape.table}`);
  }
  for (const c of shape.steps) if (cols[c]?.class !== "count") f(`a counter step (${c} = ${c} ± 1) is allowed only on a count column`);
  for (const c of shape.copied) if (shape.source !== undefined && !Object.hasOwn(colsOf(shape.source), c)) f(`column ${c} is not in ${shape.source}`);
  if (new Set(shape.insertColumns).size !== shape.insertColumns.length) f("an INSERT column appears twice");
  // H-07c: the system scope has its own, narrower rules (checkSystem), instead of the guild and member rules below.
  if (stmt.scope === "system") return [...out, ...checkSystem(stmt, shape).map((m) => `${name}: ${m}`)];

  const pinned = (col: string, table: string) =>
    shape.sites.some((s) => s.name === col && s.table === table && s.region === "where" && s.conjunct && (s.op === "=" || s.op === "=="));
  // INSERT … SELECT: a tenant key is bound only by copying it from a source row whose WHERE pins it.
  const boundBy = (col: string) =>
    shape.source !== undefined ? shape.copied.includes(col) && pinned(col, shape.source) : shape.insertColumns.includes(col) || pinned(col, shape.table);
  // Guild scoping: every member-D1 table carries guild_id; every statement binds it as "guild_id = ?" (or inserts it).
  if (!boundBy("guild_id")) f(`must be guild-scoped: ${shape.verb === "INSERT" ? (shape.source !== undefined ? "copy guild_id from a source row pinned by WHERE guild_id = ?" : "insert guild_id") : "WHERE guild_id = ?"}`);
  if (shape.sites.filter((s) => s.name === "guild_id").length !== 1) f("guild_id must be bound exactly once");
  // Member isolation: member_id comes from the context; only member-scope statements bind it.
  const memberOwned = Object.hasOwn(cols, "member_id");
  const bindsMember = shape.sites.some((s) => s.name === "member_id");
  if (stmt.scope === "member" && !boundBy("member_id")) f(`member scope must ${shape.verb === "INSERT" ? (shape.source !== undefined ? "copy member_id from a source row pinned by WHERE member_id = ?" : "insert member_id") : "use WHERE member_id = ?"}`);
  if (stmt.scope === "guild" && bindsMember) f("only member-scope statements may bind member_id");
  if (memberOwned && shape.verb !== "SELECT" && stmt.scope !== "member") f(`writes to member-owned table ${shape.table} must be member-scoped`);
  for (const c of shape.setColumns) if (c === "guild_id" || c === "member_id") f(`must not SET ${c}`);
  if (shape.sites.filter((s) => s.name === "member_id").length > 1) f("member_id must be bound at most once");

  // Consent and expiry (fixup 1).
  const policy = (CONSENTED as Record<string, (typeof CONSENTED)[keyof typeof CONSENTED]>)[shape.table];
  if (shape.guarded && !(policy && (shape.verb === "SELECT" || shape.verb === "UPDATE"))) f("CONSENT_GUARD belongs only on reads and refreshes of section");
  if (policy && (shape.verb === "SELECT" || shape.verb === "UPDATE")) {
    if (!shape.guarded) f(`a ${shape.verb} of ${shape.table} must end its WHERE with AND CONSENT_GUARD (an active consent for the same group and versions)`);
    const live = shape.sites.some((s, i) => s.name === policy.expiry && s.region === "where" && s.conjunct && s.op === ">" && stmt.binds[i] === "now");
    if (!live) f(`a ${shape.verb} of ${shape.table} must have the top-level conjunct ${policy.expiry} > ? bound to now`);
  }
  if (policy && shape.verb === "INSERT") {
    if (shape.source !== policy.consentTable) f(`${shape.table} is written only by INSERT … SELECT … FROM ${policy.consentTable} (an active consent row)`);
    else {
      for (const c of policy.fromConsent) {
        if (!shape.copied.includes(c)) f(`INSERT into ${shape.table} must copy ${c} from ${policy.consentTable}`);
        if (!pinned(c, policy.consentTable)) f(`INSERT into ${shape.table} must pin ${policy.consentTable}.${c} with WHERE ${c} = ?`);
      }
      if (!shape.nullConjuncts.includes(policy.revoked)) f(`INSERT into ${shape.table} must require ${policy.consentTable}.${policy.revoked} IS NULL as a top-level conjunct`);
      // On conflict, the consent-covered columns may only take the values just copied from the consent row.
      for (const c of policy.fromConsent) {
        const sets = shape.setColumns.filter((x) => x === c).length;
        if (sets > 0 && (sets !== 1 || !stmt.sql.includes(`${c} = excluded.${c}`))) f(`DO UPDATE may set ${c} only as ${c} = excluded.${c}`);
      }
    }
  }
  if (policy && shape.verb === "UPDATE") {
    for (const c of policy.fromConsent) if (shape.setColumns.includes(c)) f(`an UPDATE of ${shape.table} must not SET ${c} (it would move the row out from under its consent)`);
  }
  return out;
}

interface Compiled {
  readonly name: QueryName;
  readonly scope: Statement["scope"];
  readonly sql: string;
  readonly verb: StatementShape["verb"];
  readonly binds: readonly string[];
  readonly specs: readonly (ColumnSpec | null)[];
  readonly usesNow: boolean;
}

function compile(): ReadonlyMap<QueryName, Compiled> {
  const findings: string[] = [];
  const out = new Map<QueryName, Compiled>();
  for (const [name, stmt] of Object.entries(QUERIES) as [QueryName, Statement][]) {
    const f = checkStatement(name, stmt);
    const shape = describeStatement(stmt.sql);
    if (f.length || Array.isArray(shape)) { findings.push(...f); continue; }
    const colsOf = (t: string) => COLUMNS.members[t as MemberTable] as Record<string, ColumnSpec>;
    const specs = shape.sites.map((site) => (site.name === "limit" ? null : (colsOf(site.table)[site.name] ?? null)));
    out.set(name, { name, scope: stmt.scope, sql: stmt.sql, verb: shape.verb, binds: stmt.binds, specs, usesNow: stmt.binds.includes("now") });
  }
  // Fail closed at load: a malformed or unscoped statement never reaches the database.
  if (findings.length) throw new TenantError("bad_statement", findings.join("\n"));
  return out;
}

const COMPILED = compile();

// ---- runtime ----

const isBytes = (v: unknown): v is Uint8Array | ArrayBuffer => v instanceof Uint8Array || v instanceof ArrayBuffer;
const byteLength = (v: Uint8Array | ArrayBuffer) => v.byteLength;
const encoder = new TextEncoder();

function checkValue(stmt: string, bind: string, spec: ColumnSpec | null, v: unknown): D1Value {
  const bad = (code: string, why: string): never => {
    throw new TenantError(code, `${stmt}: ${bind} ${why}`);
  };
  if (/_(enc|hmac)$/.test(bind) && v !== null && !isBytes(v)) bad("binary_only", "takes bytes only (Uint8Array or ArrayBuffer), never a string or number");
  if (spec === null) {
    if (!Number.isSafeInteger(v) || (v as number) < 1 || (v as number) > MAX_LIMIT) bad("bad_value", `must be an integer 1..${MAX_LIMIT}`);
    return v as number;
  }
  if (v === null) return spec.nullable ? null : bad("bad_value", "must not be null");
  switch (spec.class) {
    case "id":
      return typeof v === "string" && ID_RE.test(v) ? v : bad("bad_value", "must be a hub id (32 lowercase hex)");
    case "enum":
    case "code_enum":
      return typeof v === "string" && (spec.values ?? []).includes(v) ? v : bad("bad_value", "is not an allowed value");
    case "catalog_key":
      return typeof v === "string" && CATALOG_KEY_RE.test(v) ? v : bad("bad_value", "must be a catalog key");
    case "char_key":
      return typeof v === "string" && canonicalKey(v) === v ? v : bad("bad_value", "must be a canonical character key");
    case "section_json":
      return typeof v === "string" && v.length <= MAX_SECTION_BYTES && encoder.encode(v).byteLength <= MAX_SECTION_BYTES ? v : bad("bad_value", `must be a string of at most ${MAX_SECTION_BYTES} bytes`);
    case "time_ms":
    case "version":
    case "rowid":
      return Number.isSafeInteger(v) && (v as number) >= 0 ? (v as number) : bad("bad_value", "must be a non-negative integer");
    case "limit":
      // H-04d: an attempt limit bound on a counter row (attempt_counter.n_limit).
      return Number.isSafeInteger(v) && (v as number) >= 1 && (v as number) <= 65535 ? (v as number) : bad("bad_value", "must be an integer 1..65535");
    case "count":
      // H-04d: a counter starts at 1 (its first attempt); after that it moves only by a counter step in SQL.
      return v === 1 ? 1 : bad("bad_value", "must be 1 (a counter's first attempt)");
    case "sub_ms_ns":
      // H-05b1: nanoseconds past a stamp's millisecond (src/validate/stamp.ts subMsNs).
      return Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= 999_999 ? (v as number) : bad("bad_value", "must be an integer 0..999999");
    case "hash_position":
      // H-07c: the replay cursor's position in keyed-hash order (two bytes of a keyed hash).
      return Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= 65_535 ? (v as number) : bad("bad_value", "must be an integer 0..65535");
    case "ciphertext":
      return isBytes(v) ? v : bad("binary_only", "takes bytes only");
    case "discord_hmac":
    case "hash32":
    case "public_key":
      return isBytes(v) && byteLength(v) === 32 ? v : bad("bad_value", "must be 32 bytes");
  }
}

function normalise(row: Record<string, unknown>): Row {
  const out: Row = {};
  for (const [k, v] of Object.entries(row)) {
    // D1 returns BLOBs as number arrays; hand callers bytes.
    if (Array.isArray(v)) out[k] = Uint8Array.from(v as number[]);
    else if (v instanceof ArrayBuffer) out[k] = new Uint8Array(v);
    else out[k] = v as RowValue;
  }
  return out;
}

const isMemberCall = (c: Call | MemberCall): c is MemberCall => !Array.isArray(c);

export class Tenant {
  readonly #db: D1Database;
  readonly #clock: Clock;

  constructor(db: D1Database, clock: Clock) {
    this.#db = db;
    this.#clock = clock;
  }

  /**
   * The same database on another clock (H-05b1 fixup). A call that must store and answer one time pins one clock
   * reading for its whole run (src/time.ts fixedClock), so every `now` bind equals the time it computed from. This
   * Tenant is unchanged.
   */
  withClock(clock: Clock): Tenant {
    return new Tenant(this.#db, clock);
  }

  /** Run one declared statement for this tenant. */
  async query<N extends QueryName>(ctx: TenantContext, name: N, params: ParamsOf<N>): Promise<QueryResult> {
    const c = this.#notCursor(this.#compiled(name));
    const stmt = this.#bind(ctx, c, params as Record<string, unknown>, c.usesNow ? this.#now(c.name) : null);
    const r = c.verb === "SELECT" ? await stmt.all() : await stmt.run();
    return { rows: r.results.map(normalise), rowsRead: r.meta.rows_read ?? 0, rowsWritten: r.meta.rows_written ?? 0, changes: r.meta.changes ?? 0 };
  }

  /**
   * Run several declared statements for one guild atomically (one D1 batch), all at the same `now`. A
   * MemberCall runs as its own member of the same guild; every other call uses `ctx`.
   */
  async batch(ctx: TenantContext, calls: readonly (Call | MemberCall)[]): Promise<QueryResult[]> {
    const compiled = calls.map((call) => {
      const [name, params] = isMemberCall(call) ? call.call : call;
      const callCtx: TenantContext = isMemberCall(call) ? { guildId: ctx.guildId, memberId: call.memberId } : ctx;
      return [this.#notCursor(this.#compiled(name)), params, callCtx] as const;
    });
    const first = compiled.find(([c]) => c.usesNow)?.[0];
    const now = first ? this.#now(first.name) : null;
    const stmts = compiled.map(([c, params, callCtx]) => this.#bind(callCtx, c, params as Record<string, unknown>, now));
    const results = await this.#db.batch(stmts);
    return results.map((r) => ({ rows: r.results.map(normalise), rowsRead: r.meta.rows_read ?? 0, rowsWritten: r.meta.rows_written ?? 0, changes: r.meta.changes ?? 0 }));
  }

  /**
   * H-07c: one page of guild ids, ascending, after `after` (exclusive; null: from the first), at most `limit`. The guild
   * cursor of the scheduled purge and replay (system scope): the only read across guilds, and it returns guild ids only.
   */
  async guildPage(after: string | null, limit: number): Promise<string[]> {
    if (after !== null && (typeof after !== "string" || !ID_RE.test(after))) throw new TenantError("bad_context", "guildPage: the cursor must be a guild id");
    const c = this.#compiled(after === null ? "guildPageFirst" : "guildPageAfter");
    const r = await this.#bind({ guildId: after ?? "" }, c, { limit }, null).all();
    return r.results.map(normalise).map((row) => {
      const id = row["guild_id"];
      if (typeof id !== "string" || !ID_RE.test(id)) throw new TenantError("bad_row", "guildPage: unexpected row");
      return id;
    });
  }

  /** H-07c: the guild cursor runs only through guildPage, never with a tenant context as its cursor. */
  #notCursor(c: Compiled): Compiled {
    if (c.scope === "system" && c.verb === "SELECT") throw new TenantError("system_cursor", `${c.name}: the guild cursor runs only through guildPage`);
    return c;
  }

  #compiled(name: QueryName): Compiled {
    const c = COMPILED.get(name);
    if (!c) throw new TenantError("unknown_statement", "unknown statement");
    return c;
  }

  /** The injected clock's time; refuses a non-integer, zeroed or implausible clock (fail closed). */
  #now(name: string): number {
    const t: unknown = this.#clock.now();
    if (!isPlausibleNow(t)) throw new TenantError("bad_clock", `${name}: the clock must give a safe-integer epoch-ms time from 2026-01-01 to 2100-01-01`);
    return t;
  }

  #bind(ctx: TenantContext, c: Compiled, params: Record<string, unknown>, now: number | null): D1PreparedStatement {
    // Every statement binds guild_id from the context, except the guild cursor's first page (system scope, no bind).
    const needsGuild = c.scope !== "system" || c.binds.includes("guild_id");
    if (needsGuild && (typeof ctx.guildId !== "string" || !ID_RE.test(ctx.guildId))) throw new TenantError("bad_context", `${c.name}: context needs a guildId`);
    if (ctx.memberId !== undefined && (typeof ctx.memberId !== "string" || !ID_RE.test(ctx.memberId))) throw new TenantError("bad_context", `${c.name}: context memberId is malformed`);
    if (c.scope === "member" && ctx.memberId === undefined) throw new TenantError("bad_context", `${c.name}: member scope needs a memberId`);
    const keys = Object.keys(params);
    for (const k of keys) {
      if ((CTX_BINDS as readonly string[]).includes(k)) throw new TenantError("ctx_only", `${c.name}: ${k} comes from the context or the clock, never from params`);
      if (!c.binds.includes(k)) throw new TenantError("unknown_param", `${c.name}: ${k} is not a bind of this statement`);
    }
    const values = c.binds.map((b, i) => {
      if (b === "guild_id") return ctx.guildId;
      if (b === "member_id") return ctx.memberId ?? null;
      if (b === "now") {
        if (now === null) throw new TenantError("bad_clock", `${c.name}: no clock time`);
        return now;
      }
      if (!Object.hasOwn(params, b)) throw new TenantError("missing_param", `${c.name}: ${b} is required`);
      return checkValue(c.name, b, c.specs[i] ?? null, params[b]);
    });
    return this.#db.prepare(c.sql).bind(...values);
  }
}
