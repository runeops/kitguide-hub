// Schema rules (H-03), as pure functions over an introspected schema (scripts/apply-migrations.mjs
// introspect). test/integration/schema.test.ts runs them on the real migrations (must be clean) and on
// bad schemas (must fail). Each returns findings; empty means pass.
import { CLASS_TYPE, TEXT_CLASSES, type ColumnSpec } from "../src/db/columns.ts";
import type { Schema } from "./helpers-d1.ts";

type Table = Schema["tables"][number];

/** MODULE rule 10 / H-03: every tenant table has guild_id NOT NULL and an index leading with it. */
export function tenantFindings(tables: Table[]): string[] {
  const out: string[] = [];
  for (const t of tables) {
    const g = t.columns.find((c) => c.name === "guild_id");
    if (!g) out.push(`${t.name}: no guild_id column`);
    else if (!g.notnull) out.push(`${t.name}: guild_id must be NOT NULL`);
    if (!t.indexes.some((i) => i.columns[0] === "guild_id" && !i.partial)) out.push(`${t.name}: no index leading with guild_id`);
  }
  return out;
}

/** Every table is STRICT, so SQLite itself refuses a string in an INTEGER or BLOB column. */
export function strictFindings(tables: Table[]): string[] {
  return tables.filter((t) => !t.strict).map((t) => `${t.name}: must be STRICT`);
}

/** Pull the values of a `col IN ('a', 'b')` CHECK out of a column definition. */
export function sqlEnumValues(def: string): string[] | null {
  const m = /\bIN\s*\(([^)]*)\)/i.exec(def);
  if (!m?.[1]) return null;
  return m[1].split(",").map((s) => s.trim().replace(/^'(.*)'$/, "$1"));
}

/**
 * Every column is in the allowlist with the same type and nullability; TEXT only for TEXT_CLASSES; every
 * column has an inline CHECK; enum values match the SQL; nothing is listed that the DB lacks.
 */
export function allowlistFindings(tables: Table[], allow: Record<string, Record<string, ColumnSpec>>): string[] {
  const out: string[] = [];
  for (const t of tables) {
    const listed = allow[t.name];
    if (!listed) { out.push(`${t.name}: table not in the column allowlist`); continue; }
    for (const c of t.columns) {
      const spec = listed[c.name];
      const at = `${t.name}.${c.name}`;
      if (!spec) { out.push(`${at}: column not in the allowlist (could hold free text, a path or an account id)`); continue; }
      if (CLASS_TYPE[spec.class] !== c.type) out.push(`${at}: type ${c.type}, allowlist says ${CLASS_TYPE[spec.class]} (${spec.class})`);
      if (c.type === "TEXT" && !TEXT_CLASSES.includes(spec.class)) out.push(`${at}: TEXT class ${spec.class} not allowed`);
      if (c.notnull === spec.nullable) out.push(`${at}: nullability differs from the allowlist`);
      if (!/\bCHECK\b/i.test(c.def)) out.push(`${at}: no inline CHECK (every column must be bounded)`);
      if (spec.class === "enum") {
        const sql = sqlEnumValues(c.def);
        if (!sql || sql.join(",") !== (spec.values ?? []).join(",")) out.push(`${at}: SQL enum [${sql?.join(", ") ?? ""}] differs from the allowlist`);
      }
      if (spec.class === "code_enum" && !/GLOB '\[a-z\]\*'/.test(c.def)) out.push(`${at}: code_enum needs the [a-z][a-z0-9_] GLOB check`);
    }
    for (const name of Object.keys(listed)) {
      if (!t.columns.some((c) => c.name === name)) out.push(`${t.name}.${name}: in the allowlist but not in the table`);
    }
  }
  for (const name of Object.keys(allow)) {
    if (!tables.some((t) => t.name === name)) out.push(`${name}: in the allowlist but not in the database`);
  }
  return out;
}

/** Names that suggest a raw Discord id, a token or a secret. */
export const SECRETISH = /discord|snowflake|token|secret|password|passwd|credential|oauth|bearer|webhook|api_?key|private_key|role_connection/i;

/**
 * D-025: Discord IDs and tokens are stored only as ciphertext (*_enc) or keyed hash (*_hmac), both BLOB.
 */
export function discordFindings(tables: Table[], allow: Record<string, Record<string, ColumnSpec>>): string[] {
  const out: string[] = [];
  for (const t of tables) {
    for (const c of t.columns) {
      const at = `${t.name}.${c.name}`;
      const enc = c.name.endsWith("_enc");
      const hmac = c.name.endsWith("_hmac");
      if (SECRETISH.test(c.name) && !enc && !hmac) out.push(`${at}: looks like a raw Discord id, token or secret; store it as *_enc or *_hmac`);
      if ((enc || hmac) && c.type !== "BLOB") out.push(`${at}: *_enc and *_hmac columns must be BLOB`);
      const cls = allow[t.name]?.[c.name]?.class;
      if (enc && cls !== "ciphertext") out.push(`${at}: *_enc must be class ciphertext`);
      if (hmac && cls !== "discord_hmac") out.push(`${at}: *_hmac must be class discord_hmac`);
      if ((cls === "ciphertext" && !enc) || (cls === "discord_hmac" && !hmac)) out.push(`${at}: ciphertext/discord_hmac columns must be named *_enc/*_hmac`);
    }
  }
  return out;
}
