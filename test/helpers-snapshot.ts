// H-07c: a file snapshot of the member D1, and a restore from it: the local stand-in for a Time Travel restore. Local
// D1 (miniflare) has no Time Travel, and `wrangler d1 time-travel` needs a Cloudflare account and token, which tests
// never use (PLAN H-07 "Time Travel (local D1)"). A production restore stays operator-run (docs/restore-policy.md):
// the member D1 only, never forget_log.
//
// snapshotMembers writes every member-D1 object to one JSON file: the schema (sqlite_master's CREATE statements for
// tables, indexes and triggers, in creation order) and every row of every table (d1_migrations included), BLOBs as hex.
// restoreMembers puts the member D1 back to exactly that file, in place, the way a database restore does: it drops the
// current triggers and tables, re-creates the tables, inserts every row, and only then creates the indexes and
// triggers. So no trigger fires while the rows go back (a guard such as request_nonce_guard or pairing_guard would
// refuse a faithful row, and member migration 0002's consent triggers would delete sections), and no row is lost. The
// forget_log D1 is never touched. Tests only: nothing here is in src/.
import { readFileSync, writeFileSync } from "node:fs";
import type { D1Database, D1Value } from "../src/db/d1.ts";

type Cell = string | number | null | { readonly hex: string };
interface SchemaObject {
  readonly type: "table" | "index" | "trigger";
  readonly name: string;
  readonly sql: string;
}
export interface MemberSnapshot {
  readonly format: "kitguide-hub-member-d1-test-snapshot";
  readonly schema: readonly SchemaObject[];
  readonly rows: Readonly<Record<string, readonly Readonly<Record<string, Cell>>[]>>;
}

/** D1 and SQLite machinery that is not the database's own schema. */
const MACHINERY = /^(sqlite_|_cf_)/;
const IDENT = /^[a-z_][a-z0-9_]*$/;
const q = (name: string): string => {
  if (!IDENT.test(name)) throw new Error("snapshot: unexpected identifier");
  return `"${name}"`;
};

const all = async <T>(db: D1Database, sql: string): Promise<T[]> => (await db.prepare(sql).all<T>()).results;

async function schemaOf(db: D1Database): Promise<SchemaObject[]> {
  const objs = await all<{ type: string; name: string; sql: string | null }>(db, "SELECT type, name, sql FROM sqlite_master ORDER BY rowid");
  // Tables, then indexes, then triggers, each in creation order: the order a restore re-creates them in.
  const rank = { table: 0, index: 1, trigger: 2 } as const;
  const own = objs.filter((o): o is SchemaObject => (o.type === "table" || o.type === "index" || o.type === "trigger") && o.sql !== null && !MACHINERY.test(o.name));
  return own.map((o, i) => [o, i] as const).sort(([a, i], [b, j]) => rank[a.type] - rank[b.type] || i - j).map(([o]) => o);
}

/** The member D1 as a snapshot object (schema and every row, in rowid or primary-key order). */
export async function captureMembers(db: D1Database): Promise<MemberSnapshot> {
  const schema = await schemaOf(db);
  const rows: Record<string, Record<string, Cell>[]> = {};
  for (const t of schema.filter((o) => o.type === "table")) {
    // A rowid table in rowid order; a WITHOUT ROWID table is read in primary-key order (its own b-tree).
    const order = /WITHOUT ROWID/i.test(t.sql) ? "" : " ORDER BY rowid";
    rows[t.name] = (await all<Record<string, unknown>>(db, `SELECT * FROM ${q(t.name)}${order}`)).map((r) => {
      const out: Record<string, Cell> = {};
      for (const [k, v] of Object.entries(r)) {
        if (Array.isArray(v)) out[k] = { hex: Buffer.from(v as number[]).toString("hex") };
        else if (v instanceof ArrayBuffer || v instanceof Uint8Array) out[k] = { hex: Buffer.from(v as Uint8Array).toString("hex") };
        else if (v === null || typeof v === "string" || typeof v === "number") out[k] = v;
        else throw new Error("snapshot: unexpected value type");
      }
      return out;
    });
  }
  return { format: "kitguide-hub-member-d1-test-snapshot", schema, rows };
}

/** Snapshot every member-D1 table to `file` (JSON). */
export async function snapshotMembers(db: D1Database, file: string): Promise<MemberSnapshot> {
  const snap = await captureMembers(db);
  writeFileSync(file, JSON.stringify(snap));
  return snap;
}

const cellValue = (c: Cell): D1Value => (c !== null && typeof c === "object" ? new Uint8Array(Buffer.from(c.hex, "hex")) : c);

/** Restore the member D1, in place, to the snapshot in `file` (see the top of this file). forget_log is not touched. */
export async function restoreMembers(db: D1Database, file: string): Promise<void> {
  const snap = JSON.parse(readFileSync(file, "utf8")) as MemberSnapshot;
  if (snap.format !== "kitguide-hub-member-d1-test-snapshot") throw new Error("restore: not a member-D1 snapshot");
  const current = await schemaOf(db);
  // Triggers first (so none fires), then tables in reverse creation order (children before parents; their indexes go
  // with them).
  for (const t of current.filter((o) => o.type === "trigger")) await db.prepare(`DROP TRIGGER ${q(t.name)}`).run();
  for (const t of current.filter((o) => o.type === "table").reverse()) await db.prepare(`DROP TABLE ${q(t.name)}`).run();
  for (const t of snap.schema.filter((o) => o.type === "table")) await db.prepare(t.sql).run();
  for (const t of snap.schema.filter((o) => o.type === "table")) {
    const rows = snap.rows[t.name] ?? [];
    for (let i = 0; i < rows.length; i += 50) {
      const stmts = rows.slice(i, i + 50).map((r) => {
        const cols = Object.keys(r);
        return db.prepare(`INSERT INTO ${q(t.name)} (${cols.map(q).join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).bind(...cols.map((c) => cellValue(r[c] ?? null)));
      });
      if (stmts.length) await db.batch(stmts);
    }
  }
  for (const o of snap.schema.filter((x) => x.type === "index")) await db.prepare(o.sql).run();
  for (const o of snap.schema.filter((x) => x.type === "trigger")) await db.prepare(o.sql).run();
}
