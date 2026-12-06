// Local D1 test helpers (H-03). Each call starts its own miniflare with two fresh in-memory D1s (members,
// forget_log); nothing persists and nothing leaves loopback. Ids, keys and "ciphertext" are random bytes
// made at run time; nothing here is a real Discord id, key or database id.
import { randomBytes } from "node:crypto";
import { applyMigrations, introspect, MIGRATION_DIRS, openLocalD1s } from "../scripts/apply-migrations.mjs";
import type { D1Database } from "../src/db/d1.ts";

export interface LocalD1s {
  readonly members: D1Database;
  readonly forgetLog: D1Database;
  dispose(): Promise<void>;
}

/** Two local D1s; migrated to head unless `migrate` is false. */
export async function localD1s(migrate = true): Promise<LocalD1s> {
  const d1 = await openLocalD1s();
  if (migrate) {
    await applyMigrations(d1.members, MIGRATION_DIRS.members);
    await applyMigrations(d1.forget_log, MIGRATION_DIRS.forget_log);
  }
  return { members: d1.members as unknown as D1Database, forgetLog: d1.forget_log as unknown as D1Database, dispose: () => d1.dispose() };
}

export type Schema = Awaited<ReturnType<typeof introspect>>;
export const schemaOf = (db: D1Database): Promise<Schema> => introspect(db as never);

/** A fresh hub id (32 lowercase hex). */
export const newId = (): string => randomBytes(16).toString("hex");
/** Random bytes (stand-in for ciphertext, hashes and public keys). */
export const bytes = (n: number): Uint8Array => new Uint8Array(randomBytes(n));

/** Run SQL directly (tests only); returns the D1 error message, or null on success. */
export async function sqlError(db: D1Database, sql: string, ...binds: (string | number | null | Uint8Array)[]): Promise<string | null> {
  try {
    await db.prepare(sql).bind(...binds).run();
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}
