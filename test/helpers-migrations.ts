// One source of truth for "which migrations exist": the migrations directories (KH-45). A new migration is a new file,
// with no literal list to edit. LANDED_* pins what already landed (never edited, renamed or renumbered; appending needs no edit).
import { listMigrations, MIGRATION_DIRS } from "../scripts/apply-migrations.mjs";

export const LANDED_MEMBER_MIGRATIONS = [
  "0001_init.sql", "0002_consent_drops_sections.sql", "0003_signed_writes.sql", "0004_oauth_start.sql", "0005_oauth_callback.sql", "0006_device_pair.sql",
  "0007_upload.sql", "0008_forget_guard_v2.sql", "0009_replay_cursor.sql", "0010_login_throttle.sql", "0011_character_claim.sql",
] as const;
export const LANDED_FORGET_LOG_MIGRATIONS = ["0001_init.sql", "0002_consent_group.sql"] as const;

/** The migration file names in `dir`, in order; throws on a gap, a repeat, a stray file or a lint finding (listMigrations). */
export const migrationNames = (dir: string): string[] => listMigrations(dir).map((m) => m.name);
export const MEMBER_MIGRATIONS: readonly string[] = migrationNames(MIGRATION_DIRS.members);
export const FORGET_LOG_MIGRATIONS: readonly string[] = migrationNames(MIGRATION_DIRS.forget_log);

/** The next file name for `dir` (no gaps): "<count + 1>_<slug>.sql". */
export const nextMigrationName = (dir: string, slug: string): string => `${String(migrationNames(dir).length + 1).padStart(4, "0")}_${slug}.sql`;
/** The files of `dir` numbered above `n`, to remove for "the schema as of migration n". */
export const migrationsAfter = (dir: string, n: number): string[] => migrationNames(dir).slice(n);
