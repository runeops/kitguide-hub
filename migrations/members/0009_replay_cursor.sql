-- Member D1, migration 0009 (H-07c; Kitguide Lead ruling 2026-12-06 5:38 AM CT on review 1 High 1). Forward-only:
-- never edit once landed, never DROP. One new tenant table and nothing else: no trigger, no policy row, no DML.
-- Re-running this file changes nothing (IF NOT EXISTS).
--
-- replay_cursor: the scheduled replay's per-guild member cursor (src/forget/replay.ts), so a tick resumes where the last
-- deferred one stopped, across Worker restarts, instead of re-reading the guild from its first member every tick. At most
-- one row per guild. resume_at is a position in keyed-hash order, 0..65535 (the first two bytes of a member's
-- forget-member keyed hash): never a member id and never a whole hash. The row is written only when a tick defers
-- mid-guild and deleted when that guild's pass finishes. Guild cursor state, not a member's data (FORGET_MANIFEST
-- no_member_data). Written and read only through the tenant layer's guild-scoped declared statements.

CREATE TABLE IF NOT EXISTS replay_cursor (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  resume_at INTEGER NOT NULL CHECK (resume_at BETWEEN 0 AND 65535),
  updated_at INTEGER NOT NULL CHECK (updated_at BETWEEN 0 AND 253402300799999),
  PRIMARY KEY (guild_id),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT, WITHOUT ROWID;
