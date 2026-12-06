-- Member D1, migration 0005 (H-04d OAuth callback, and the limiter: per-client first, counter rows). Forward-only:
-- never edit once landed, never DROP. Every table, index and trigger is IF NOT EXISTS and the policy rows are INSERT
-- OR IGNORE into guard_policy (a HUB_CONFIG_TABLES table), the only DML a migration may hold: a migration runs
-- outside the tenant layer, so a
-- DELETE or UPDATE here could not be scoped by guild_id (MODULE rule 10; lintMigration in
-- scripts/apply-migrations.mjs refuses any other DML). The ALTER TABLE ... ADD COLUMN statement cannot be re-run
-- (SQLite has no ADD COLUMN IF NOT EXISTS); the d1_migrations record keeps this file from being applied twice
-- (test/integration/oauth-callback-schema.test.ts).
--
-- W1 (docs/adr/0002-signed-writes.md, "H-04d"): a callback makes one state take (the named exception, before the
-- Discord call) and then ONE state-changing batch. Enroll: [member insert, invite redeem, invite_redeem audit,
-- member_enroll audit, (linked roles: Discord link, contact opt-in, two audits), pairing put]. Login: [pairing put,
-- (linked roles: ...)]. The two guards below re-check, inside that batch, every predicate that authorizes it; an
-- abort anywhere rolls the whole batch back. Each trigger is gated on its own versioned guard_policy row and
-- replaced without DROP (ADR 0001, Consequences).

-- Discord login lookup (D-025; KITGUIDE §6; ADR 0002 "H-04d"): enroll stores only a keyed hash of the Discord ID
-- (HUB_LOOKUP_KEY, domain "discord-login"), so a later Discord login finds the member and a second membership for
-- the same Discord account in a guild is refused by this unique index. Not the raw ID: discord_id_enc and its paired
-- discord_id_hmac (0001's CHECK) are written only when the member enables a Discord feature (linked roles).
ALTER TABLE member ADD COLUMN discord_login_hmac BLOB CHECK (discord_login_hmac IS NULL OR length(discord_login_hmac) = 32);
CREATE UNIQUE INDEX IF NOT EXISTS member_discord_login ON member (guild_id, discord_login_hmac);

-- Device pairing code: one live code per member (the primary key; a new login replaces it), single use (H-04e's
-- pair route takes it), at most 10 minutes (CHECK). Only a keyed hash (domain "pairing-code") of the code is
-- stored; the code is shown once, to the member's browser. Deleted with the member (cascade, and forget). No trim:
-- the primary key bounds the table at one row per member.
-- WITHOUT ROWID: the primary key is the table; pairing_code is the pair route's lookup by code.
CREATE TABLE IF NOT EXISTS pairing (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + 600000),
  PRIMARY KEY (guild_id, member_id),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS pairing_code ON pairing (guild_id, code_hash);

-- The attempt limiter (src/auth/rate-limit.ts; ADR 0002 "H-04d"), per-client first (Kitguide Lead ruling 2026-12-03
-- 2:20 PM CT #2), as counter rows: its cost is O(1) rows per admission and per refusal, whatever the caps. (H-04c's
-- `attempt` table held one row per attempt and was counted; at the new guild caps an admission read ~1,500 rows.)
-- One row per (guild, bucket, fixed window, scope, key): scope 'client' is a keyed hash (HUB_LOOKUP_KEY, domain
-- "client") of a client address, never the address; scope 'guild' is the guild's own row, key 32 zero bytes. A window
-- is a fixed 15 minutes aligned to the clock and is named by its end, expires_at (so the primary key orders a
-- guild's rows by window and the trim reads only expired rows). n is the attempts counted in the window; n_limit
-- the scope's limit, bound from LIMITS in code by every reservation, so a cap change needs no migration.
-- A reservation is one batch: per bucket, attemptCount for the client then for the guild (an upsert, n = n + 1),
-- then attemptCountTrim per bucket. The two named CHECKs are the limiter: an upsert past n_limit fails
-- kg_limit_client or kg_limit_guild, which aborts the whole batch, so a refused attempt is never counted, not even
-- for a moment, and one client holds at most its own limit of the guild's count. Being CHECKs, they cannot be
-- turned off (no guard_policy row) and cost no read. A valid enroll start gives its invite slot back in its state
-- batch (attemptUncount: n = n - 1 where n > 0). Rows live until their window ends (at most 1 day after their
-- first attempt, by CHECK); the next reservation in the guild and bucket deletes them, and H-07's purge takes those
-- of an idle guild. No member key: an attempt is not linked to a member. WITHOUT ROWID, no secondary index.
CREATE TABLE IF NOT EXISTS attempt_counter (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  bucket TEXT NOT NULL CHECK (length(bucket) BETWEEN 1 AND 32 AND bucket GLOB '[a-z]*' AND bucket NOT GLOB '*[^a-z0-9_]*'),
  expires_at INTEGER NOT NULL CHECK (expires_at BETWEEN 1 AND 253402300799999),
  scope TEXT NOT NULL CHECK (scope IN ('client', 'guild')),
  key_hash BLOB NOT NULL CHECK (length(key_hash) = 32 AND (scope = 'client' OR key_hash = zeroblob(32))),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999 AND expires_at > created_at AND expires_at <= created_at + 86400000),
  n INTEGER NOT NULL CHECK (n BETWEEN 0 AND 65535),
  n_limit INTEGER NOT NULL CHECK (n_limit BETWEEN 1 AND 65535),
  CONSTRAINT kg_limit_client CHECK (scope = 'guild' OR n <= n_limit),
  CONSTRAINT kg_limit_guild CHECK (scope = 'client' OR n <= n_limit),
  PRIMARY KEY (guild_id, bucket, expires_at, scope, key_hash),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT, WITHOUT ROWID;

-- H-04c's per-attempt rows are retired: from H-04d on no statement writes or reads `attempt`, and it is not emptied
-- here (no unscoped DML in a migration). The table stays, because migrations never DROP. It was added by member
-- migration 0004 (H-04c), which was never deployed (there is no deploy before H-10), so it has no rows outside
-- local D1s; and H-04c's limiter set each row's expires_at 15 minutes after its attempt.

-- OAuth state expiry (0004's oauthStateTrim scanned every state of the guild, live ones included: ~500 rows at the
-- new oauth cap). With this index the trim reads only the expired states. One more index row per state written.
CREATE INDEX IF NOT EXISTS oauth_state_guild_expiry ON oauth_state (guild_id, expires_at);

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('invite_redeem_guard', 1, 'enabled'),
  ('pairing_guard', 1, 'enabled');

-- Invite redemption, inside the enroll batch (the H-04c carry-over). The batch inserts the pending member, then
-- runs inviteRedeem (UPDATE ... WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now), then this
-- invite_redeem audit row. The row is refused unless an invite of this guild is now redeemed by the new member and
-- unrevoked, and the member is pending with a Discord login hash and the invite's role. An invite used, revoked or
-- expired after the pre-read made the UPDATE change nothing, so this aborts and the member insert rolls back with
-- it: no member, no pairing code, the invite unchanged. Member ids are fresh 128-bit values, so redeemed_by names
-- this redemption only. Token: kg_redeem_invite (src/routes/oauth-callback.ts).
CREATE TRIGGER IF NOT EXISTS audit_invite_redeem_guard_v1 BEFORE INSERT ON audit
WHEN NEW.action = 'invite_redeem' AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'invite_redeem_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_redeem_invite') WHERE NOT EXISTS (SELECT 1 FROM invite, member WHERE invite.guild_id = NEW.guild_id AND invite.redeemed_by = NEW.subject_member_id AND invite.revoked_at IS NULL AND member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.status = 'pending' AND member.role = invite.role AND member.discord_login_hmac IS NOT NULL);
END;

-- Pairing codes go only to a member of an active guild who is pending or active (ruling 2026-12-03 #1: logins and
-- enrollments stay refused in a frozen guild). BEFORE INSERT, so it fires on both paths of pairingPut's upsert (a
-- login that replaces an earlier code takes the DO UPDATE path, which fires no AFTER INSERT trigger). It runs in
-- the enroll batch (after the member insert) and is the login batch's first statement. Tokens: kg_pairing_closed,
-- _frozen, _member (no such member), _status (suspended).
CREATE TRIGGER IF NOT EXISTS pairing_guard_v1 BEFORE INSERT ON pairing
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'pairing_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_pairing_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status IN ('active', 'frozen'));
  SELECT RAISE(ABORT, 'kg_pairing_frozen') WHERE EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_pairing_member') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id);
  SELECT RAISE(ABORT, 'kg_pairing_status') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND member.status IN ('pending', 'active'));
END;
