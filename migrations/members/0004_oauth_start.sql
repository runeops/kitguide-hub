-- Member D1, migration 0004 (H-04c attempt limiter and OAuth start). Forward-only: never edit once landed, never
-- DROP. Idempotent like 0003: every object is IF NOT EXISTS and the policy row is INSERT OR IGNORE, so re-running
-- this file on a migrated database changes nothing (test/integration/oauth-start-schema.test.ts).
--
-- W1 (docs/adr/0002-signed-writes.md, "H-04c"): an OAuth start makes one state-changing batch
-- [oauth_state insert, invite reservation release (enroll only), oauth_state trim]. oauth_state_guard_v1 re-checks,
-- inside that transaction, that the guild still takes enrollment and logins and that the bound invite is still
-- live. The attempt reservation (src/auth/rate-limit.ts) is the named W1 exception: its own atomic batch.
-- The trigger is gated on its own versioned guard_policy row and replaced without DROP (ADR 0001, Consequences).

-- Attempt limiter: one row per reserved attempt. key_hash is a keyed hash (HUB_LOOKUP_KEY, domain "client") of
-- the client address; no raw address is stored. attempt_id is chosen by the hub so a reservation can delete
-- exactly its own row (the statement dialect has no RETURNING). Rows live for the bucket's window (at most one
-- day by CHECK; 15 minutes today) and are trimmed by the next reservation in the same guild and bucket. No member
-- key: an attempt is not linked to a member.
CREATE TABLE IF NOT EXISTS attempt (
  attempt_id INTEGER NOT NULL PRIMARY KEY CHECK (attempt_id > 0),
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  bucket TEXT NOT NULL CHECK (length(bucket) BETWEEN 1 AND 32 AND bucket GLOB '[a-z]*' AND bucket NOT GLOB '*[^a-z0-9_]*'),
  key_hash BLOB NOT NULL CHECK (length(key_hash) = 32),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + 86400000),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT;
-- The one index: the client count is a range on (guild, bucket, key); the guild count and the trim scan the
-- (guild, bucket) prefix, which holds at most the guild limit plus the expired rows they trim. A second
-- (guild, bucket, expires_at) index would add a row written per insert and per delete (docs/budget-rows.json).
CREATE INDEX IF NOT EXISTS attempt_guild_bucket_key ON attempt (guild_id, bucket, key_hash, expires_at);

-- OAuth state, one row per started Discord login (enroll or login). Keyed hashes only:
--   * state_hash: HMAC (domain "oauth-state") of the state sent to Discord in the authorize URL;
--   * browser_hash: HMAC (domain "oauth-browser") of the __Host- cookie value set on the starting browser, so the
--     callback (H-04d) accepts the state only from that browser;
--   * invite_id: the invite an enroll start checked (NULL for a login). The invite is checked, not redeemed;
--   * scope_set: the exact scopes requested (the linked-roles flag); the callback compares the grant with it.
-- At most 10 minutes (CHECK). Single use: the primary key, and H-04d's take deletes the row before the IdP call.
-- Every start trims its guild's expired rows. No member key.
-- WITHOUT ROWID: the primary key is the table, so an insert writes one b-tree row.
CREATE TABLE IF NOT EXISTS oauth_state (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  state_hash BLOB NOT NULL CHECK (length(state_hash) = 32),
  browser_hash BLOB NOT NULL CHECK (length(browser_hash) = 32),
  invite_id TEXT CHECK (invite_id IS NULL OR (length(invite_id) = 32 AND invite_id NOT GLOB '*[^0-9a-f]*')),
  scope_set TEXT NOT NULL CHECK (scope_set IN ('identify', 'identify_linked_roles')),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + 600000),
  PRIMARY KEY (guild_id, state_hash),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT, WITHOUT ROWID;

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES ('oauth_state_guard', 1, 'enabled');

-- The OAuth start guard. AFTER INSERT, so the row's CHECKs and primary key are checked first; RAISE(ABORT) aborts
-- the statement and so the whole batch (the invite reservation's release included, so a refused start still
-- counts as a failed invite). Each token maps to one stable error code in src/routes/enroll.ts (startAbort).
--   * the guild exists and is active (enroll and login are refused while frozen or closed);
--   * an enroll's invite is this guild's, unredeemed, unrevoked, and outlives the state: invite.expires_at >
--     NEW.expires_at (the start's clock reading + OAUTH_STATE_TTL_MS). Not > NEW.created_at: created_at is read
--     before the batch is awaited, so an invite expiring while the batch is in flight would still get a state.
--     With the state's own expiry as the bound, any in-flight delay shorter than the state's lifetime cannot
--     leave a state alive past its invite. An invite with 10 minutes or less left cannot start an enrollment.
--     This is not the redemption check: H-04d's callback re-checks the invite in its own redeem batch.
CREATE TRIGGER IF NOT EXISTS oauth_state_guard_v1 AFTER INSERT ON oauth_state
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'oauth_state_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_oauth_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status IN ('active', 'frozen'));
  SELECT RAISE(ABORT, 'kg_oauth_frozen') WHERE EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_oauth_invite') WHERE NEW.invite_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM invite WHERE invite.guild_id = NEW.guild_id AND invite.invite_id = NEW.invite_id AND invite.redeemed_at IS NULL AND invite.revoked_at IS NULL AND invite.expires_at > NEW.expires_at);
END;
