-- Member D1, migration 0006 (H-04e device pairing). Forward-only: never edit once landed, never DROP. Every table and
-- trigger is IF NOT EXISTS and the policy row is INSERT OR IGNORE into guard_policy (a HUB_CONFIG_TABLES table), the
-- only DML a migration may hold (lintMigration in scripts/apply-migrations.mjs). Re-running this file changes nothing.
--
-- W1 (docs/adr/0002-signed-writes.md "H-04e"): POST /v1/devices/pair makes one attempt reservation (the named W1
-- exception, the `pair` bucket) and then ONE state-changing batch, in this order:
--   1. pairClaim       INSERT pair_claim (this member, the typed code's keyed hash, the new device id, now): the guard.
--                      pair_claim_guard_v1 (below) aborts the whole batch unless, inside this transaction, the guild is
--                      active, the code is this member's live (unexpired) code, the member is pending or active, and
--                      the device id has never been used in the guild.
--   2. pairingTake     DELETE the member's pairing row with that code hash, unexpired (single use).
--   3. deviceRevokeAll UPDATE every unrevoked device of the member: revoked_at = now (one device per member).
--   4. deviceInsert    the new device.
--   5. requestNonceInsert as the new device (action device_pair): the pair request's replay key and its timestamp
--                      on the device's timestamp sequence; member migration 0003's guard re-checks it.
--   6. auditInsert     device_pair (actor = subject = the member; no device id, code, key or address).
--   7. attemptUncount x2  the pair window slot back (client and guild): a pair that succeeded is not a failure.
--   8. pairClaimClear  DELETE the member's pair_claim row, so the table is empty between batches.
-- An abort anywhere rolls the whole batch back: no code taken, no device revoked or added, no audit, the slot kept.
-- Pre-reads (guild, pairing by code hash) only choose the error code and the member; the guard decides.

-- The pair guard's carrier: one row per member, written and deleted inside the same pair batch, so it is empty
-- outside a batch and holds no data at rest. It exists because a DELETE that matches nothing cannot abort a batch;
-- an INSERT whose trigger checks the pairing row can. The primary key also makes two pairs of one member in one
-- batch impossible. Tenant table: guild_id NOT NULL, leading the primary key (its index). Deleted with the member.
CREATE TABLE IF NOT EXISTS pair_claim (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
  device_id TEXT NOT NULL CHECK (length(device_id) = 32 AND device_id NOT GLOB '*[^0-9a-f]*'),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  PRIMARY KEY (guild_id, member_id),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('pair_claim_guard', 1, 'enabled');

-- The pair guard. BEFORE INSERT, first statement of the pair batch; RAISE(ABORT) aborts the batch. Each token maps
-- to one stable error code in src/routes/pair.ts. The code check binds member AND code hash AND expiry, so a code
-- replaced by a new login (pairingPut's upsert) after the pre-read, a code taken by a parallel pair, an expired code,
-- another member's code or another guild's code (guild_id is part of every key) all abort here.
CREATE TRIGGER IF NOT EXISTS pair_claim_guard_v1 BEFORE INSERT ON pair_claim
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'pair_claim_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_pair_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status IN ('active', 'frozen'));
  SELECT RAISE(ABORT, 'kg_pair_frozen') WHERE EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_pair_code') WHERE NOT EXISTS (SELECT 1 FROM pairing WHERE pairing.guild_id = NEW.guild_id AND pairing.member_id = NEW.member_id AND pairing.code_hash = NEW.code_hash AND pairing.expires_at > NEW.created_at);
  SELECT RAISE(ABORT, 'kg_pair_status') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND member.status IN ('pending', 'active'));
  SELECT RAISE(ABORT, 'kg_pair_key') WHERE EXISTS (SELECT 1 FROM device WHERE device.guild_id = NEW.guild_id AND device.device_id = NEW.device_id);
END;
