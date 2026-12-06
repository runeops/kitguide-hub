-- Member D1, migration 0007 (H-05b1: one atomic upload decision). Forward-only: never edit once landed, never DROP.
-- Every table and trigger is IF NOT EXISTS and the policy rows are INSERT OR IGNORE into guard_policy (a
-- HUB_CONFIG_TABLES table), the only DML a migration may hold (lintMigration in scripts/apply-migrations.mjs). The three
-- ALTER TABLE ... ADD COLUMN statements cannot be re-run (SQLite has no ADD COLUMN IF NOT EXISTS); the d1_migrations
-- record keeps this file from being applied twice, as for 0005.
--
-- W1 (docs/adr/0002-signed-writes.md "H-05b1"): an upload is ONE signedBatch("upload") with no deciding pre-read:
--   1. requestNonceInsert   the guard (0003): replay keys first, then device, guild (not closed, not frozen), member
--                           active.
--   2. deviceUploadMark     the signing device's strict Kitguide-Timestamp high-water mark (Kitguide Lead ruling R2):
--                           device_upload_sequence_v1 aborts unless the request timestamp is after the device's last
--                           accepted upload timestamp (kg_upload_sequence, answered 401 auth_replayed).
--   3. uploadClaim x N      one claim per section, carrying the incoming stamp: upload_claim_guard_v1 aborts unless an
--                           active consent covers the group and both versions (kg_upload_consent), then deletes the
--                           member's stored section of that kind if it is expired, under other versions, or not newer
--                           than the incoming stamp. The claim row itself is never stored (RAISE(IGNORE)).
--   4. sectionStore x N     INSERT ... SELECT from the consent row; on conflict (a strictly newer, live row survived
--                           step 3) it refreshes only refreshed_at and expires_at (kept_newer).
--   5. memberUploadSlot     takes the member's 15-minute slot: member_upload_throttle_v1 aborts while the last slot
--                           (upload or heartbeat) has not ended (kg_upload_throttle); member_slot_refresh_v1 then
--                           refreshes the member's other live, covered sections (the upload is the slot's heartbeat).
--   6. uploadClaimClear, sectionReceipt (the read-back the receipt is built from), requestNonceTrim.
-- An abort anywhere rolls the whole batch back: no nonce, mark, slot or section change.
-- The heartbeat (src/routes/upload.ts commitHeartbeat; mounted by H-05c) is [requestNonceInsert, memberHeartbeatSlot,
-- requestNonceTrim]. The same throttle trigger fires on memberHeartbeatSlot, so a heartbeat in a used slot aborts its
-- whole batch, its own replay row included, and writes ZERO rows; commitHeartbeat answers that one refusal as a no-op
-- success (Kitguide Lead rulings F1/F2, 2026-12-04 9:12 AM CT). The guard is still statement 1, so a replay, a frozen
-- or closed guild, a pending or suspended member and a revoked device keep their own answers.
--
-- Stamps (H-05a, src/validate/stamp.ts): a section's observed_at stays epoch ms (floor) and the new observed_sub_ns
-- holds the 0..999,999 ns past it, so (observed_at, observed_sub_ns) orders exactly as compareStamps.

ALTER TABLE section ADD COLUMN observed_sub_ns INTEGER NOT NULL DEFAULT 0 CHECK (observed_sub_ns BETWEEN 0 AND 999999);

-- End of the member's current 15-minute upload/heartbeat slot (Kitguide Lead ruling R4: one upload or heartbeat per 15
-- minutes; MODULE rule 7). 0 until the member's first upload or heartbeat: a slot that was never taken is FREE, and
-- every member row, including one carried forward from before 0007 with live sections, gets 0. NOT NULL, so no
-- comparison (the throttle below, the route's seconds left) can meet a NULL and treat a never-taken slot as used
-- (review round 1: the statement dialect has no OR for an IS NULL arm).
ALTER TABLE member ADD COLUMN upload_slot_end INTEGER NOT NULL DEFAULT 0 CHECK (upload_slot_end BETWEEN 0 AND 253402300799999);

-- The device's last accepted upload Kitguide-Timestamp (ruling R2: per signing device). NULL until its first upload.
ALTER TABLE device ADD COLUMN upload_ts INTEGER CHECK (upload_ts IS NULL OR upload_ts BETWEEN 0 AND 253402300799999);

-- The consent and newest-wins carrier: one row per uploaded section, offered by step 3 and never stored, because its
-- guard ends in RAISE(IGNORE) (the guard's own DELETE stays). It exists because an INSERT ... SELECT that finds no
-- consent row writes nothing and cannot abort a batch; an INSERT whose trigger checks the consent row can. Empty at
-- rest; step 6 clears it anyway. The tenant layer checks every bound value against src/db/columns.ts, and step 4's
-- section CHECKs re-check the same values in the same batch. Tenant table: guild_id NOT NULL, leading the primary key.
CREATE TABLE IF NOT EXISTS upload_claim (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 131 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_.]*' AND kind NOT GLOB '*.[^a-z]*' AND kind NOT GLOB '*.'),
  consent_group TEXT NOT NULL CHECK (length(consent_group) BETWEEN 1 AND 131 AND consent_group GLOB '[a-z]*' AND consent_group NOT GLOB '*[^a-z0-9_.]*' AND consent_group NOT GLOB '*.[^a-z]*' AND consent_group NOT GLOB '*.'),
  catalog_version INTEGER NOT NULL CHECK (catalog_version BETWEEN 1 AND 65535),
  section_version INTEGER NOT NULL CHECK (section_version BETWEEN 1 AND 65535),
  observed_at INTEGER NOT NULL CHECK (observed_at BETWEEN 0 AND 253402300799999),
  observed_sub_ns INTEGER NOT NULL CHECK (observed_sub_ns BETWEEN 0 AND 999999),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  PRIMARY KEY (guild_id, member_id, kind),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('upload_claim_guard', 1, 'enabled'),
  ('upload_sequence', 1, 'enabled'),
  ('upload_throttle', 1, 'enabled'),
  ('upload_slot_refresh', 1, 'enabled');

-- Step 3. Consent first: no active consent for the section's group at its catalog and section versions aborts the
-- whole upload (Kitguide Lead ruling 2026-12-03 11:57 PM CT: lost consent refuses the whole upload, no partial
-- writes). Then latest-only (D-024): the stored row of this kind goes if it is expired (never blocks), under other
-- versions or another group, or its stamp is equal or older (equal stamps replace). A strictly newer, live row stays
-- and step 4 only refreshes its expiry (kept_newer). NEW.created_at is the batch's clock reading.
CREATE TRIGGER IF NOT EXISTS upload_claim_guard_v1 BEFORE INSERT ON upload_claim
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'upload_claim_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_upload_consent') WHERE NOT EXISTS (SELECT 1 FROM consent WHERE consent.guild_id = NEW.guild_id AND consent.member_id = NEW.member_id AND consent.consent_group = NEW.consent_group AND consent.catalog_version = NEW.catalog_version AND consent.section_version = NEW.section_version AND consent.revoked_at IS NULL);
  DELETE FROM section WHERE section.guild_id = NEW.guild_id AND section.member_id = NEW.member_id AND section.kind = NEW.kind
    AND (section.expires_at <= NEW.created_at
      OR section.consent_group <> NEW.consent_group OR section.catalog_version <> NEW.catalog_version OR section.section_version <> NEW.section_version
      OR section.observed_at < NEW.observed_at
      OR (section.observed_at = NEW.observed_at AND section.observed_sub_ns <= NEW.observed_sub_ns));
  SELECT RAISE(IGNORE);
END;

-- Step 2 (ruling R2). Strict per device: the request's timestamp must be after the device's last accepted upload's.
CREATE TRIGGER IF NOT EXISTS device_upload_sequence_v1 BEFORE UPDATE OF upload_ts ON device
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'upload_sequence' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_upload_sequence') WHERE NEW.upload_ts IS NULL OR NEW.upload_ts <= OLD.upload_ts;
END;

-- Step 5 (MODULE rule 7; rulings R4, F1, F2). Taking the slot, by an upload (memberUploadSlot, the only writer of
-- last_upload_at) or a heartbeat (memberHeartbeatSlot), is refused while the member's last slot, upload or heartbeat,
-- has not ended at the batch's clock reading: both statements set updated_at to that one reading (src/routes/upload.ts
-- pinned()). Exactly 15 minutes after the last slot began admits; a never-taken slot (0) is free. An upload's refusal
-- is 429 upload_throttled; a heartbeat's is the same abort, which rolls back its nonce row too, and commitHeartbeat
-- answers it as a no-op success (false), never an error or 429.
CREATE TRIGGER IF NOT EXISTS member_upload_throttle_v1 BEFORE UPDATE OF last_upload_at, upload_slot_end ON member
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'upload_throttle' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_upload_throttle') WHERE OLD.upload_slot_end > NEW.updated_at;
END;

-- Ruling R4: taking a slot (memberUploadSlot, or the heartbeat's memberHeartbeatSlot; the throttle above has already
-- refused a used one) refreshes the member's live sections that an active consent still covers, at the batch's clock
-- reading (both statements set updated_at to it). Never an expired or uncovered row; rows already refreshed at that
-- instant (this upload's own) are skipped.
CREATE TRIGGER IF NOT EXISTS member_slot_refresh_v1 AFTER UPDATE OF upload_slot_end ON member
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'upload_slot_refresh' AND version = 1 AND state = 'enabled')
BEGIN
  UPDATE section SET refreshed_at = NEW.updated_at, expires_at = NEW.updated_at + 2592000000
  WHERE section.guild_id = NEW.guild_id AND section.member_id = NEW.member_id AND section.expires_at > NEW.updated_at AND section.refreshed_at < NEW.updated_at
    AND EXISTS (SELECT 1 FROM consent WHERE consent.guild_id = section.guild_id AND consent.member_id = section.member_id AND consent.consent_group = section.consent_group AND consent.catalog_version = section.catalog_version AND consent.section_version = section.section_version AND consent.revoked_at IS NULL);
END;
