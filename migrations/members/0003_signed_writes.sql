-- Member D1, migration 0003 (H-04b signed device writes). Forward-only: never edit once landed, never DROP.
-- Idempotent: every object is IF NOT EXISTS and the policy rows are INSERT OR IGNORE, so re-running this file
-- on a migrated database changes nothing (test/integration/signed-write-schema.test.ts).
--
-- Every state-changing signed request runs as ONE D1 batch [request_nonce insert, ...route writes, trim]
-- (src/auth/device-key.ts signedBatch; docs/device-auth.md; docs/adr/0002-signed-writes.md). The insert's
-- primary key makes the request single use, and request_nonce_guard_v1 re-checks the signer inside that same
-- transaction against the requirements bound on the row. An abort anywhere rolls back the whole batch.
--
-- Triggers are permanent (ADR 0001: no DROP), so each one runs only while its versioned guard_policy row is
-- 'enabled' (Kitguide Lead ruling 2026-12-03 #2). To replace trigger v1 by v2, a later forward migration
-- creates the v2 trigger (gated on its own row), inserts that row as 'enabled', then UPDATEs the v1 row to
-- 'disabled'. ADR 0001 "Consequences" documents each trigger and this procedure.

-- A device id is derived from its public key (docs/device-auth.md), so it names one device per guild. The
-- signed-request pre-read looks a device up by (guild, device id) and this index makes that one row.
CREATE UNIQUE INDEX IF NOT EXISTS device_guild_device ON device (guild_id, device_id);

-- Versioned switches for the triggers below. Hub-wide configuration, not tenant data: no guild_id, no member
-- data (src/db/columns.ts HUB_CONFIG_TABLES). Written only by migrations; no declared statement may touch it.
CREATE TABLE IF NOT EXISTS guard_policy (
  policy TEXT NOT NULL CHECK (length(policy) BETWEEN 1 AND 32 AND policy GLOB '[a-z]*' AND policy NOT GLOB '*[^a-z0-9_]*'),
  version INTEGER NOT NULL CHECK (version BETWEEN 1 AND 65535),
  state TEXT NOT NULL CHECK (state IN ('enabled', 'disabled')),
  PRIMARY KEY (policy, version)
) STRICT, WITHOUT ROWID;

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('guard_policy_rules', 1, 'enabled'),
  ('request_nonce_guard', 1, 'enabled'),
  ('approve_needs_pending', 1, 'enabled');

-- Policy rows are never deleted, never renamed, and a policy never loses its last enabled version, so a
-- trigger is only switched off by switching its successor on first (in the same migration).
CREATE TRIGGER IF NOT EXISTS guard_policy_no_delete_v1 BEFORE DELETE ON guard_policy
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'guard_policy_rules' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_policy_keep');
END;

CREATE TRIGGER IF NOT EXISTS guard_policy_keep_enabled_v1 BEFORE UPDATE ON guard_policy
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'guard_policy_rules' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_policy_keep') WHERE NEW.policy <> OLD.policy OR NEW.version <> OLD.version;
  SELECT RAISE(ABORT, 'kg_policy_keep') WHERE NEW.state = 'disabled' AND NOT EXISTS (SELECT 1 FROM guard_policy WHERE policy = OLD.policy AND version <> OLD.version AND state = 'enabled');
END;

-- One row per accepted signed write.
--   * request_hash: HMAC (HUB_LOOKUP_KEY, domain "signed-request") of the KG-SIG-V1 canonical string. The
--     primary key makes each signed request single use; no signature or body is stored.
--   * request_ts: the request's Kitguide-Timestamp. Unique per device (request_nonce_device_ts), so a device
--     never uses one timestamp twice across all signed routes (App contract (b)).
--   * Requirements, bound per request from src/auth/device-key.ts SIGNED_ACTIONS (not hard-coded here, so
--     H-07 forget and H-08 unfreeze use this guard unchanged): action, min_role, member_statuses (the allowed
--     member statuses joined by '_'), on_freeze ('allow' only for freeze-exempt actions).
--   * Kept at least 10 minutes after acceptance (the full ±5 minute window) and at most 15 (skew margin).
--     Each signed write trims its signer's expired rows. Deleted with the device (and so the member).
-- WITHOUT ROWID: the primary key is the table, so an insert writes 2 b-tree rows, not 3 (budget).
CREATE TABLE IF NOT EXISTS request_nonce (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  device_id TEXT NOT NULL CHECK (length(device_id) = 32 AND device_id NOT GLOB '*[^0-9a-f]*'),
  request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
  request_ts INTEGER NOT NULL CHECK (request_ts BETWEEN 0 AND 253402300799999),
  action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 32 AND action GLOB '[a-z]*' AND action NOT GLOB '*[^a-z0-9_]*'),
  min_role TEXT NOT NULL CHECK (min_role IN ('member', 'officer', 'owner')),
  member_statuses TEXT NOT NULL CHECK (length(member_statuses) BETWEEN 1 AND 32 AND member_statuses GLOB '[a-z]*' AND member_statuses NOT GLOB '*[^a-z_]*'),
  on_freeze TEXT NOT NULL CHECK (on_freeze IN ('refuse', 'allow')),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at >= created_at + 600000 AND expires_at <= created_at + 900000),
  PRIMARY KEY (guild_id, request_hash),
  FOREIGN KEY (guild_id, member_id, device_id) REFERENCES device (guild_id, member_id, device_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
-- Also the child index for the device foreign key and the per-member trim (leading guild_id, member_id).
CREATE UNIQUE INDEX IF NOT EXISTS request_nonce_device_ts ON request_nonce (guild_id, member_id, device_id, request_ts);

-- The signed-write guard. AFTER INSERT, so the row's CHECKs and replay keys are checked first; RAISE(ABORT)
-- aborts the statement and so the whole batch. Unconditional: the device is the signer's own, unrevoked
-- device, and the guild is not closed. Everything else comes from the row. Each RAISE token maps to one
-- stable error code in src/auth/device-key.ts (guardError).
CREATE TRIGGER IF NOT EXISTS request_nonce_guard_v1 AFTER INSERT ON request_nonce
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'request_nonce_guard' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_guard_device') WHERE NOT EXISTS (SELECT 1 FROM device WHERE device.guild_id = NEW.guild_id AND device.member_id = NEW.member_id AND device.device_id = NEW.device_id AND device.revoked_at IS NULL);
  SELECT RAISE(ABORT, 'kg_guard_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status IN ('active', 'frozen'));
  SELECT RAISE(ABORT, 'kg_guard_frozen') WHERE NEW.on_freeze <> 'allow' AND EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_guard_pending') WHERE EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND member.status = 'pending' AND instr('_' || NEW.member_statuses || '_', '_pending_') = 0);
  SELECT RAISE(ABORT, 'kg_guard_status') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND instr('_' || NEW.member_statuses || '_', '_' || member.status || '_') > 0);
  SELECT RAISE(ABORT, 'kg_guard_role') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND (NEW.min_role = 'member' OR member.role = NEW.min_role OR member.role = 'owner'));
END;

-- Approve only while pending. The H-03 dialect binds a column once per statement, so the status UPDATE cannot
-- also test status = 'pending'. Instead the member_approve audit row, written in the same batch just before
-- the pending -> active update (src/routes/admin.ts), is refused unless the subject is pending at that moment.
CREATE TRIGGER IF NOT EXISTS audit_member_approve_needs_pending_v1 BEFORE INSERT ON audit
WHEN NEW.action = 'member_approve' AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'approve_needs_pending' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_approve_missing') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id);
  SELECT RAISE(ABORT, 'kg_approve_active') WHERE EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.status = 'active');
  SELECT RAISE(ABORT, 'kg_approve_not_pending') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.status = 'pending');
END;
