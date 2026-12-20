-- Member D1, migration 0014 (hub-v-bnet-callback, Kitguide Lead ruling 2026-12-20 1:03 PM CT, Q2; KG D-034).
-- Forward-only: never edit once landed, never DROP. One INSERT OR IGNORE guard_policy row and one IF NOT EXISTS trigger;
-- re-running this file changes nothing.
--
-- audit_bnet_verify_guard_v1: the Battle.net verify commit (src/routes/verify-bnet.ts) is [auditInsert bnet_verify, per-key
-- UPDATE]. Its audit row, and with it the whole batch, is refused unless the guild is active (kg_bnet_frozen, kg_bnet_closed)
-- and the subject an active member (kg_bnet_suspended; kg_bnet_member: missing or pending). The guard only: no key cap.

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('bnet_verify_needs_active', 1, 'enabled');

CREATE TRIGGER IF NOT EXISTS audit_bnet_verify_guard_v1 BEFORE INSERT ON audit
WHEN NEW.action = 'bnet_verify' AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'bnet_verify_needs_active' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_bnet_frozen') WHERE EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_bnet_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'active');
  SELECT RAISE(ABORT, 'kg_bnet_suspended') WHERE EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.status = 'suspended');
  SELECT RAISE(ABORT, 'kg_bnet_member') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.status = 'active');
END;
