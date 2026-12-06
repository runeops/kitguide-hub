-- Member D1, migration 0008 (H-07b: leave-and-forget-me, officer removal, the v2 signed-write guard). Forward-only:
-- never edit once landed, never DROP. Every trigger is IF NOT EXISTS and the policy rows are INSERT OR IGNORE into
-- guard_policy; the only other DML is ADR 0001's guard switch (UPDATE guard_policy SET state = ... WHERE ...), which
-- lintMigration in scripts/apply-migrations.mjs allows. Re-running this file changes nothing.
--
-- 1. request_nonce_guard v2 (Kitguide Lead ruling 2026-12-03 1:39 PM CT). The same checks as v1 (member migration
--    0003) in the same order, except the closed-guild rule: a closed guild still refuses every signed action except
--    self_forget (kg_guard_closed, 403 guild_closed), so a member can always leave and be forgotten. v1 already lets
--    self_forget through a freeze (its request_nonce row carries on_freeze = 'allow'); v2 keeps that. Device, member
--    status, role and freeze checks are unchanged. v1 is replaced by ADR 0001's procedure: v2's trigger, then its
--    policy row enabled, then v1's row disabled. v1's trigger and row stay, inert.
-- 2. audit_member_remove_guard_v1 (H-07b officer removal, POST /v1/admin/members/remove). The member_remove audit row,
--    written in the removal batch right after the guard (as member_approve's is in the approve batch), is refused
--    unless, inside that transaction, the subject is a member of the batch's guild (kg_remove_missing, 404
--    member_not_found), is not the actor (kg_remove_self, 403 forbidden_self: an owner leaves through
--    POST /v1/me/forget), is not an owner, and is a plain member unless the actor is an owner (kg_remove_rank, 403
--    forbidden_role). The row names the subject, so the same batch's audit delete removes it (src/forget/member.ts):
--    it never outlives the batch. The route pre-reads the same rules first, so this is the in-transaction authority
--    when something changed after the pre-read.

CREATE TRIGGER IF NOT EXISTS request_nonce_guard_v2 AFTER INSERT ON request_nonce
WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'request_nonce_guard' AND version = 2 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_guard_device') WHERE NOT EXISTS (SELECT 1 FROM device WHERE device.guild_id = NEW.guild_id AND device.member_id = NEW.member_id AND device.device_id = NEW.device_id AND device.revoked_at IS NULL);
  SELECT RAISE(ABORT, 'kg_guard_closed') WHERE NOT EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND (guild.status IN ('active', 'frozen') OR (guild.status = 'closed' AND NEW.action = 'self_forget')));
  SELECT RAISE(ABORT, 'kg_guard_frozen') WHERE NEW.on_freeze <> 'allow' AND EXISTS (SELECT 1 FROM guild WHERE guild.guild_id = NEW.guild_id AND guild.status = 'frozen');
  SELECT RAISE(ABORT, 'kg_guard_pending') WHERE EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND member.status = 'pending' AND instr('_' || NEW.member_statuses || '_', '_pending_') = 0);
  SELECT RAISE(ABORT, 'kg_guard_status') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND instr('_' || NEW.member_statuses || '_', '_' || member.status || '_') > 0);
  SELECT RAISE(ABORT, 'kg_guard_role') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.member_id AND (NEW.min_role = 'member' OR member.role = NEW.min_role OR member.role = 'owner'));
END;

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('remove_needs_rank', 1, 'enabled');

CREATE TRIGGER IF NOT EXISTS audit_member_remove_guard_v1 BEFORE INSERT ON audit
WHEN NEW.action = 'member_remove' AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'remove_needs_rank' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_remove_missing') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id);
  SELECT RAISE(ABORT, 'kg_remove_self') WHERE NEW.actor_member_id IS NULL OR NEW.subject_member_id = NEW.actor_member_id;
  SELECT RAISE(ABORT, 'kg_remove_rank') WHERE EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id AND member.role = 'owner');
  SELECT RAISE(ABORT, 'kg_remove_rank') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.actor_member_id AND (member.role = 'owner' OR (member.role = 'officer' AND EXISTS (SELECT 1 FROM member AS subject WHERE subject.guild_id = NEW.guild_id AND subject.member_id = NEW.subject_member_id AND subject.role = 'member'))));
END;

-- ADR 0001's switch, steps 2 and 3: v2 on first, then v1 off (guard_policy_keep_enabled_v1 refuses the reverse).
INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('request_nonce_guard', 2, 'enabled');

UPDATE guard_policy SET state = 'disabled' WHERE policy = 'request_nonce_guard' AND version = 1;
