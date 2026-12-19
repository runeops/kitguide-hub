-- Member D1, migration 0012 (hub-v-officer-decide review 1, Kitguide Lead ruling 2026-12-19 5:03 PM CT, Option A).
-- Forward-only: never edit once landed, never DROP. One IF NOT EXISTS trigger and one INSERT OR IGNORE guard_policy row;
-- re-running this file changes nothing.
--
-- audit_character_decide_guard_v1: the officer decide batch is [guard, characterClaimDecide, auditInsert, trim]
-- (src/routes/characters.ts decideCharacter), the decision's character_approve / character_reject audit row written
-- RIGHT AFTER the conditional UPDATE. The row is refused, and with it the whole batch (guard row included), unless,
-- inside that transaction:
--   * the subject is still a member of the batch's guild (kg_decide_gone: forgotten or removed after the route's
--     pre-read; 404 unknown_character), so no audit row ever names a forgotten member; and
--   * the UPDATE just before it changed exactly one row (changes(): the last completed statement, as a trigger program
--     starts) and the subject now holds a row in the decided state stamped with this row's time (kg_decide_lost: decided
--     or changed by someone else after the pre-read; 409 character_taken for approve, 404 unknown_character for reject).
-- So a decision that does not apply writes nothing at all (the residual audit row of Lead D5 is gone).

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('decide_needs_claim', 1, 'enabled');

CREATE TRIGGER IF NOT EXISTS audit_character_decide_guard_v1 BEFORE INSERT ON audit
WHEN NEW.action IN ('character_approve', 'character_reject') AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'decide_needs_claim' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_decide_gone') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id);
  SELECT RAISE(ABORT, 'kg_decide_lost') WHERE changes() <> 1 OR NOT EXISTS (SELECT 1 FROM character_claim WHERE character_claim.guild_id = NEW.guild_id AND character_claim.member_id = NEW.subject_member_id AND character_claim.decided_at = NEW.at AND character_claim.state = (CASE NEW.action WHEN 'character_approve' THEN 'approved' ELSE 'rejected' END));
END;
