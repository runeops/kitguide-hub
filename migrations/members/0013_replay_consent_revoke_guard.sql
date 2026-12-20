-- Member D1, migration 0013 (hub-hardening-replay-audit-guard, Kitguide Lead ruling 2026-12-19 5:41 PM CT; H-07c).
-- Forward-only: never edit once landed, never DROP. One INSERT OR IGNORE guard_policy row and one IF NOT EXISTS trigger;
-- re-running this file changes nothing.
--
-- audit_replay_consent_revoke_guard_v1: replay's group-off batch is [consentRevokeReplay, auditInsert] (src/forget/replay.ts
-- replayMember), its consent_revoke audit row (no actor: only replay writes one; POST /v1/consent/revoke's names the
-- member) written RIGHT AFTER the pinned UPDATE. The row is refused, and with it the whole batch, unless:
--   * the subject is still a member of the batch's guild (kg_replay_gone: forgotten after replay's pre-read); and
--   * the UPDATE just before it changed a row (changes(): the last completed statement, as a trigger program starts;
--     D1 counts 0002's section deletes too, so an applied revoke is >= 1, hence = 0, not <> 1) (kg_replay_superseded:
--     re-granted or revoked after the pre-read).
-- So a replay revoke that does not apply writes nothing (the leftover audit row of ADR 0001 is gone).

INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES
  ('replay_revoke_needs_consent', 1, 'enabled');

CREATE TRIGGER IF NOT EXISTS audit_replay_consent_revoke_guard_v1 BEFORE INSERT ON audit
WHEN NEW.action = 'consent_revoke' AND NEW.actor_member_id IS NULL AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'replay_revoke_needs_consent' AND version = 1 AND state = 'enabled')
BEGIN
  SELECT RAISE(ABORT, 'kg_replay_gone') WHERE NOT EXISTS (SELECT 1 FROM member WHERE member.guild_id = NEW.guild_id AND member.member_id = NEW.subject_member_id);
  SELECT RAISE(ABORT, 'kg_replay_superseded') WHERE changes() = 0;
END;
