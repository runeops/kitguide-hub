-- Member D1, migration 0002 (H-03 fixup 1). Forward-only: never edit once landed, never DROP.
--
-- Share consent is revocable (KITGUIDE §2; MODULE rule 7). A member's sections exist only while their consent
-- for the section's group covers the section's catalog and section versions. When a consent row changes so
-- that it no longer covers a stored section (the group is turned off, or re-granted at other versions), or
-- the consent row is deleted, the uncovered sections go in the same statement. The query layer also refuses
-- to write, read or refresh a section without an active, matching consent (src/db/queries.ts CONSENT_GUARD);
-- these triggers make sure nothing uncovered is left stored.
-- H-07 adds the forget_log append for the "turn a group off" path (forget_log is a separate D1, so that
-- append cannot share this statement).

CREATE TRIGGER consent_update_drops_uncovered_sections AFTER UPDATE ON consent
BEGIN
  DELETE FROM section
  WHERE guild_id = OLD.guild_id AND member_id = OLD.member_id AND consent_group = OLD.consent_group
    AND (NEW.revoked_at IS NOT NULL
      OR NEW.guild_id <> OLD.guild_id OR NEW.member_id <> OLD.member_id OR NEW.consent_group <> OLD.consent_group
      OR catalog_version <> NEW.catalog_version OR section_version <> NEW.section_version);
END;

CREATE TRIGGER consent_delete_drops_sections AFTER DELETE ON consent
BEGIN
  DELETE FROM section
  WHERE guild_id = OLD.guild_id AND member_id = OLD.member_id AND consent_group = OLD.consent_group;
END;
