-- forget_log D1, migration 0001 (H-03). A separate database that is never Time-Travel-restored (RULINGS #5);
-- after a member-D1 restore, H-07 replays these events. Forward-only, never DROP.
--
-- Append-only: UPDATE and DELETE abort here, and src/forget/log.ts exposes an append function only. There is
-- no trim of this table; expired hashed tombstones are trimmed in the member D1 `tombstone` table instead.
-- Rows carry hashed keys only: no member bodies, no hub member or guild ids, no Discord IDs.

CREATE TABLE forget_event (
  event_id INTEGER NOT NULL PRIMARY KEY CHECK (event_id > 0),
  receipt_id TEXT NOT NULL CHECK (length(receipt_id) = 32 AND receipt_id NOT GLOB '*[^0-9a-f]*'),
  guild_key_hash BLOB NOT NULL CHECK (length(guild_key_hash) = 32),
  member_key_hash BLOB NOT NULL CHECK (length(member_key_hash) = 32),
  action TEXT NOT NULL CHECK (action IN ('requested', 'completed', 'replayed', 'verified')),
  at INTEGER NOT NULL CHECK (at BETWEEN 0 AND 253402300799999)
) STRICT;
CREATE INDEX forget_event_receipt ON forget_event (receipt_id);
CREATE INDEX forget_event_member ON forget_event (member_key_hash);

CREATE TRIGGER forget_event_no_update BEFORE UPDATE ON forget_event
BEGIN
  SELECT RAISE(ABORT, 'forget_log is append-only');
END;

CREATE TRIGGER forget_event_no_delete BEFORE DELETE ON forget_event
BEGIN
  SELECT RAISE(ABORT, 'forget_log is append-only');
END;

-- INSERT OR REPLACE removes the conflicting row without firing the DELETE trigger, so refuse any insert
-- that would collide with an existing event.
CREATE TRIGGER forget_event_no_replace BEFORE INSERT ON forget_event
WHEN EXISTS (SELECT 1 FROM forget_event WHERE event_id = NEW.event_id)
BEGIN
  SELECT RAISE(ABORT, 'forget_log is append-only');
END;
