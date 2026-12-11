-- Member D1, migration 0011 (hub-v-claim-data: the data layer of the optional character verify). Forward-only: never edit
-- once landed, never DROP. One table and one partial unique index; no trigger, no guard_policy row, no DML. A claim is one
-- opaque character key (src/verify/names.ts canonicalKey; the tenant layer binds canonical keys only, and this CHECK is a
-- superset of that alphabet), its state and, once verified, the date. No raw profile data, no region, no expiry and no
-- purge: a row stays until the member's forget (FORGET_MANIFEST) or a later slice's explicit delete. length() and GLOB stop
-- at a NUL, so every gated TEXT CHECK refuses a NUL byte and the ids count blob bytes (Lead R-C1).
CREATE TABLE character_claim (
  guild_id TEXT NOT NULL CHECK (length(CAST(guild_id AS BLOB)) = 32 AND instr(CAST(guild_id AS BLOB), x'00') = 0 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(CAST(member_id AS BLOB)) = 32 AND instr(CAST(member_id AS BLOB), x'00') = 0 AND member_id NOT GLOB '*[^0-9a-f]*'),
  char_key TEXT NOT NULL CHECK (instr(CAST(char_key AS BLOB), x'00') = 0 AND length(char_key) BETWEEN 5 AND 49 AND char_key NOT GLOB '*[^-a-zß-öø-ɏ]*' AND instr(char_key, '-') BETWEEN 3 AND 25 AND length(char_key) - instr(char_key, '-') BETWEEN 2 AND 24 AND instr(substr(char_key, instr(char_key, '-') + 1), '-') = 0),
  state TEXT NOT NULL CHECK (state IN ('claimed', 'verified', 'contested', 'approved', 'rejected')),
  claimed_at INTEGER NOT NULL CHECK (claimed_at BETWEEN 0 AND 253402300799999),
  verified_at INTEGER CHECK (verified_at IS NULL OR verified_at BETWEEN claimed_at AND 253402300799999),
  decided_at INTEGER CHECK (decided_at IS NULL OR decided_at BETWEEN claimed_at AND 253402300799999),
  PRIMARY KEY (guild_id, member_id, char_key),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE,
  CHECK ((verified_at IS NOT NULL) = (state = 'verified')),
  CHECK ((decided_at IS NOT NULL) = (state IN ('approved', 'rejected')))
) STRICT;

-- At most one verified or approved holder of a key per guild; claimed, contested and rejected rivals may coexist.
CREATE UNIQUE INDEX IF NOT EXISTS character_claim_holder ON character_claim (guild_id, char_key) WHERE state IN ('verified', 'approved');
