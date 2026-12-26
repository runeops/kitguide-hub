-- Member D1, migration 0001 (H-03). Forward-only: never edit once landed, never DROP; change by a new
-- numbered file. Applied in order by scripts/apply-migrations.mjs (local) and later by the owner's
-- `wrangler d1 migrations apply` (runbook: H-10).
--
-- Conventions (docs/adr/0001-d1-schema-and-local-d1.md; every column is listed in src/db/columns.ts):
--   * Every table is STRICT, carries guild_id NOT NULL and has an index leading with guild_id.
--     "Tenant" = guild scoping plus member isolation (MODULE rule 10). Queries go through src/db/tenant.ts only.
--   * Every column has an inline CHECK. TEXT holds only hub ids (32 lowercase hex), enums, catalog keys
--     and the bounded section body. No free text, paths, notes, account names or SavedVariables.
--   * Times are INTEGER epoch milliseconds (UTC), 0 .. 253402300799999.
--   * *_enc  = AES-GCM ciphertext of a Discord ID or token (D-025; made by src/crypto/at-rest.ts in H-04).
--     *_hmac = keyed hash of a Discord ID, for lookups. Both BLOB; forget deletes them (src/forget/manifest.ts).
--     *_hash = hash of a non-Discord key or of content.

CREATE TABLE guild (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  status TEXT NOT NULL CHECK (status IN ('active', 'frozen', 'closed')),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  PRIMARY KEY (guild_id)
) STRICT;

-- One row per member of one guild. The raw Discord ID and the linked-role connection exist only as
-- ciphertext, and only after the member enables a Discord feature (D-025).
CREATE TABLE member (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  role TEXT NOT NULL CHECK (role IN ('member', 'officer', 'owner')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'suspended')),
  discord_id_enc BLOB CHECK (discord_id_enc IS NULL OR length(discord_id_enc) BETWEEN 28 AND 128),
  discord_id_hmac BLOB CHECK (discord_id_hmac IS NULL OR length(discord_id_hmac) = 32),
  role_connection_enc BLOB CHECK (role_connection_enc IS NULL OR length(role_connection_enc) BETWEEN 28 AND 4096),
  last_upload_at INTEGER CHECK (last_upload_at IS NULL OR last_upload_at BETWEEN 0 AND 253402300799999),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  updated_at INTEGER NOT NULL CHECK (updated_at BETWEEN 0 AND 253402300799999),
  PRIMARY KEY (guild_id, member_id),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id),
  CHECK ((discord_id_enc IS NULL) = (discord_id_hmac IS NULL)),
  CHECK (role_connection_enc IS NULL OR discord_id_enc IS NOT NULL)
) STRICT;
CREATE UNIQUE INDEX member_discord ON member (guild_id, discord_id_hmac);

-- Per-device signing key (H-04). Revoked keys keep their row until forget; a hashed tombstone blocks reuse.
CREATE TABLE device (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  device_id TEXT NOT NULL CHECK (length(device_id) = 32 AND device_id NOT GLOB '*[^0-9a-f]*'),
  key_alg TEXT NOT NULL CHECK (key_alg IN ('ed25519')),
  public_key BLOB NOT NULL CHECK (length(public_key) = 32),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  revoked_at INTEGER CHECK (revoked_at IS NULL OR revoked_at BETWEEN created_at AND 253402300799999),
  PRIMARY KEY (guild_id, member_id, device_id),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT;

-- Officer invite. Only a hash of the invite code is stored, never the code.
CREATE TABLE invite (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  invite_id TEXT NOT NULL CHECK (length(invite_id) = 32 AND invite_id NOT GLOB '*[^0-9a-f]*'),
  code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
  role TEXT NOT NULL CHECK (role IN ('member', 'officer')),
  created_by TEXT NOT NULL CHECK (length(created_by) = 32 AND created_by NOT GLOB '*[^0-9a-f]*'),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + 2592000000),
  redeemed_by TEXT CHECK (redeemed_by IS NULL OR (length(redeemed_by) = 32 AND redeemed_by NOT GLOB '*[^0-9a-f]*')),
  redeemed_at INTEGER CHECK (redeemed_at IS NULL OR redeemed_at BETWEEN created_at AND 253402300799999),
  revoked_at INTEGER CHECK (revoked_at IS NULL OR revoked_at BETWEEN created_at AND 253402300799999),
  PRIMARY KEY (guild_id, invite_id),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id),
  CHECK ((redeemed_by IS NULL) = (redeemed_at IS NULL))
) STRICT;
CREATE UNIQUE INDEX invite_code ON invite (guild_id, code_hash);

-- Share consent per catalog consent group: the catalog and section versions consented to, and the audience.
CREATE TABLE consent (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  consent_group TEXT NOT NULL CHECK (length(consent_group) BETWEEN 1 AND 131 AND consent_group GLOB '[a-z]*' AND consent_group NOT GLOB '*[^a-z0-9_.]*' AND consent_group NOT GLOB '*.[^a-z]*' AND consent_group NOT GLOB '*.'),
  audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 32 AND audience GLOB '[a-z]*' AND audience NOT GLOB '*[^a-z0-9_]*'),
  catalog_version INTEGER NOT NULL CHECK (catalog_version BETWEEN 1 AND 65535),
  section_version INTEGER NOT NULL CHECK (section_version BETWEEN 1 AND 65535),
  granted_at INTEGER NOT NULL CHECK (granted_at BETWEEN 0 AND 253402300799999),
  revoked_at INTEGER CHECK (revoked_at IS NULL OR revoked_at BETWEEN granted_at AND 253402300799999),
  PRIMARY KEY (guild_id, member_id, consent_group),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT;

-- Contact consent (D-025): one row per contact kind the member opted in to; stopped_at is the one-step stop.
CREATE TABLE contact_consent (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_]*'),
  opted_in_at INTEGER NOT NULL CHECK (opted_in_at BETWEEN 0 AND 253402300799999),
  stopped_at INTEGER CHECK (stopped_at IS NULL OR stopped_at BETWEEN opted_in_at AND 253402300799999),
  PRIMARY KEY (guild_id, member_id, kind),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE
) STRICT;

-- Latest-only shared section (D-024): one row per member and kind. body is a guildhub-share section that
-- H-02's validator accepted (H-05 wires it). Expires 30 days after the last successful upload or heartbeat
-- (RULINGS #3): refreshed_at is that time; received_at is the last upload.
CREATE TABLE section (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  member_id TEXT NOT NULL CHECK (length(member_id) = 32 AND member_id NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 131 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_.]*' AND kind NOT GLOB '*.[^a-z]*' AND kind NOT GLOB '*.'),
  section_version INTEGER NOT NULL CHECK (section_version BETWEEN 1 AND 65535),
  catalog_version INTEGER NOT NULL CHECK (catalog_version BETWEEN 1 AND 65535),
  consent_group TEXT NOT NULL CHECK (length(consent_group) BETWEEN 1 AND 131 AND consent_group GLOB '[a-z]*' AND consent_group NOT GLOB '*[^a-z0-9_.]*' AND consent_group NOT GLOB '*.[^a-z]*' AND consent_group NOT GLOB '*.'),
  observed_at INTEGER NOT NULL CHECK (observed_at BETWEEN 0 AND 253402300799999),
  received_at INTEGER NOT NULL CHECK (received_at BETWEEN 0 AND 253402300799999),
  refreshed_at INTEGER NOT NULL CHECK (refreshed_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at BETWEEN 0 AND 253402300799999),
  content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
  body TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) <= 262144 AND json_valid(body) AND json_type(body) = 'object'),
  PRIMARY KEY (guild_id, member_id, kind),
  FOREIGN KEY (guild_id, member_id) REFERENCES member (guild_id, member_id) ON DELETE CASCADE,
  CHECK (refreshed_at >= received_at),
  CHECK (expires_at > refreshed_at AND expires_at <= refreshed_at + 2592000000)
) STRICT;
CREATE INDEX section_guild_kind ON section (guild_id, kind, expires_at);

-- Revocations and forget blocks: hashed keys only. Expired rows may be trimmed here (H-07); this is the
-- only trim, and it never touches forget_log.
CREATE TABLE tombstone (
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32 AND kind GLOB '[a-z]*' AND kind NOT GLOB '*[^a-z0-9_]*'),
  key_hash BLOB NOT NULL CHECK (length(key_hash) = 32),
  created_at INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 253402300799999),
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= 253402300799999),
  PRIMARY KEY (guild_id, kind, key_hash),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT;

-- Audit: time, actor, action, subject. No bodies, no Discord IDs. A null actor is the hub itself.
CREATE TABLE audit (
  audit_id INTEGER NOT NULL PRIMARY KEY CHECK (audit_id > 0),
  guild_id TEXT NOT NULL CHECK (length(guild_id) = 32 AND guild_id NOT GLOB '*[^0-9a-f]*'),
  at INTEGER NOT NULL CHECK (at BETWEEN 0 AND 253402300799999),
  actor_member_id TEXT CHECK (actor_member_id IS NULL OR (length(actor_member_id) = 32 AND actor_member_id NOT GLOB '*[^0-9a-f]*')),
  action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 32 AND action GLOB '[a-z]*' AND action NOT GLOB '*[^a-z0-9_]*'),
  subject_member_id TEXT CHECK (subject_member_id IS NULL OR (length(subject_member_id) = 32 AND subject_member_id NOT GLOB '*[^0-9a-f]*')),
  FOREIGN KEY (guild_id) REFERENCES guild (guild_id)
) STRICT;
CREATE INDEX audit_guild_at ON audit (guild_id, at);
