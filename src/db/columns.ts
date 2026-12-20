// Column allowlist (H-03): every column of both D1s, its type and what it may hold. A schema test fails on
// a column the migrations add that is not listed here (or listed with another type, nullability or class),
// and src/db/tenant.ts type-checks every bound value against it. TEXT is allowed only for the TEXT_CLASSES
// below, each backed by an inline SQL CHECK; there is no TEXT class for free text, paths, notes, account
// names or SavedVariables. A new column is a new numbered migration plus an entry here.

export type ColumnType = "TEXT" | "INTEGER" | "BLOB";

export type ColumnClass =
  /** TEXT: hub-generated id, 32 lowercase hex. Never a Discord, WoW or Battle.net id. */
  | "id"
  /** TEXT: closed set, the same values in the SQL CHECK (… IN (…)) and in `values`. */
  | "enum"
  /** TEXT: [a-z][a-z0-9_]{0,31} in SQL; the value set lives in `values` (growing it needs no table rebuild). */
  | "code_enum"
  /** TEXT: a guildhub catalog key (section kind or consent group), H-02's KIND_RE shape. */
  | "catalog_key"
  /** TEXT: one guildhub-share section as a JSON object, ≤ 262144 bytes, accepted by H-02's validator (H-05 wires it). */
  | "section_json"
  /**
   * TEXT (hub-v-claim-data): one opaque character key, bound only when src/verify/names.ts canonicalKey(v) === v; the SQL
   * CHECK (member migration 0011) is the alphabet and length gate, a superset of the reader.
   */
  | "char_key"
  /** INTEGER: epoch milliseconds, UTC. */
  | "time_ms"
  /** INTEGER: catalog or section version, 1..65535. */
  | "version"
  /** INTEGER: rowid alias. */
  | "rowid"
  /** INTEGER: an attempt limit bound on a counter row by every reservation (H-04d), 1..65535. */
  | "limit"
  /** INTEGER: an attempt count in one window (H-04d), 0..65535; bound only as 1, by a counter row's first attempt. */
  | "count"
  /** INTEGER: nanoseconds past a document stamp's epoch millisecond (H-05b1; src/validate/stamp.ts subMsNs), 0..999999. */
  | "sub_ms_ns"
  /**
   * INTEGER (H-07c): a position in keyed-hash order, 0..65535: the first two bytes (big-endian) of a keyed hash. Never a
   * whole hash and never an id (src/forget/replay.ts hashPosition: the replay cursor).
   */
  | "hash_position"
  /** BLOB: AES-GCM envelope of a Discord ID or token (D-025, H-04). Column name ends in _enc. */
  | "ciphertext"
  /** BLOB: 32-byte keyed hash of a Discord ID, for lookups (D-025). Column name ends in _hmac. */
  | "discord_hmac"
  /** BLOB: 32-byte hash of a non-Discord key or of content. Column name ends in _hash. */
  | "hash32"
  /** BLOB: 32-byte Ed25519 device public key. */
  | "public_key";

export const CLASS_TYPE: Readonly<Record<ColumnClass, ColumnType>> = {
  id: "TEXT",
  enum: "TEXT",
  code_enum: "TEXT",
  catalog_key: "TEXT",
  section_json: "TEXT",
  char_key: "TEXT",
  time_ms: "INTEGER",
  version: "INTEGER",
  rowid: "INTEGER",
  limit: "INTEGER",
  count: "INTEGER",
  sub_ms_ns: "INTEGER",
  hash_position: "INTEGER",
  ciphertext: "BLOB",
  discord_hmac: "BLOB",
  hash32: "BLOB",
  public_key: "BLOB",
};

export interface ColumnSpec {
  readonly class: ColumnClass;
  readonly nullable: boolean;
  /** For enum and code_enum: every allowed value. */
  readonly values?: readonly string[];
}

/** Contact kinds a member opts in to, each separately, with a one-step stop (D-025). */
export const CONTACT_KINDS = ["board", "linked_role", "dm_weekly_recap", "dm_raid_ready"] as const;
/** Who may see a consented section (formats/guildhub/v1 catalog vocab, less the request-only "hub"); "self" is the member only. */
export const AUDIENCES = ["guild", "self"] as const;
/**
 * What a tombstone blocks. refused_request (H-04b): a second refusal audit for the same signed request.
 * budget_lockout (H-04d fixup 2): a second start_budget_exhausted audit for the same guild, budget and UTC day.
 * member (H-07b): the one residue of a full-member forget, a keyed hash of the forgotten member id (lookupHash domain
 * "member-tombstone", never the raw id), created at the forget's clock reading and expiring RETENTION_MS later.
 * bnet_state (hub-v-bnet-start-begin, for V7's take): a used Battle.net verify state, keyed by its "bnet-state" hash.
 */
export const TOMBSTONE_KINDS = ["member", "device", "invite", "refused_request", "budget_lockout", "bnet_state"] as const;
/** Audit actions. No bodies, no Discord IDs: the action name, actor, subject and time only. */
export const AUDIT_ACTIONS = [
  "guild_create",
  "member_enroll",
  "member_approve",
  "member_suspend",
  "member_role",
  "discord_link",
  "device_add",
  "device_revoke",
  "invite_create",
  "invite_redeem",
  "invite_revoke",
  "consent_grant",
  "consent_revoke",
  "contact_opt_in",
  "contact_stop",
  "forget_request",
  "forget_complete",
  "upload_freeze",
  "frozen_write_refused",
  /** H-04d fixup 2: the guild's daily OAuth start budget refused a start (no actor, no subject; once per UTC day). */
  "start_budget_exhausted",
  /** H-04e: a device was paired (actor = subject = the member); every other device of the member was revoked with it. */
  "device_pair",
  /** H-04e: the guild's daily pair budget refused a pair (no actor, no subject; once per UTC day). */
  "pair_budget_exhausted",
  /**
   * H-07b: the officer-removal guard carrier (member migration 0008's audit_member_remove_guard_v1). It names the
   * subject, so the same removal batch deletes it with the subject's other audit rows: it never outlives the batch.
   */
  "member_remove",
  /** hub-h-guild-freeze-routes: an officer or owner froze / unfroze the guild (actor = the officer; no subject). */
  "guild_freeze",
  "guild_unfreeze",
  /** hub-v-claim-routes: the member unlinked every character claim (actor = subject = the member, so forget deletes it). */
  "character_unlink",
  /** hub-v-officer-decide: an officer or owner approved / rejected one claim (actor = the officer, subject = the claimant). */
  "character_approve",
  "character_reject",
  /** hub-v-bnet-callback: a Battle.net verify committed, 0 matches included (actor = subject = the member, so forget deletes it). */
  "bnet_verify",
] as const;
/**
 * Signed-write action kinds (H-04b; request_nonce.action, a code_enum: a new kind needs no migration). Their guard
 * requirements live in src/auth/device-key.ts SIGNED_ACTIONS. freeze and unfreeze are POST /v1/admin/freeze and
 * /v1/admin/unfreeze (hub-h-guild-freeze-routes). upload is POST
 * /v1/upload (H-05b2), heartbeat POST /v1/heartbeat and consent_grant POST /v1/consent/grant (H-05c), consent_revoke POST
 * /v1/consent/revoke (H-07a), self_forget POST /v1/me/forget and member_remove POST /v1/admin/members/remove (H-07b),
 * character_claim POST /v1/verify/bnet/claim and character_unlink POST /v1/verify/bnet/unlink (hub-v-claim-routes),
 * character_decide POST /v1/admin/characters/decide (hub-v-officer-decide), bnet_start POST /v1/verify/bnet/start (hub-v-bnet-start-begin).
 */
export const SIGNED_ACTION_KINDS = ["invite_member", "invite_officer", "member_approve", "self_forget", "unfreeze", "device_pair", "upload", "heartbeat", "consent_grant", "consent_revoke", "member_remove", "freeze", "character_claim", "character_unlink", "character_decide", "bnet_start"] as const;
/** Allowed signer statuses for a signed write (request_nonce.member_statuses): statuses joined by "_". */
export const MEMBER_STATUS_SETS = ["active", "active_pending_suspended", "active_pending"] as const;
/**
 * guard_policy families (member migrations 0003 to 0008, 0012): one per trigger family, versioned. H-07b (0008) adds
 * remove_needs_rank (v1) and request_nonce_guard's version 2 (v1 disabled); hub-v-officer-decide (0012) decide_needs_claim.
 */
export const GUARD_POLICIES = ["guard_policy_rules", "request_nonce_guard", "approve_needs_pending", "oauth_state_guard", "invite_redeem_guard", "pairing_guard", "pair_claim_guard", "upload_claim_guard", "upload_sequence", "upload_throttle", "upload_slot_refresh", "remove_needs_rank", "decide_needs_claim", "replay_revoke_needs_consent", "bnet_verify_needs_active"] as const;
/**
 * Attempt-limiter buckets (H-04c; attempt_counter.bucket since H-04d): failed invite codes, and every OAuth start;
 * "oauth_day" (H-04d fixup 2) holds the oauth bucket's UTC-day budget counters (a bucket of its own, so a day row
 * never shares a primary key with the 15-minute window that also ends at 00:00 UTC). H-04e: "pair" (failed device
 * pairings) and "pair_day" (every pairing attempt, per UTC day).
 * A code_enum, so a new bucket needs no table rebuild.
 */
export const ATTEMPT_BUCKETS = ["invite", "oauth", "oauth_day", "pair", "pair_day"] as const;
/** Whose attempts an attempt_counter row counts: one client address (keyed hash), or the whole guild (zero key). */
export const COUNTER_SCOPES = ["client", "guild"] as const;
/** The Discord scope sets an OAuth start may request (oauth_state.scope_set; src/auth/discord.ts SCOPES). */
export const SCOPE_SETS = ["identify", "identify_linked_roles"] as const;
/**
 * Hub-wide configuration tables (H-04b): no guild_id and no member data, written only by migrations, never by
 * a declared statement (checkStatement refuses them). The tenant-table schema rule exempts exactly these.
 */
export const HUB_CONFIG_TABLES = ["guard_policy"] as const;
/** forget_log actions. */
export const FORGET_ACTIONS = ["requested", "completed", "replayed", "verified"] as const;

const id = (nullable = false): ColumnSpec => ({ class: "id", nullable });
const time = (nullable = false): ColumnSpec => ({ class: "time_ms", nullable });
const version: ColumnSpec = { class: "version", nullable: false };
const hash32: ColumnSpec = { class: "hash32", nullable: false };
const catalogKey: ColumnSpec = { class: "catalog_key", nullable: false };
const subMsNs: ColumnSpec = { class: "sub_ms_ns", nullable: false };
const oneOf = (values: readonly string[]): ColumnSpec => ({ class: "enum", nullable: false, values });
const codeEnum = (values: readonly string[]): ColumnSpec => ({ class: "code_enum", nullable: false, values });

export const COLUMNS = {
  members: {
    guild: { guild_id: id(), status: oneOf(["active", "frozen", "closed"]), created_at: time() },
    member: {
      guild_id: id(),
      member_id: id(),
      role: oneOf(["member", "officer", "owner"]),
      status: oneOf(["pending", "active", "suspended"]),
      discord_id_enc: { class: "ciphertext", nullable: true },
      discord_id_hmac: { class: "discord_hmac", nullable: true },
      role_connection_enc: { class: "ciphertext", nullable: true },
      last_upload_at: time(true),
      created_at: time(),
      updated_at: time(),
      /** H-04d: keyed hash (domain "discord-login") of the Discord ID, for login lookup only; never the raw ID. */
      discord_login_hmac: { class: "discord_hmac", nullable: true },
      /** H-05b1: end of the member's current 15-minute upload/heartbeat slot (member migration 0007); 0 = never taken, free. */
      upload_slot_end: time(),
      /** H-10a (member migration 0010): the 00:00 UTC that ends the member's counted login day; 0 = none yet. */
      login_day_end: time(),
      /** H-10a (member migration 0010): callback logins in that day, at most 6 (CHECK kg_login_member). */
      login_day_n: { class: "count", nullable: false },
    },
    device: {
      guild_id: id(),
      member_id: id(),
      device_id: id(),
      key_alg: oneOf(["ed25519"]),
      public_key: { class: "public_key", nullable: false },
      created_at: time(),
      revoked_at: time(true),
      /** H-05b1: the device's last accepted upload Kitguide-Timestamp, its strict high-water mark (ruling R2). */
      upload_ts: time(true),
    },
    invite: {
      guild_id: id(),
      invite_id: id(),
      code_hash: hash32,
      role: oneOf(["member", "officer"]),
      created_by: id(),
      created_at: time(),
      expires_at: time(),
      redeemed_by: id(true),
      redeemed_at: time(true),
      revoked_at: time(true),
    },
    consent: {
      guild_id: id(),
      member_id: id(),
      consent_group: catalogKey,
      audience: codeEnum(AUDIENCES),
      catalog_version: version,
      section_version: version,
      granted_at: time(),
      revoked_at: time(true),
    },
    contact_consent: {
      guild_id: id(),
      member_id: id(),
      kind: codeEnum(CONTACT_KINDS),
      opted_in_at: time(),
      stopped_at: time(true),
    },
    /** hub-v-claim-data (member migration 0011): a member's character claims; verified_at only when verified, no expiry. */
    character_claim: {
      guild_id: id(),
      member_id: id(),
      char_key: { class: "char_key", nullable: false },
      state: oneOf(["claimed", "verified", "contested", "approved", "rejected"]),
      claimed_at: time(),
      verified_at: time(true),
      decided_at: time(true),
    },
    section: {
      guild_id: id(),
      member_id: id(),
      kind: catalogKey,
      section_version: version,
      catalog_version: version,
      consent_group: catalogKey,
      observed_at: time(),
      received_at: time(),
      refreshed_at: time(),
      expires_at: time(),
      content_hash: hash32,
      body: { class: "section_json", nullable: false },
      /** H-05b1: ns past observed_at's millisecond, so (observed_at, observed_sub_ns) is the exact v1 stamp. */
      observed_sub_ns: subMsNs,
    },
    tombstone: {
      guild_id: id(),
      kind: codeEnum(TOMBSTONE_KINDS),
      key_hash: hash32,
      created_at: time(),
      expires_at: time(),
    },
    guard_policy: {
      policy: codeEnum(GUARD_POLICIES),
      version,
      state: oneOf(["enabled", "disabled"]),
    },
    request_nonce: {
      guild_id: id(),
      member_id: id(),
      device_id: id(),
      request_hash: hash32,
      request_ts: time(),
      action: codeEnum(SIGNED_ACTION_KINDS),
      min_role: oneOf(["member", "officer", "owner"]),
      member_statuses: codeEnum(MEMBER_STATUS_SETS),
      on_freeze: oneOf(["refuse", "allow"]),
      created_at: time(),
      expires_at: time(),
    },
    /**
     * H-04c's per-attempt limiter rows; retired in H-04d: no statement names it. Not emptied (a migration holds no
     * unscoped DML) and not dropped (migrations never DROP). Member migration 0004 added it and was never deployed
     * (no deploy before H-10), so it has no rows outside local D1s; H-04c set each row's expires_at 15 minutes on.
     */
    attempt: {
      attempt_id: { class: "rowid", nullable: false },
      guild_id: id(),
      bucket: codeEnum(ATTEMPT_BUCKETS),
      key_hash: hash32,
      created_at: time(),
      expires_at: time(),
    },
    /** H-04d: the attempt limiter's counters, one per (guild, bucket, fixed window, client or guild). */
    attempt_counter: {
      guild_id: id(),
      bucket: codeEnum(ATTEMPT_BUCKETS),
      expires_at: time(),
      scope: oneOf(COUNTER_SCOPES),
      key_hash: hash32,
      created_at: time(),
      n: { class: "count", nullable: false },
      n_limit: { class: "limit", nullable: false },
    },
    oauth_state: {
      guild_id: id(),
      state_hash: hash32,
      browser_hash: hash32,
      invite_id: id(true),
      scope_set: oneOf(SCOPE_SETS),
      created_at: time(),
      expires_at: time(),
    },
    /** H-04d: one live device pairing code per member (keyed hash only). */
    pairing: {
      guild_id: id(),
      member_id: id(),
      code_hash: hash32,
      created_at: time(),
      expires_at: time(),
    },
    /** H-04e: the pair guard's carrier, written and deleted in the same pair batch (empty at rest). */
    pair_claim: {
      guild_id: id(),
      member_id: id(),
      code_hash: hash32,
      device_id: id(),
      created_at: time(),
    },
    /** H-05b1: the upload's consent and newest-wins carrier, offered per section and never stored (empty at rest). */
    upload_claim: {
      guild_id: id(),
      member_id: id(),
      kind: catalogKey,
      consent_group: catalogKey,
      catalog_version: version,
      section_version: version,
      observed_at: time(),
      observed_sub_ns: subMsNs,
      created_at: time(),
    },
    /**
     * H-07c (member migration 0009; Kitguide Lead ruling 2026-12-06 5:38 AM CT, review 1 High 1): the scheduled replay's
     * per-guild member cursor, at most one row per guild. resume_at is the hash position (hashPosition in
     * src/forget/replay.ts) of the first member a deferred tick did not finish; the next tick resumes there. Deleted when a
     * guild's pass finishes. Guild cursor state: no member id, no whole hash.
     */
    replay_cursor: {
      guild_id: id(),
      resume_at: { class: "hash_position", nullable: false },
      updated_at: time(),
    },
    audit: {
      audit_id: { class: "rowid", nullable: false },
      guild_id: id(),
      at: time(),
      actor_member_id: id(true),
      action: codeEnum(AUDIT_ACTIONS),
      subject_member_id: id(true),
    },
  },
  forget_log: {
    forget_event: {
      event_id: { class: "rowid", nullable: false },
      receipt_id: id(),
      guild_key_hash: hash32,
      member_key_hash: hash32,
      action: oneOf(FORGET_ACTIONS),
      at: time(),
      /**
       * H-07a (forget_log migration 0002; Kitguide Lead Q1): NULL is a full-member forget; a catalog key is the one
       * consent group turned off. Never a hub id (its CHECK refuses exactly 32 lowercase hex) or a Discord ID.
       */
      consent_group: { class: "catalog_key", nullable: true },
    },
  },
} as const satisfies Record<"members" | "forget_log", Record<string, Record<string, ColumnSpec>>>;

export type DbName = keyof typeof COLUMNS;
export type MemberTable = keyof (typeof COLUMNS)["members"];

/** TEXT classes. Anything else stored as TEXT is refused by the schema test. */
export const TEXT_CLASSES: readonly ColumnClass[] = ["id", "enum", "code_enum", "catalog_key", "section_json", "char_key"];

/** Retention (RULINGS #3): a section expires at most 30 days after its last successful upload or heartbeat. */
export const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
/** Largest stored section body, in UTF-8 bytes (formats/guildhub/v1 catalog max_bytes). */
export const MAX_SECTION_BYTES = 262144;
