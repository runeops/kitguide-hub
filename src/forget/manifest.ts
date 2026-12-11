// Forget manifest (H-03): every member-D1 table, the columns that name a member, and its D-025 Discord
// columns. H-07's purge and verifier walk this list (MODULE rule 12: a verifier over every table, including
// encrypted Discord IDs and linked-role connections). scripts/check-forget-manifest.mjs (CI) fails when a
// migrated table is missing here, a listed table is gone, or a member key or Discord column is unlisted.
// The forget_log D1 is not listed: it is never restored, never trimmed, and holds hashed keys only.

export type ForgetAction =
  /** Forget deletes every row where any memberKeys column equals the member (Discord columns go with it). */
  | "delete_rows"
  /** Hashed keys only; forget adds rows here (stale-upload block) and never reads a member id from it. */
  | "keep_hashed"
  /** Guild-level row; holds no member data. */
  | "no_member_data";

export interface ForgetTable {
  readonly action: ForgetAction;
  readonly memberKeys: readonly string[];
  readonly discordColumns: readonly string[];
  readonly note: string;
}

export const FORGET_MANIFEST = {
  guild: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "The guild row: id, status, time. No member data.",
  },
  member: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: ["discord_id_enc", "discord_id_hmac", "role_connection_enc", "discord_login_hmac"],
    note: "Deleting the row deletes the encrypted Discord ID, its lookup hash and the linked-role connection (D-025), and (H-04d) the keyed login hash of the Discord ID.",
  },
  device: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "Device public keys, and (H-05b1) the device's last accepted upload timestamp. Also removed by ON DELETE CASCADE from member.",
  },
  invite: {
    action: "delete_rows",
    memberKeys: ["created_by", "redeemed_by"],
    discordColumns: [],
    note: "Invites the member created or redeemed.",
  },
  consent: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "Share consents. Also removed by ON DELETE CASCADE from member. Revoking, re-versioning or deleting a consent row deletes the sections it no longer covers (member migration 0002 triggers).",
  },
  contact_consent: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "Per-kind contact opt-ins (D-025). Also removed by ON DELETE CASCADE from member.",
  },
  character_claim: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "hub-v-claim-data (member migration 0011): the member's character claims: one opaque character key, a state, the claim time and, once verified, the verified date (and an officer decision's date). No raw profile data and no expiry: forget deletes them. Also removed by ON DELETE CASCADE from member.",
  },
  section: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "Latest-only shared sections (D-024), with the exact stamp (H-05b1: observed_at ms plus observed_sub_ns). Also removed by ON DELETE CASCADE from member, and with their consent group when it is revoked (migration 0002). H-07c: deleted at expiry, 30 days after the last successful upload or heartbeat, by the scheduled purge (src/forget/purge.ts sectionExpire).",
  },
  tombstone: {
    action: "keep_hashed",
    memberKeys: [],
    discordColumns: [],
    note: "Hashed keys only. H-07b: a full-member forget adds one member tombstone (a keyed hash of the member id, lookup domain member-tombstone; created at the forget, expiring RETENTION_MS (30 days) later), its one residue; a stale upload from the forgotten member's device is refused because the device row is gone (401 auth_invalid). Expired rows are trimmed here (H-07c), never in forget_log. H-04b adds refused_request rows (a keyed hash of a signed request refused under a freeze, so its audit row is written once; H-05b1 ruling F4, extended to uploads in H-05b2: a refused heartbeat's or upload's row is instead a keyed hash of its device and 15-minute window index, shared by both, expiring when the window ends, so they are audited once per device per window). H-04d fixup 2 adds budget_lockout rows (a plain digest of the day budget's bucket and UTC day, so the guild's start_budget_exhausted audit row is written once a day; no member, client or request data).",
  },
  guard_policy: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "H-04b hub configuration: one versioned on/off row per trigger family (member migration 0003). No guild or member data.",
  },
  request_nonce: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "H-04b: one row per accepted signed write (signer's member and device id, a keyed hash of the signed canonical string, its timestamp and requirements; no signature or body). Expires 15 minutes after acceptance; each signed write of the signer trims at most NONCE_TRIM_CAP (1) of its expired rows, oldest first (H-05b2 fixup 2: along request_nonce_device_ts, rows read flat in the backlog). Under sustained writes the expired backlog rotates oldest-first but does not shrink, and rows of a member who stops writing stay; both are expired and inert until forget or the backlog purge handed to H-10 (Kitguide Lead ruling 2026-12-04 10:33 AM CT #3). Device-linked: also removed by ON DELETE CASCADE from device (and so from member).",
  },
  attempt: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "H-04c attempt limiter rows: a keyed hash of a client address (never the address), a bucket and times. Retired in H-04d: no statement writes or reads it. It is not emptied (a migration holds no unscoped DML) and stays (migrations never DROP); member migration 0004 added it and was never deployed (no deploy before H-10), so it has no rows outside local D1s, and H-04c set each row's expires_at 15 minutes after its attempt. Not linked to any member, so forget has nothing to find here.",
  },
  attempt_counter: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "H-04d attempt limiter: per guild, bucket and fixed window (15 minutes; fixup 2: the oauth_day bucket's UTC day), one count per client (H-04e: an IPv4 address or an IPv6 /64; keyed by a keyed hash of it, never the address or prefix) and one for the guild (zero key), with the limit and times. Not linked to any member, so forget has nothing to find here. Lives until its window ends (at most 1 day after its first attempt, by CHECK); later reservations in the same guild and bucket delete ended windows' rows, at most CLEANUP_CAP (1) per bucket per reservation (fixup 2), and H-07's purge takes those of an idle guild.",
  },
  oauth_state: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "H-04c OAuth start: keyed hashes of the state and of the browser-binding cookie, the invite id an enroll checked (an invite, not a member), the scope set and times. No member key and no Discord data. At most 10 minutes; single use (H-04d's callback deletes it); each start trims its guild's expired rows, at most CLEANUP_CAP (2) per start (fixup 2).",
  },
  pairing: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "H-04d device pairing code: a keyed hash of the member's one live code and its times (at most 10 minutes). No Discord data. Also removed by ON DELETE CASCADE from member; H-04e's pair route takes it.",
  },
  pair_claim: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "H-04e pair guard carrier: the member id, the typed code's keyed hash, the new device id and a time. Written and deleted inside the same pair batch, so it is empty at rest. No Discord data. Also removed by ON DELETE CASCADE from member.",
  },
  upload_claim: {
    action: "delete_rows",
    memberKeys: ["member_id"],
    discordColumns: [],
    note: "H-05b1 upload carrier: the member id, a section kind, its consent group and versions, the section's stamp and a time. Offered once per uploaded section and never stored (member migration 0007's guard ends in RAISE(IGNORE)), and cleared by the same upload batch, so it is empty at rest. No Discord data. Also removed by ON DELETE CASCADE from member.",
  },
  replay_cursor: {
    action: "no_member_data",
    memberKeys: [],
    discordColumns: [],
    note: "H-07c (member migration 0009; Kitguide Lead ruling 2026-12-06 5:38 AM CT): the scheduled replay's per-guild member cursor, guild cursor state. At most one row per guild: a position in keyed-hash order (0..65535, the first two bytes of a keyed hash; never a member id or a whole hash) and a time. Written when a tick defers mid-guild, deleted when the guild's pass finishes. Nothing of a member to forget here.",
  },
  audit: {
    action: "delete_rows",
    memberKeys: ["actor_member_id", "subject_member_id"],
    discordColumns: [],
    note: "Audit rows naming the member as actor or subject. Rows with neither (H-04d fixup 2's start_budget_exhausted; H-07b's forget_complete: the action, guild and time only) hold no member data and stay.",
  },
} as const satisfies Record<string, ForgetTable>;

export type ForgetManifest = Readonly<Record<string, ForgetTable>>;
