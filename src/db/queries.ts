// Named, pre-declared member-D1 statements (H-03). src/db/tenant.ts runs these and nothing else.
// Dialect (checked by checkStatement in tenant.ts when the module loads, and by test/unit/queries.test.ts):
// one table, `?` binds only, no string literals, OR, NOT, CASE, BETWEEN, JOIN or `*`, and no sub-selects except
// INSERT … SELECT from one table and CONSENT_GUARD (both below); no arithmetic except a counter step, the whole SET
// assignment `c = c + 1` or `c = c - 1` on a count column (H-04d, the attempt counters); `guild_id = ?`
// (and a member-scope `member_id = ?`) must be a top-level AND conjunct of the WHERE clause. `binds` names
// each `?` in order and must match the column it is compared with or inserted into. `guild_id` always comes from the
// TenantContext; so does `member_id`, which only `scope: "member"` statements may bind. Every statement is
// guild-scoped, and every write to a member-owned table (one with a member_id column) is member-scoped.
//
// Time (fixup 1): a bind named `now` sits at a time column and is bound by the tenant layer from its injected
// clock (src/time.ts), never from params. Every time comparison in a WHERE (`expires_at > ?`) must bind `now`.
//
// Consent and expiry (fixup 1; KITGUIDE §2, MODULE rules 7 and 12): shared sections exist and are seen only
// under an active share consent for the same group and versions, and only until they expire.
//   * A section is written only by INSERT … SELECT from its member's active consent row (revoked_at IS NULL)
//     matching the bound group and versions, so with no such row it writes 0 rows (callers check rowsWritten).
//   * Every read and every refresh of a section ends its WHERE with `expires_at > ?` (now) AND CONSENT_GUARD.
//   * Turning a group off deletes that member's sections in the group in the same statement (trigger, member
//     migration 0002). H-07a's POST /v1/consent/revoke (src/routes/consent.ts) runs consentRevoke in its one
//     signedBatch [requestNonceInsert, consentRevoke, auditInsert, requestNonceTrim], after a consentList pre-read,
//     between a forget_log `requested` append and a `completed` one (forget_log is a separate D1; option B).
// Signed writes (H-04b; src/auth/device-key.ts): every state-changing signed request is one batch
// [requestNonceInsert, ...route writes, requestNonceTrim]. requestNonceInsert is the guard (member migration
// 0003's trigger re-checks the signer in that transaction); requestNonceTrim is the only DELETE before H-07.
// guard_policy (a hub config table) is never named here: only migrations write it.
// Attempt limiter and OAuth start (H-04c; src/auth/rate-limit.ts, src/routes/enroll.ts). H-04d fixup 0: counter
// rows (member migration 0005's attempt_counter), O(1) rows per request. A reservation is one batch [per bucket:
// attemptCount for the client, attemptCount for the guild; then attemptCountTrim per bucket]. attemptCount is an
// upsert that adds 1 to the window's counter and binds the scope's limit; the table's named CHECKs abort the batch
// when a counter would pass its limit (kg_limit_client, kg_limit_guild), so a refused attempt is never counted.
// attemptUncount gives an invite slot back (client and guild, never below 0). An OAuth start's one state batch is
// [oauthStatePut, (attemptUncount x2), oauthStateTrim]; member migration 0004's trigger on oauth_state re-checks
// the guild and the invite inside it. H-04c's attempt table is retired: no statement names it.
// OAuth callback (H-04d; src/routes/oauth-callback.ts): oauthStateGet is the pre-read and oauthStateTake the single
// use take (state hash, browser hash and expiry in its WHERE; callers require changes = 1), the named W1 exception
// before the Discord call. Then one batch: enroll [memberEnroll, inviteRedeem, auditInsert (invite_redeem: member
// migration 0005's guard), auditInsert, (memberLinkDiscord, contactOptIn, auditInsert x2), pairingPut (guarded)];
// login [pairingPut (guarded), (memberLinkDiscord, contactOptIn, auditInsert x2), memberLoginCount, memberLoginRoll
// (H-10a)]. These trims and oauthStateTake are the only DELETEs besides requestNonceTrim before H-07 (the invite slot's release is an UPDATE).
// attemptCountTrim's and oauthStateTrim's WHERE is a range on a primary-key or index prefix ending in expires_at, so
// each reads only the expired rows it deletes (oauth_state's index is member migration 0005's).
// H-04d fixup 2 (Kitguide Lead ruling 2026-12-03 4:37 PM CT): the oauth bucket also has a UTC-day budget, counted
// in the same reservation batch under the bucket "oauth_day" (all client counters first, then all guild counters,
// then the trims). Both trims end in `LIMIT ?` (bound to CLEANUP_CAP), so one batch deletes a bounded number of
// rows however large the backlog. attemptCountGet is the refusal's follow-up read (which budget refused). A refusal
// by a full guild day budget writes one audit row per guild and UTC day: [tombstoneAdd (budget_lockout, keyed by
// bucket and day), auditInsert (start_budget_exhausted, no actor or subject)], its own batch after the abort.
// Device pairing (H-04e; src/routes/pair.ts): pairingFind is the pre-read; then one batch [pairClaim (member
// migration 0006's guard), pairingTake, deviceRevokeAll, deviceInsert, requestNonceInsert (device_pair), auditInsert,
// attemptUncount x2, pairClaimClear]. pairingTake and pairClaimClear are DELETEs scoped to the member.
// Upload (H-05b1; src/routes/upload.ts commitUpload, mounted by H-05b2's POST /v1/upload): one signedBatch("upload")
// with no deciding pre-read [deviceUploadMark, requestNonceInsert, uploadClaim x N, sectionStore x N, memberUploadSlot,
// uploadClaimClear, sectionReceipt, requestNonceTrim] (H-05b2 fixup 2: the device mark, a declared replay statement,
// precedes the guard, as in the route's probe; REPLAY_STATEMENTS in src/auth/device-key.ts). Member migration 0007's triggers decide inside it: the device's
// timestamp high-water mark (deviceUploadMark), consent and newest-wins (uploadClaim, never stored), the 15-minute
// slot (memberUploadSlot), and the slot's refresh of the member's other live, covered sections. The heartbeat
// (commitHeartbeat, mounted by H-05c) is [requestNonceInsert, memberHeartbeatSlot, requestNonceTrim]: the same
// throttle trigger fires on memberHeartbeatSlot, so in a used slot the whole batch rolls back (zero rows, the replay
// row included) and commitHeartbeat answers the refusal as a no-op success (Kitguide Lead rulings F1/F2).
// uploadClaimClear is a DELETE scoped to the member (the claim table is empty at rest).
// Own-data read (H-06a; src/routes/me.ts, GET /v1/me): SELECTs only, no batch [deviceFind, guildGet, memberGet,
// sectionListMember, consentList], every one scoped to the verified signer's guild and member. H-06b adds
// [contactList, memberDiscordLinked] (a 0/1 count, never the Discord columns themselves).
// Guild addon matrix (H-06b; src/routes/read.ts, GET /v1/guild/addons): SELECTs only, no batch [deviceFind, guildGet,
// memberGet, memberListStatus, sectionMatrixGuild], the last two guild-scoped to the verified signer's guild.
// Full-member forget (H-07b; src/routes/forget.ts POST /v1/me/forget and POST /v1/admin/members/remove, both through
// src/forget/member.ts memberForgetCalls): the *Forget statements below delete every row that names the forgotten
// member in any member key of a FORGET_MANIFEST delete_rows table, inside the one signedBatch, always in the signer's
// guild. Member-keyed tables are member-scoped to the forgotten member (the batch context, or the subject of an
// officer removal); invite (created_by, redeemed_by) and audit (actor, subject) bind the forgotten member's id as an
// ordinary id param in a guild-scoped statement. The member row goes last, with its Discord columns (D-025).
// Replay and the expiry purge (H-07c; src/forget/replay.ts, src/forget/purge.ts, run by the Worker's scheduled
// handler): memberListAll lists a guild's members (replay hashes each id and looks its forget_log events up); replay
// re-applies a forget with memberForgetCalls, or a group-off with [consentRevokeReplay, auditInsert] (review 1 Medium 1:
// the revoke re-checks, in that batch, that the consent is still the grant the pre-read judged older than the forget);
// replayCursorGet / Put / Clear keep the scheduled replay's per-guild member cursor (member migration 0009, review 1
// High 1). The purge is one batch
// per guild [sectionExpire, tombstoneExpire, attemptCountTrim per bucket, oauthStateTrim], each `expires_at <= now`
// and LIMIT-bounded. Three of these are the "system" scope, the one narrow, allowlisted exception to guild and member
// scoping (checkSystem in src/db/tenant.ts; ADR 0001 "System scope (H-07c)"):
//   * the guild cursor guildPageFirst / guildPageAfter (SELECT guild_id FROM guild [WHERE guild_id > ?] ORDER BY
//     guild_id LIMIT ?), run only through Tenant.guildPage, so the scheduled job can visit every guild;
//   * sectionExpire, a guild-scoped DELETE of expired rows of a member-owned table without a member scope: exactly
//     DELETE FROM t WHERE guild_id = ? AND expires_at <= ? (now) LIMIT ?, for an allowlisted t (SYSTEM_EXPIRY_TABLES:
//     section only). request_nonce is never system scope (its backlog purge is H-10's).
// Character claims (hub-v-claim-data; member migration 0011): characterClaimPut (insert or ignore: it never overwrites a
// row), characterClaimList (the member's own rows) and characterClaimForget (in memberForgetCalls). Nothing else calls
// them yet; the claim route, its transitions and the officer reads come with the slices that use them. hub-v-claim-routes:
// src/routes/characters.ts adds characterClaimDrop (one unlisted key) and calls Put, List and Forget (unlink).
// hub-v-officer-queue adds characterClaimGuild (the guild's rows, guild-scoped; the officer queue filters in code).
// hub-v-officer-decide adds characterClaimKey (one key's rows in the guild, guild-scoped: the decide's holder pre-read)
// and characterClaimDecide (member-scoped to the claimant; the officer decide batch, guarded by member migration 0012).
// hub-v-bnet-callback adds characterClaimVerify and characterClaimVerifyRejected (own rows, in the batch member migration 0014
// guards, ending in characterClaimList); characterClaimKey also returns decided_at, which the rejected row's UPDATE pins.
// Measured rows read/written per statement: docs/budget-rows.json.

export type Scope = "guild" | "member" | "system";

export interface Statement {
  readonly scope: Scope;
  readonly sql: string;
  readonly binds: readonly string[];
}

/**
 * The one sub-select the dialect allows: a fixed, bind-free text the checker strips before parsing. It may only
 * be the last top-level WHERE conjunct of a read or refresh of `section` (checkStatement enforces where).
 */
export const CONSENT_GUARD =
  "EXISTS (SELECT 1 FROM consent WHERE consent.guild_id = section.guild_id AND consent.member_id = section.member_id AND consent.consent_group = section.consent_group AND consent.catalog_version = section.catalog_version AND consent.section_version = section.section_version AND consent.revoked_at IS NULL)";

export const QUERIES = {
  guildInsert: {
    scope: "guild",
    sql: "INSERT INTO guild (guild_id, status, created_at) VALUES (?, ?, ?)",
    binds: ["guild_id", "status", "created_at"],
  },
  guildGet: {
    scope: "guild",
    sql: "SELECT guild_id, status, created_at FROM guild WHERE guild_id = ?",
    binds: ["guild_id"],
  },
  /** hub-h-guild-freeze-routes: the officer freeze / unfreeze, inside signedBatch (the guild is the batch context's). */
  guildSetStatus: {
    scope: "guild",
    sql: "UPDATE guild SET status = ? WHERE guild_id = ?",
    binds: ["status", "guild_id"],
  },

  memberInsert: {
    scope: "member",
    sql: "INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "role", "status", "created_at", "updated_at"],
  },
  /** H-04d enroll: a pending member holding only the keyed login hash of its Discord ID (no raw ID). */
  memberEnroll: {
    scope: "member",
    sql: "INSERT INTO member (guild_id, member_id, role, status, discord_login_hmac, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "role", "status", "discord_login_hmac", "created_at", "updated_at"],
  },
  /** H-04d: the callback's pre-read (chooses already_enrolled / not_enrolled; the batch decides). */
  memberFindByLogin: {
    scope: "guild",
    sql: "SELECT member_id, role, status FROM member WHERE guild_id = ? AND discord_login_hmac = ?",
    binds: ["guild_id", "discord_login_hmac"],
  },
  memberGet: {
    scope: "member",
    sql: "SELECT member_id, role, status, last_upload_at, upload_slot_end, created_at, updated_at FROM member WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  memberSetDiscord: {
    scope: "member",
    sql: "UPDATE member SET discord_id_enc = ?, discord_id_hmac = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["discord_id_enc", "discord_id_hmac", "updated_at", "guild_id", "member_id"],
  },
  memberSetRoleConnection: {
    scope: "member",
    sql: "UPDATE member SET role_connection_enc = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["role_connection_enc", "updated_at", "guild_id", "member_id"],
  },
  /**
   * H-04d linked-roles opt-in (D-025): the encrypted Discord ID, its lookup hash and the encrypted role-connection
   * token, set together in one statement (0001's CHECKs tie them).
   */
  memberLinkDiscord: {
    scope: "member",
    sql: "UPDATE member SET discord_id_enc = ?, discord_id_hmac = ?, role_connection_enc = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["discord_id_enc", "discord_id_hmac", "role_connection_enc", "updated_at", "guild_id", "member_id"],
  },
  memberGetDiscord: {
    scope: "member",
    sql: "SELECT discord_id_enc, role_connection_enc FROM member WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  /**
   * H-06b GET /v1/me: whether the member has a Discord ID stored, as a count of 0 or 1 (0001's CHECK ties the
   * ciphertext and its lookup hash together, so either one decides). Only the count leaves the database: the hash,
   * the ciphertext and the role-connection token never enter the response path.
   */
  memberDiscordLinked: {
    scope: "member",
    sql: "SELECT count(discord_id_hmac) AS discord_linked FROM member WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  /**
   * H-06b GET /v1/guild/addons: the guild's members with `status` (bound to "active"), at most `limit`
   * (MATRIX_LIMIT in src/routes/read.ts). Only an active member's sections are listed in the matrix. The route
   * fails closed (500 matrix_too_large) if this read hits the cap, rather than omit a live sharer.
   */
  memberListStatus: {
    scope: "guild",
    sql: "SELECT member_id FROM member WHERE guild_id = ? AND status = ? LIMIT ?",
    binds: ["guild_id", "status", "limit"],
  },
  memberFindByDiscord: {
    scope: "guild",
    sql: "SELECT member_id, role, status FROM member WHERE guild_id = ? AND discord_id_hmac = ?",
    binds: ["guild_id", "discord_id_hmac"],
  },
  memberSetStatus: {
    scope: "member",
    sql: "UPDATE member SET status = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["status", "updated_at", "guild_id", "member_id"],
  },
  /**
   * H-05b1 upload batch: take the member's 15-minute slot. member migration 0007's member_upload_throttle_v1 aborts
   * (kg_upload_throttle) while the last slot has not ended; member_slot_refresh_v1 refreshes the member's other live,
   * covered sections at `now` (updated_at). upload_slot_end is the caller's now + UPLOAD_SLOT_MS.
   */
  memberUploadSlot: {
    scope: "member",
    sql: "UPDATE member SET last_upload_at = ?, upload_slot_end = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["now", "upload_slot_end", "now", "guild_id", "member_id"],
  },
  /**
   * H-05b1 heartbeat (mounted by H-05c): take the member's slot. member migration 0007's member_upload_throttle_v1 fires
   * on it too and aborts (kg_upload_throttle) while the last slot has not ended at `now` (updated_at), rolling back the
   * whole heartbeat batch, nonce row included: commitHeartbeat answers that as a no-op success (rulings F1/F2). A slot
   * that ended, or was never taken (0, migration 0007's default, e.g. a member whose sections were carried forward from
   * before it), is free: member_slot_refresh_v1 refreshes the member's live, covered sections at `now`, never an
   * expired or uncovered one.
   */
  memberHeartbeatSlot: {
    scope: "member",
    sql: "UPDATE member SET upload_slot_end = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["upload_slot_end", "now", "guild_id", "member_id"],
  },
  /** H-10a login day, first: +1 in the member's live UTC day; past 6, 0010's CHECK kg_login_member aborts the batch. */
  memberLoginCount: {
    scope: "member",
    sql: "UPDATE member SET login_day_n = login_day_n + 1 WHERE guild_id = ? AND member_id = ? AND login_day_end > ?",
    binds: ["guild_id", "member_id", "now"],
  },
  /** H-10a, second: an ended day (0 included) restarts at 1, ending at the next 00:00 UTC; exactly one of the two changes the row. */
  memberLoginRoll: {
    scope: "member",
    sql: "UPDATE member SET login_day_n = ?, login_day_end = ? WHERE guild_id = ? AND member_id = ? AND login_day_end <= ?",
    binds: ["login_day_n", "login_day_end", "guild_id", "member_id", "now"],
  },
  /** H-03; no route uses it (uploads take the slot with memberUploadSlot). member migration 0007's throttle applies to it too. */
  memberMarkUpload: {
    scope: "member",
    sql: "UPDATE member SET last_upload_at = ?, updated_at = ? WHERE guild_id = ? AND member_id = ?",
    binds: ["last_upload_at", "updated_at", "guild_id", "member_id"],
  },

  deviceInsert: {
    scope: "member",
    sql: "INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "device_id", "key_alg", "public_key", "created_at"],
  },
  deviceGet: {
    scope: "member",
    sql: "SELECT device_id, key_alg, public_key, created_at FROM device WHERE guild_id = ? AND member_id = ? AND device_id = ? AND revoked_at IS NULL",
    binds: ["guild_id", "member_id", "device_id"],
  },
  /** Signed-request pre-read: the unrevoked device a Kitguide-Device header names (unique per guild). */
  deviceFind: {
    scope: "guild",
    sql: "SELECT member_id, public_key FROM device WHERE guild_id = ? AND device_id = ? AND revoked_at IS NULL",
    binds: ["guild_id", "device_id"],
  },
  /**
   * H-04e GET /v1/devices/me: the device a Kitguide-Device header names, revoked or not (unique per guild), so a
   * revoked device can still prove its key and learn it is revoked. revoked_at is read, never returned.
   */
  deviceStatus: {
    scope: "guild",
    sql: "SELECT member_id, public_key, revoked_at FROM device WHERE guild_id = ? AND device_id = ?",
    binds: ["guild_id", "device_id"],
  },
  /** H-04e pair batch: revoke every unrevoked device of the member (one device per member). */
  deviceRevokeAll: {
    scope: "member",
    sql: "UPDATE device SET revoked_at = ? WHERE guild_id = ? AND member_id = ? AND revoked_at IS NULL",
    binds: ["now", "guild_id", "member_id"],
  },
  /**
   * H-05b1 upload batch: the signing device's strict timestamp high-water mark (ruling R2). member migration 0007's
   * device_upload_sequence_v1 aborts (kg_upload_sequence) unless upload_ts is after the mark. H-05b2 fixup 2: a declared
   * replay statement, run just BEFORE the guard in the batch and the probe, so a below-mark replay answers auth_replayed
   * before the guard's codes; revoked_at IS NULL keeps a revoked device's answer the guard's auth_invalid.
   */
  deviceUploadMark: {
    scope: "member",
    sql: "UPDATE device SET upload_ts = ? WHERE guild_id = ? AND member_id = ? AND device_id = ? AND revoked_at IS NULL",
    binds: ["upload_ts", "guild_id", "member_id", "device_id"],
  },
  deviceRevoke: {
    scope: "member",
    sql: "UPDATE device SET revoked_at = ? WHERE guild_id = ? AND member_id = ? AND device_id = ? AND revoked_at IS NULL",
    binds: ["revoked_at", "guild_id", "member_id", "device_id"],
  },

  inviteInsert: {
    scope: "guild",
    sql: "INSERT INTO invite (guild_id, invite_id, code_hash, role, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "invite_id", "code_hash", "role", "created_by", "created_at", "expires_at"],
  },
  inviteFindByCode: {
    scope: "guild",
    sql: "SELECT invite_id, role, expires_at, redeemed_at, revoked_at FROM invite WHERE guild_id = ? AND code_hash = ?",
    binds: ["guild_id", "code_hash"],
  },
  /** H-04d: the callback's pre-read of the state's invite (role; liveness only chooses the error code). */
  inviteGet: {
    scope: "guild",
    sql: "SELECT role, expires_at, redeemed_at, revoked_at FROM invite WHERE guild_id = ? AND invite_id = ?",
    binds: ["guild_id", "invite_id"],
  },
  inviteRedeem: {
    scope: "guild",
    sql: "UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE guild_id = ? AND invite_id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
    binds: ["redeemed_by", "now", "guild_id", "invite_id", "now"],
  },

  consentGrant: {
    scope: "member",
    sql: "INSERT INTO consent (guild_id, member_id, consent_group, audience, catalog_version, section_version, granted_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (guild_id, member_id, consent_group) DO UPDATE SET audience = excluded.audience, catalog_version = excluded.catalog_version, section_version = excluded.section_version, granted_at = excluded.granted_at, revoked_at = NULL",
    binds: ["guild_id", "member_id", "consent_group", "audience", "catalog_version", "section_version", "granted_at"],
  },
  consentRevoke: {
    scope: "member",
    sql: "UPDATE consent SET revoked_at = ? WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL",
    binds: ["revoked_at", "guild_id", "member_id", "consent_group"],
  },
  consentList: {
    scope: "member",
    sql: "SELECT consent_group, audience, catalog_version, section_version, granted_at, revoked_at FROM consent WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },

  contactOptIn: {
    scope: "member",
    sql: "INSERT INTO contact_consent (guild_id, member_id, kind, opted_in_at) VALUES (?, ?, ?, ?) ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET opted_in_at = excluded.opted_in_at, stopped_at = NULL",
    binds: ["guild_id", "member_id", "kind", "opted_in_at"],
  },
  contactStop: {
    scope: "member",
    sql: "UPDATE contact_consent SET stopped_at = ? WHERE guild_id = ? AND member_id = ? AND kind = ? AND stopped_at IS NULL",
    binds: ["stopped_at", "guild_id", "member_id", "kind"],
  },
  contactList: {
    scope: "member",
    sql: "SELECT kind, opted_in_at, stopped_at FROM contact_consent WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  characterClaimPut: {
    scope: "member",
    sql: "INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (guild_id, member_id, char_key) DO NOTHING",
    binds: ["guild_id", "member_id", "char_key", "state", "claimed_at"],
  },
  /** hub-v-claim-routes: one stored key the member no longer lists (any state), in the claim batch. */
  characterClaimDrop: {
    scope: "member",
    sql: "DELETE FROM character_claim WHERE guild_id = ? AND member_id = ? AND char_key = ?",
    binds: ["guild_id", "member_id", "char_key"],
  },
  characterClaimList: {
    scope: "member",
    sql: "SELECT char_key, state, claimed_at, verified_at FROM character_claim WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  /** hub-v-officer-queue: every claim of the guild (the dialect has no IN or OR); GET /v1/admin/characters filters. */
  characterClaimGuild: {
    scope: "guild",
    sql: "SELECT member_id, char_key, state, claimed_at FROM character_claim WHERE guild_id = ? LIMIT ?",
    binds: ["guild_id", "limit"],
  },
  /** hub-v-officer-decide: the guild's rows of one key (at most one verified or approved: migration 0011's holder index). */
  characterClaimKey: {
    scope: "guild",
    sql: "SELECT member_id, state, decided_at FROM character_claim WHERE guild_id = ? AND char_key = ? LIMIT ?",
    binds: ["guild_id", "char_key", "limit"],
  },
  /**
   * hub-v-officer-decide: the officer's decision on one claim, only while it is undecided. Binds name columns, so a second
   * `state = ?` would take the new state; migration 0011's CHECKs make "verified_at IS NULL AND decided_at IS NULL"
   * exactly "claimed or contested", so a concurrent decision is never overwritten (0 changes); member migration 0012's
   * audit trigger then aborts the batch.
   */
  characterClaimDecide: {
    scope: "member",
    sql: "UPDATE character_claim SET state = ?, decided_at = ? WHERE guild_id = ? AND member_id = ? AND char_key = ? AND verified_at IS NULL AND decided_at IS NULL",
    binds: ["state", "decided_at", "guild_id", "member_id", "char_key"],
  },
  /** hub-v-bnet-callback: a claimed or contested own row (0011's CHECKs: both NULL) -> verified (verified_at now) or contested (NULL). */
  characterClaimVerify: {
    scope: "member",
    sql: "UPDATE character_claim SET state = ?, verified_at = ? WHERE guild_id = ? AND member_id = ? AND char_key = ? AND verified_at IS NULL AND decided_at IS NULL",
    binds: ["state", "verified_at", "guild_id", "member_id", "char_key"],
  },
  /** hub-v-bnet-callback: the rejected own row the pre-read saw (decided_at pinned, so never an approved row) -> verified or contested. */
  characterClaimVerifyRejected: {
    scope: "member",
    sql: "UPDATE character_claim SET state = ?, verified_at = ?, decided_at = NULL WHERE guild_id = ? AND member_id = ? AND char_key = ? AND decided_at = ?",
    binds: ["state", "verified_at", "guild_id", "member_id", "char_key", "decided_at"],
  },

  sectionUpsert: {
    scope: "member",
    sql: `INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) SELECT guild_id, member_id, ?, section_version, catalog_version, consent_group, ?, ?, ?, ?, ?, ? FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET section_version = excluded.section_version, catalog_version = excluded.catalog_version, consent_group = excluded.consent_group, observed_at = excluded.observed_at, received_at = excluded.received_at, refreshed_at = excluded.refreshed_at, expires_at = excluded.expires_at, content_hash = excluded.content_hash, body = excluded.body`,
    binds: ["kind", "observed_at", "now", "now", "expires_at", "content_hash", "body", "guild_id", "member_id", "consent_group", "catalog_version", "section_version"],
  },
  sectionHeartbeat: {
    scope: "member",
    sql: `UPDATE section SET refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ? AND expires_at > ? AND ${CONSENT_GUARD}`,
    binds: ["now", "expires_at", "guild_id", "member_id", "now"],
  },
  /**
   * H-05b1 upload batch, after this section's uploadClaim: the section from its member's active consent row (0 rows
   * without one; the claim has already aborted the batch in that case). The claim deleted any stored row that was
   * expired, under other versions, or not newer, so a conflict means a strictly newer, live row survived: kept_newer,
   * and only its expiry is refreshed (body, hash, stamp and received_at stay).
   */
  sectionStore: {
    scope: "member",
    sql: "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, observed_sub_ns, received_at, refreshed_at, expires_at, content_hash, body) SELECT guild_id, member_id, ?, section_version, catalog_version, consent_group, ?, ?, ?, ?, ?, ?, ? FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL ON CONFLICT (guild_id, member_id, kind) DO UPDATE SET refreshed_at = excluded.refreshed_at, expires_at = excluded.expires_at",
    binds: ["kind", "observed_at", "observed_sub_ns", "now", "now", "expires_at", "content_hash", "body", "guild_id", "member_id", "consent_group", "catalog_version", "section_version"],
  },
  /** H-05b1 upload batch: the read-back the receipt is built from (the member's live, covered sections, as stored). */
  sectionReceipt: {
    scope: "member",
    sql: `SELECT kind, observed_at, observed_sub_ns, received_at, expires_at FROM section WHERE guild_id = ? AND member_id = ? AND expires_at > ? AND ${CONSENT_GUARD}`,
    binds: ["guild_id", "member_id", "now"],
  },
  sectionGet: {
    scope: "member",
    sql: `SELECT kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body FROM section WHERE guild_id = ? AND member_id = ? AND kind = ? AND expires_at > ? AND ${CONSENT_GUARD}`,
    binds: ["guild_id", "member_id", "kind", "now"],
  },
  /**
   * H-06a GET /v1/me: the signer's own live, covered sections (at most one per kind), as stored. Member-scoped, so it
   * can never return another member's or another guild's row; CONSENT_GUARD is the last conjunct as on every read.
   */
  sectionListMember: {
    scope: "member",
    sql: `SELECT kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, body FROM section WHERE guild_id = ? AND member_id = ? AND expires_at > ? AND ${CONSENT_GUARD}`,
    binds: ["guild_id", "member_id", "now"],
  },
  sectionListGuild: {
    scope: "guild",
    sql: `SELECT member_id, kind, section_version, observed_at, received_at, refreshed_at, expires_at, content_hash, body FROM section WHERE guild_id = ? AND kind = ? AND expires_at > ? AND ${CONSENT_GUARD} LIMIT ?`,
    binds: ["guild_id", "kind", "now", "limit"],
  },
  /**
   * H-06b GET /v1/guild/addons: the guild's live, covered sections of one bound `kind`, at most `limit` (MATRIX_LIMIT
   * in src/routes/read.ts), once per kind in read.ts matrixKinds, so a kind outside the viewer's view is never read nor
   * counted. Guild-scoped (the verified signer's guild only); CONSENT_GUARD is the last conjunct as on every read. The
   * route keeps only active members' rows and fails closed (500 matrix_too_large) if a read hits the cap.
   */
  sectionMatrixGuild: {
    scope: "guild",
    sql: `SELECT member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, body FROM section WHERE guild_id = ? AND kind = ? AND expires_at > ? AND ${CONSENT_GUARD} LIMIT ?`,
    binds: ["guild_id", "kind", "now", "limit"],
  },

  tombstonePut: {
    scope: "guild",
    sql: "INSERT INTO tombstone (guild_id, kind, key_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (guild_id, kind, key_hash) DO UPDATE SET expires_at = excluded.expires_at",
    binds: ["guild_id", "kind", "key_hash", "created_at", "expires_at"],
  },
  /** Plain insert (no upsert): a second insert of the same key fails, so a batch keyed on it runs once. */
  tombstoneAdd: {
    scope: "guild",
    sql: "INSERT INTO tombstone (guild_id, kind, key_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    binds: ["guild_id", "kind", "key_hash", "now", "expires_at"],
  },
  tombstoneGet: {
    scope: "guild",
    sql: "SELECT kind, created_at, expires_at FROM tombstone WHERE guild_id = ? AND kind = ? AND key_hash = ?",
    binds: ["guild_id", "kind", "key_hash"],
  },

  requestNonceInsert: {
    scope: "member",
    sql: "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "device_id", "request_hash", "request_ts", "action", "min_role", "member_statuses", "on_freeze", "created_at", "expires_at"],
  },
  /**
   * The signer's expired replay rows, at most `limit` per batch (H-05b2 review 1 F2: NONCE_TRIM_CAP, 1, in
   * src/auth/device-key.ts), so an expired backlog never raises one request's rows written. H-05b2 fixup 2 (Kitguide Lead
   * ruling 2026-12-04 10:33 AM CT #2): ORDER BY follows the existing index request_nonce_device_ts (guild_id, member_id,
   * device_id, request_ts), so the planner walks that index in order and stops at the first expired row (EXPLAIN QUERY
   * PLAN on local D1: "SEARCH request_nonce USING INDEX request_nonce_device_ts (guild_id=? AND member_id=?)", no temp
   * b-tree; rows read flat at 1, 20 and 200 expired rows, test/integration/upload.test.ts). Within a device that is
   * oldest first: request_ts is within the clock window of acceptance (across a member's devices it goes in device_id
   * order, so live rows of an earlier device, at most 15 minutes of its writes, are read first). ORDER BY expires_at (no index holds it) read and
   * sorted the whole backlog, about 2 rows per backlog row on every signed write. At cap 1 the backlog rotates but does
   * not shrink under sustained writes; its purge is handed to H-10. A leftover expired row is harmless: nothing SELECTs
   * request_nonce, and its replay keys (request hash, device timestamp) only ever meet a request whose timestamp is
   * outside the clock window (NONCE_TTL_MS), refused before any batch. Time comparisons bind `now` (the tenant's clock).
   */
  requestNonceTrim: {
    scope: "member",
    sql: "DELETE FROM request_nonce WHERE guild_id = ? AND member_id = ? AND expires_at < ? ORDER BY device_id, request_ts LIMIT ?",
    binds: ["guild_id", "member_id", "now", "limit"],
  },

  /**
   * H-04d: count one attempt in a window (a client's or the guild's counter). The first attempt inserts n = 1; later
   * ones add 1 and re-bind the limit. Past n_limit, the table's CHECK kg_limit_client / kg_limit_guild aborts the
   * batch. created_at is the reservation's own clock reading, the one its window (expires_at) was computed from.
   */
  attemptCount: {
    scope: "guild",
    sql: "INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (guild_id, bucket, expires_at, scope, key_hash) DO UPDATE SET n = n + 1, n_limit = excluded.n_limit",
    binds: ["guild_id", "bucket", "expires_at", "scope", "key_hash", "created_at", "n", "n_limit"],
  },
  /** H-04d: give one counted attempt back (a valid invite), never below 0. */
  attemptUncount: {
    scope: "guild",
    sql: "UPDATE attempt_counter SET n = n - 1 WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ? AND n > 0",
    binds: ["guild_id", "bucket", "expires_at", "scope", "key_hash"],
  },
  /**
   * H-04d: delete the bucket's counters of ended windows (a primary-key range: reads only those rows). Fixup 2: at
   * most `limit` of them (CLEANUP_CAP in src/auth/rate-limit.ts), so no batch deletes a backlog at once; the rest go
   * in later batches.
   */
  attemptCountTrim: {
    scope: "guild",
    sql: "DELETE FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at <= ? LIMIT ?",
    binds: ["guild_id", "bucket", "now", "limit"],
  },
  /**
   * H-04d fixup 2: one counter, by its primary key (a refusal's follow-up read: is this a day budget that is full?).
   * Chooses only the 429's Retry-After and whether to audit a lockout; the CHECKs decided the refusal.
   */
  attemptCountGet: {
    scope: "guild",
    sql: "SELECT n, n_limit FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ?",
    binds: ["guild_id", "bucket", "expires_at", "scope", "key_hash"],
  },

  /** The OAuth start's guard statement: member migration 0004's oauth_state_guard_v1 fires on it. */
  oauthStatePut: {
    scope: "guild",
    sql: "INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "state_hash", "browser_hash", "invite_id", "scope_set", "now", "expires_at"],
  },
  /** H-04d: the callback's pre-read of a live state for this browser (its invite and scope set). */
  oauthStateGet: {
    scope: "guild",
    sql: "SELECT invite_id, scope_set FROM oauth_state WHERE guild_id = ? AND state_hash = ? AND browser_hash = ? AND expires_at > ?",
    binds: ["guild_id", "state_hash", "browser_hash", "now"],
  },
  /** H-04d: the single-use take. Only the request whose delete changed the row may go on. */
  oauthStateTake: {
    scope: "guild",
    sql: "DELETE FROM oauth_state WHERE guild_id = ? AND state_hash = ? AND browser_hash = ? AND expires_at > ?",
    binds: ["guild_id", "state_hash", "browser_hash", "now"],
  },
  /** Expired states of the guild, at most `limit` per batch (H-04d fixup 2: CLEANUP_CAP). */
  oauthStateTrim: {
    scope: "guild",
    sql: "DELETE FROM oauth_state WHERE guild_id = ? AND expires_at <= ? LIMIT ?",
    binds: ["guild_id", "now", "limit"],
  },

  /**
   * H-04d: the member's one live pairing code (a new login replaces it). member migration 0005's pairing_guard_v1
   * (BEFORE INSERT, so it fires on the DO UPDATE path too) requires an active guild and a pending or active member.
   */
  pairingPut: {
    scope: "member",
    sql: "INSERT INTO pairing (guild_id, member_id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (guild_id, member_id) DO UPDATE SET code_hash = excluded.code_hash, created_at = excluded.created_at, expires_at = excluded.expires_at",
    binds: ["guild_id", "member_id", "code_hash", "now", "expires_at"],
  },

  /** H-04e: the pair route's pre-read: which member's live code has this keyed hash (the guard decides). */
  pairingFind: {
    scope: "guild",
    sql: "SELECT member_id FROM pairing WHERE guild_id = ? AND code_hash = ? AND expires_at > ?",
    binds: ["guild_id", "code_hash", "now"],
  },
  /** H-04e: the pair guard (member migration 0006's pair_claim_guard_v1). First statement of the pair batch. */
  pairClaim: {
    scope: "member",
    sql: "INSERT INTO pair_claim (guild_id, member_id, code_hash, device_id, created_at) VALUES (?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "code_hash", "device_id", "now"],
  },
  /** H-04e: take the member's code, single use (the guard has checked it in the same batch). */
  pairingTake: {
    scope: "member",
    sql: "DELETE FROM pairing WHERE guild_id = ? AND member_id = ? AND code_hash = ? AND expires_at > ?",
    binds: ["guild_id", "member_id", "code_hash", "now"],
  },
  /** H-04e: last statement of the pair batch; pair_claim is empty between batches. */
  pairClaimClear: {
    scope: "member",
    sql: "DELETE FROM pair_claim WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },

  /**
   * H-05b1: the upload's per-section consent and newest-wins carrier (member migration 0007's upload_claim_guard_v1:
   * kg_upload_consent, then the stored row's delete when expired, re-versioned or not newer). Never stored.
   */
  uploadClaim: {
    scope: "member",
    sql: "INSERT INTO upload_claim (guild_id, member_id, kind, consent_group, catalog_version, section_version, observed_at, observed_sub_ns, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    binds: ["guild_id", "member_id", "kind", "consent_group", "catalog_version", "section_version", "observed_at", "observed_sub_ns", "now"],
  },
  /** H-05b1: the upload batch's claim clear (the claim is never stored; this keeps the table empty at rest regardless). */
  uploadClaimClear: {
    scope: "member",
    sql: "DELETE FROM upload_claim WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },

  auditInsert: {
    scope: "guild",
    sql: "INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, ?, ?)",
    binds: ["guild_id", "at", "actor_member_id", "action", "subject_member_id"],
  },
  auditListGuild: {
    scope: "guild",
    sql: "SELECT at, actor_member_id, action, subject_member_id FROM audit WHERE guild_id = ? ORDER BY at DESC LIMIT ?",
    binds: ["guild_id", "limit"],
  },

  // ---- H-07b: full-member forget (src/forget/member.ts memberForgetCalls; one statement per manifest member key) ----
  /** The member's shared sections (also dropped by consent's delete trigger and the member's CASCADE; explicit here). */
  sectionForget: {
    scope: "member",
    sql: "DELETE FROM section WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  consentForget: {
    scope: "member",
    sql: "DELETE FROM consent WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  contactForget: {
    scope: "member",
    sql: "DELETE FROM contact_consent WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  characterClaimForget: {
    scope: "member",
    sql: "DELETE FROM character_claim WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  pairingForget: {
    scope: "member",
    sql: "DELETE FROM pairing WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  /** Invites the member created (live ones die with them). */
  inviteForgetCreator: {
    scope: "guild",
    sql: "DELETE FROM invite WHERE guild_id = ? AND created_by = ?",
    binds: ["guild_id", "created_by"],
  },
  /** The invite the member redeemed. */
  inviteForgetRedeemer: {
    scope: "guild",
    sql: "DELETE FROM invite WHERE guild_id = ? AND redeemed_by = ?",
    binds: ["guild_id", "redeemed_by"],
  },
  /** Audit rows naming the member as actor. Reads the guild's audit rows (no index on the actor; forget is rare). */
  auditForgetActor: {
    scope: "guild",
    sql: "DELETE FROM audit WHERE guild_id = ? AND actor_member_id = ?",
    binds: ["guild_id", "actor_member_id"],
  },
  /** Audit rows naming the member as subject (an officer removal's member_remove carrier row included). */
  auditForgetSubject: {
    scope: "guild",
    sql: "DELETE FROM audit WHERE guild_id = ? AND subject_member_id = ?",
    binds: ["guild_id", "subject_member_id"],
  },
  /** Every replay row of the member, live or expired (a self-forget's own guard row included: its device goes too). */
  requestNonceForget: {
    scope: "member",
    sql: "DELETE FROM request_nonce WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  deviceForget: {
    scope: "member",
    sql: "DELETE FROM device WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },
  /** Last: the member row, and with it the encrypted Discord ID, its lookup and login hashes and the linked-role token. */
  memberForget: {
    scope: "member",
    sql: "DELETE FROM member WHERE guild_id = ? AND member_id = ?",
    binds: ["guild_id", "member_id"],
  },

  // ---- H-07c: replay and the expiry purge (src/forget/replay.ts, src/forget/purge.ts) ----
  /**
   * Replay: every member of the guild, whatever their status, at most `limit` (MAX_LIMIT). Replay fails closed when the
   * read fills the cap rather than skip a member. Only the ids: replay hashes each one to look up its forget_log events.
   */
  memberListAll: {
    scope: "guild",
    sql: "SELECT member_id FROM member WHERE guild_id = ? LIMIT ?",
    binds: ["guild_id", "limit"],
  },
  /**
   * Purge: the guild's expired tombstones (every TOMBSTONE_KINDS kind: refused_request, budget_lockout, the 30-day member
   * tombstone, …), at most `limit` (PURGE_CAP) per batch. Not member-owned, so an ordinary guild-scope statement.
   */
  tombstoneExpire: {
    scope: "guild",
    sql: "DELETE FROM tombstone WHERE guild_id = ? AND expires_at <= ? LIMIT ?",
    binds: ["guild_id", "now", "limit"],
  },
  /**
   * Purge (system scope): the guild's expired sections, any member (RULINGS #3: a section is deleted 30 days after the
   * last successful upload or heartbeat, the expires_at each of them sets), at most `limit` (PURGE_CAP) per batch.
   */
  sectionExpire: {
    scope: "system",
    sql: "DELETE FROM section WHERE guild_id = ? AND expires_at <= ? LIMIT ?",
    binds: ["guild_id", "now", "limit"],
  },
  /**
   * Replay (H-07c review 1 Medium 1): re-apply a group-off only to the very consent row replay's pre-read judged older
   * than the forget. The same UPDATE as consentRevoke, plus `granted_at = ?` bound to the granted_at that pre-read saw
   * (and checked <= the forget's time): a re-grant in between sets a new granted_at (consentGrant's upsert), so this
   * changes 0 rows and the member's newer grant stands. An equality pin, not `granted_at <= ?`: a range on a time column
   * must bind the tenant clock (checkStatement), and the pin is the stricter test. consentRevoke, the route's statement
   * (POST /v1/consent/revoke), is unchanged.
   */
  consentRevokeReplay: {
    scope: "member",
    sql: "UPDATE consent SET revoked_at = ? WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL AND granted_at = ?",
    binds: ["revoked_at", "guild_id", "member_id", "consent_group", "granted_at"],
  },
  /** Replay's per-guild member cursor (H-07c review 1 High 1; member migration 0009): where the guild's pass resumes. */
  replayCursorGet: {
    scope: "guild",
    sql: "SELECT resume_at FROM replay_cursor WHERE guild_id = ?",
    binds: ["guild_id"],
  },
  /** A tick deferred mid-guild: store the hash position of the first member it did not finish (one row per guild). */
  replayCursorPut: {
    scope: "guild",
    sql: "INSERT INTO replay_cursor (guild_id, resume_at, updated_at) VALUES (?, ?, ?) ON CONFLICT (guild_id) DO UPDATE SET resume_at = excluded.resume_at, updated_at = excluded.updated_at",
    binds: ["guild_id", "resume_at", "now"],
  },
  /** The guild's pass finished: drop its cursor, so the next pass starts at the first member. */
  replayCursorClear: {
    scope: "guild",
    sql: "DELETE FROM replay_cursor WHERE guild_id = ?",
    binds: ["guild_id"],
  },
  /** The guild cursor's first page (system scope; Tenant.guildPage only): guild ids in ascending order. */
  guildPageFirst: {
    scope: "system",
    sql: "SELECT guild_id FROM guild ORDER BY guild_id LIMIT ?",
    binds: ["limit"],
  },
  /** The guild cursor's next page (system scope; Tenant.guildPage only): the guild ids after the last one seen. */
  guildPageAfter: {
    scope: "system",
    sql: "SELECT guild_id FROM guild WHERE guild_id > ? ORDER BY guild_id LIMIT ?",
    binds: ["guild_id", "limit"],
  },
} as const satisfies Record<string, Statement>;

export type QueryName = keyof typeof QUERIES;
