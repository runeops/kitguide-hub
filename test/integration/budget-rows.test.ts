// Rows read/written per declared statement, measured on local D1 (result meta) over a fixed seed, and
// compared with the committed docs/budget-rows.json for H-10's budget test. A statement added to
// src/db/queries.ts must get a case here. After an intended change, regenerate with:
//   npx vitest run -u test/integration/budget-rows.test.ts
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES, type QueryName } from "../../src/db/queries.ts";
import { Tenant, type Call, type TenantContext } from "../../src/db/tenant.ts";
import { appendForgetEvent } from "../../src/forget/log.ts";
import { createHash } from "node:crypto";
import { localD1s, type LocalD1s } from "../helpers-d1.ts";
import { CLEANUP_CAP, dayEnd, LIMITS, reservationCalls, windowEnd, type Bucket } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { normalisePairingCode, newPairingCode, PAIRING_TTL_MS } from "../../src/auth/invite.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import { addPending, callbackRequest, createInvite, MIN, openHub, post, recordingD1, seedGuild, addMember, startFlow, TestDevice, type Hub, type Recorded } from "../helpers-hub.ts";
import { ROOT } from "../helpers.ts";
import { commitHeartbeat, commitUpload, UPLOAD_SLOT_MS, type UploadSection } from "../../src/routes/upload.ts";
import { NONCE_TRIM_CAP, REPLAY_STATEMENTS, type Signer } from "../../src/auth/device-key.ts";
import { SCALED } from "../helpers-limits.ts";

const T0 = 1_800_000_000_000;
// Deterministic ids and bytes: range-scan row counts depend on where keys sort, so random keys would make
// the measured counts flap by one.
let counter = 0;
const det = (n: number) => new Uint8Array(createHash("sha256").update(`budget-rows-${++counter}`).digest()).slice(0, n);
const newId = () => Buffer.from(det(16)).toString("hex");
const bytes = (n: number) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 32) out.set(det(Math.min(32, n - i)), i);
  return out;
};
const seedClaims = async (c: TenantContext) => { for (const k of ["kelvan-doru", "mirel-tosk"]) await db.query(c, "characterClaimPut", { char_key: k, state: "claimed", claimed_at: T0 }); };
const reclaim = async (c: TenantContext) => { await db.query(c, "characterClaimDrop", { char_key: "kelvan-doru" }); await seedClaims(c); };
const SEED = { guilds: 2, members_per_guild: 5, per_member: "1 device, 1 consent, 2 contact opt-ins, 1 consented section", clock: "T0 + 100 ms", per_guild: "3 invites, 3 tombstones, 10 audit rows", forget_events: 2, member_0: "1 expired request_nonce row", member_3: "an upload slot that ended at T0 (H-05b1)", guild_0: "2 expired invite counters (client and guild; H-04d fixup 0), 1 expired oauth_state row (H-04c), 1 live oauth_state row (H-04d)" };
/** H-04d: the live state the callback statement cases read and take (fixed bytes, like the H-04c seed rows). */
const LIVE_STATE = { state_hash: new Uint8Array(32).fill(10), browser_hash: new Uint8Array(32).fill(11) };
/** A client key for the H-04c statement cases (fixed bytes: see the seed note in beforeAll). */
const CLIENT = new Uint8Array(32).fill(3);
const MINIFLARE = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { devDependencies: Record<string, string> }).devDependencies.miniflare;

// The tenant clock: received_at and refreshed_at are its now; time comparisons bind it.
let nowMs = T0;
const clock = { now: () => nowMs };
const section = (kind: string, at: number) => ({
  kind, section_version: 1, catalog_version: 1, consent_group: kind, observed_at: at,
  expires_at: at + RETENTION_MS, content_hash: bytes(32), body: JSON.stringify({ kind, observed_at: at, entries: [] }),
});

let d1: LocalD1s;
let db: Tenant;
const guilds = Array.from({ length: SEED.guilds }, () => ({ guildId: newId(), members: Array.from({ length: SEED.members_per_guild }, newId), devices: [] as string[], invites: [] as { id: string; code: Uint8Array }[], tombstone: bytes(32) }));

beforeAll(async () => {
  d1 = await localD1s();
  db = new Tenant(d1.members, clock);
  for (const g of guilds) {
    const calls: [TenantContext, Call][] = [[{ guildId: g.guildId }, ["guildInsert", { status: "active", created_at: T0 }]]];
    for (const m of g.members) {
      const ctx = { guildId: g.guildId, memberId: m };
      const device = newId();
      g.devices.push(device);
      calls.push(
        [ctx, ["memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 }]],
        [ctx, ["deviceInsert", { device_id: device, key_alg: "ed25519", public_key: bytes(32), created_at: T0 }]],
        [ctx, ["consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 }]],
        [ctx, ["contactOptIn", { kind: "board", opted_in_at: T0 }]],
        [ctx, ["contactOptIn", { kind: "linked_role", opted_in_at: T0 }]],
        [ctx, ["sectionUpsert", section("addons.inventory", T0)]],
      );
    }
    for (let i = 0; i < 3; i++) {
      const inv = { id: newId(), code: bytes(32) };
      g.invites.push(inv);
      calls.push([{ guildId: g.guildId }, ["inviteInsert", { invite_id: inv.id, code_hash: inv.code, role: "member", created_by: g.members[0] ?? "", created_at: T0, expires_at: T0 + 86_400_000 }]]);
      calls.push([{ guildId: g.guildId }, ["tombstonePut", { kind: "device", key_hash: i === 0 ? g.tombstone : bytes(32), created_at: T0, expires_at: T0 + RETENTION_MS }]]);
    }
    for (let i = 0; i < 10; i++) calls.push([{ guildId: g.guildId }, ["auditInsert", { at: T0 + i, actor_member_id: g.members[0] ?? null, action: "member_enroll", subject_member_id: g.members[i % 5] ?? null }]]);
    for (const [ctx, call] of calls) await db.batch(ctx, [call]);
    // One expired signed-write row for member 0 (accepted 20 minutes before the measuring clock), for the trim.
    const m0 = { guildId: g.guildId, memberId: g.members[0] ?? "" };
    await db.query(m0, "requestNonceInsert", { device_id: g.devices[0] ?? "", request_hash: bytes(32), request_ts: T0 - 20 * 60_000, action: "self_forget", min_role: "member", member_statuses: "active_pending_suspended", on_freeze: "allow", created_at: T0 - 20 * 60_000, expires_at: T0 - 5 * 60_000 });
  }
  // H-04c: one expired oauth_state row in guild 0, for the trim; H-04d fixup 0: an ended window's two invite
  // counters (a client's and the guild's). Fixed bytes, not det(), so the ids and keys of every earlier statement's
  // case stay where they were.
  const g0 = guilds[0]?.guildId ?? "";
  for (const [scope, key] of [["client", new Uint8Array(32).fill(7)], ["guild", new Uint8Array(32)]] as const) {
    await d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'invite', ?, ?, ?, ?, 1, 5)").bind(g0, T0, scope, key, T0 - 10 * 60_000).run();
  }
  await d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, 'identify', ?, ?)").bind(g0, new Uint8Array(32).fill(8), new Uint8Array(32).fill(9), T0 - 20 * 60_000, T0 - 11 * 60_000).run();
  await d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, 'identify', ?, ?)").bind(g0, LIVE_STATE.state_hash, LIVE_STATE.browser_hash, T0, T0 + 10 * 60_000).run();
  // H-05b1: member 3 of guild 0 took an upload slot that has ended (for the heartbeat case).
  await d1.members.prepare("UPDATE member SET upload_slot_end = ? WHERE guild_id = ? AND member_id = ?").bind(T0, g0, guilds[0]?.members[3] ?? "").run();
  for (let i = 0; i < SEED.forget_events; i++) await appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: bytes(32), memberKeyHash: bytes(32), action: "requested", at: T0 });
});
afterAll(() => d1?.dispose());

/**
 * One measured case per statement, run in this order against guild 0 / member 0 of the seed. A case may carry a setup
 * step run just before it (H-07b: the row a forget delete removes), outside the measurement.
 */
function cases(): [QueryName, string, TenantContext, Record<string, unknown>, (() => Promise<unknown>)?][] {
  const g = guilds[0];
  if (!g) throw new Error("no seed");
  const G = { guildId: g.guildId };
  const M = { guildId: g.guildId, memberId: g.members[0] ?? "" };
  const fresh = { guildId: g.guildId, memberId: newId() };
  const M1 = { guildId: g.guildId, memberId: g.members[1] ?? "" };
  const M2 = { guildId: g.guildId, memberId: g.members[2] ?? "" };
  const M3 = { guildId: g.guildId, memberId: g.members[3] ?? "" };
  const M4 = { guildId: g.guildId, memberId: g.members[4] ?? "" };
  const hmac = bytes(32);
  const inv = g.invites[1] ?? { id: "", code: bytes(32) };
  const second = newId();
  // H-04e: the pair cases find, claim and take the code hash pairingPut writes (drawn at the same point of the
  // deterministic sequence as before, so earlier and later cases keep their bytes).
  let pairCode = new Uint8Array(32);
  const drawPairCode = () => (pairCode = bytes(32));
  return [
    ["guildInsert", "new guild", { guildId: newId() }, { status: "active", created_at: T0 }],
    ["guildGet", "by id", G, {}],
    ["memberInsert", "new member", fresh, { role: "member", status: "pending", created_at: T0, updated_at: T0 }],
    ["memberGet", "own row", M, {}],
    ["memberSetDiscord", "link Discord (D-025)", M, { discord_id_enc: bytes(48), discord_id_hmac: hmac, updated_at: T0 + 1 }],
    ["memberSetRoleConnection", "store linked-role connection", M, { role_connection_enc: bytes(256), updated_at: T0 + 2 }],
    ["memberGetDiscord", "own row", M, {}],
    ["memberFindByDiscord", "lookup by keyed hash", G, { discord_id_hmac: hmac }],
    ["memberMarkUpload", "throttle stamp", M, { last_upload_at: T0 + 3, updated_at: T0 + 3 }],
    ["memberSetStatus", "approve: pending -> active", fresh, { status: "active", updated_at: T0 + 3 }],
    ["deviceInsert", "second device", M, { device_id: second, key_alg: "ed25519", public_key: bytes(32), created_at: T0 }],
    ["deviceGet", "by id", M, { device_id: g.devices[0] }],
    ["deviceFind", "signed-request pre-read by (guild, device id)", G, { device_id: g.devices[1] }],
    ["requestNonceInsert", "signed-write guard row (trigger passes)", M, { device_id: second, request_hash: bytes(32), request_ts: T0 + 100, action: "self_forget", min_role: "member", member_statuses: "active_pending_suspended", on_freeze: "allow", created_at: T0 + 100, expires_at: T0 + 100 + 15 * 60_000 }],
    ["requestNonceTrim", "signer's rows: 1 expired of 2 (review 1 F2: LIMIT NONCE_TRIM_CAP)", M, { limit: NONCE_TRIM_CAP }],
    ["deviceRevoke", "revoke", M, { device_id: g.devices[0], revoked_at: T0 + 4 }],
    ["inviteInsert", "new invite", G, { invite_id: newId(), code_hash: bytes(32), role: "member", created_by: M.memberId, created_at: T0, expires_at: T0 + 86_400_000 }],
    ["inviteFindByCode", "lookup by code hash", G, { code_hash: inv.code }],
    ["inviteRedeem", "redeem once, unexpired", G, { invite_id: inv.id, redeemed_by: fresh.memberId }],
    ["consentGrant", "new consent group", M, { consent_group: "addons.other", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 }],
    ["consentRevoke", "revoke", M, { consent_group: "addons.other", revoked_at: T0 + 6 }],
    ["consentList", "own rows (2)", M, {}],
    ["contactOptIn", "new kind", M, { kind: "dm_weekly_recap", opted_in_at: T0 }],
    ["contactStop", "one-step stop", M, { kind: "dm_weekly_recap", stopped_at: T0 + 7 }],
    ["contactList", "own rows (3)", M, {}],
    ["sectionUpsert", "replace latest under active consent (D-024 steady state)", M, section("addons.inventory", T0 + 8)],
    ["sectionHeartbeat", "extend expiry, 1 consented section", M, { expires_at: T0 + 9 + RETENTION_MS }],
    ["sectionGet", "own section, consented and unexpired", M, { kind: "addons.inventory" }],
    ["sectionListGuild", "guild read, 5 members, consented and unexpired", G, { kind: "addons.inventory", limit: 100 }],
    ["tombstonePut", "new tombstone", G, { kind: "member", key_hash: bytes(32), created_at: T0, expires_at: T0 + RETENTION_MS }],
    ["tombstoneAdd", "freeze-refusal key (once per request)", G, { kind: "refused_request", key_hash: bytes(32), expires_at: T0 + 100 + 15 * 60_000 }],
    ["tombstoneGet", "lookup", G, { kind: "device", key_hash: g.tombstone }],
    ["auditInsert", "append", G, { at: T0 + 10, actor_member_id: M.memberId, action: "device_revoke", subject_member_id: M.memberId }],
    ["auditListGuild", "latest 50 of 10", G, { limit: 50 }],
    // H-04c (appended, so earlier cases keep their ids): a reservation's trim and count (H-04d fixup 0: counter
    // rows), the invite slot's release; the start's guarded state insert (enroll: the trigger reads the guild and the
    // invite).
    ["attemptCountTrim", "reservation: 1 of the bucket's 2 counters of an ended window (fixup 2: LIMIT CLEANUP_CAP.counterRows)", G, { bucket: "invite", limit: CLEANUP_CAP.counterRows }],
    ["attemptCount", "a client's first count in a window (new counter row; a later count updates it in place)", G, { bucket: "invite", expires_at: T0 + 15 * 60_000, scope: "client", key_hash: CLIENT, created_at: T0 + 100, n: 1, n_limit: 5 }],
    ["attemptUncount", "give that invite slot back (n - 1)", G, { bucket: "invite", expires_at: T0 + 15 * 60_000, scope: "client", key_hash: CLIENT }],
    ["oauthStatePut", "enroll state (trigger: guild active, invite live)", G, { state_hash: bytes(32), browser_hash: bytes(32), invite_id: (g.invites[2] ?? inv).id, scope_set: "identify", expires_at: T0 + 100 + 10 * 60_000 }],
    ["oauthStateTrim", "guild's states: 1 expired of 3 (fixup 2: LIMIT CLEANUP_CAP.states)", G, { limit: CLEANUP_CAP.states }],
    // H-04d (appended): the callback's pre-reads, the state take, the enroll and opt-in writes and the pairing put.
    ["oauthStateGet", "callback pre-read: a live state for this browser", G, LIVE_STATE],
    ["oauthStateTake", "callback: single-use take of that state", G, LIVE_STATE],
    ["inviteGet", "callback pre-read: the state's invite", G, { invite_id: (g.invites[2] ?? inv).id }],
    ["memberEnroll", "enroll: pending member with the login hash", { guildId: g.guildId, memberId: newId() }, { role: "member", status: "pending", discord_login_hmac: new Uint8Array(32).fill(12), created_at: T0, updated_at: T0 }],
    ["memberFindByLogin", "callback pre-read: by keyed login hash", G, { discord_login_hmac: new Uint8Array(32).fill(12) }],
    ["memberLinkDiscord", "linked-roles opt-in: encrypted ID, lookup hash, encrypted token", M, { discord_id_enc: bytes(48), discord_id_hmac: bytes(32), role_connection_enc: bytes(256), updated_at: T0 + 11 }],
    ["pairingPut", "new pairing code (trigger: guild active, member pending or active)", M, { code_hash: drawPairCode(), expires_at: T0 + 100 + 10 * 60_000 }],
    // H-04d fixup 2 (appended): a refusal's follow-up read of one counter by its primary key.
    ["attemptCountGet", "refusal follow-up: one counter by primary key (is a day budget full?)", G, { bucket: "invite", expires_at: T0 + 15 * 60_000, scope: "client", key_hash: CLIENT }],
    // H-04e (appended): the pair route's pre-read and its batch's own statements, on the code pairingPut wrote above.
    ["pairingFind", "pair pre-read: a live code by its keyed hash", G, { code_hash: pairCode }],
    ["pairClaim", "pair guard (trigger: guild active, code live and the member's, member pending or active, key unused)", M, { code_hash: pairCode, device_id: newId() }],
    ["pairingTake", "pair: single-use take of that code", M, { code_hash: pairCode }],
    ["deviceRevokeAll", "pair: revoke the member's other unrevoked device (1)", M, {}],
    ["pairClaimClear", "pair: clear the member's claim row", M, {}],
    // H-04e part B (appended): GET /v1/devices/me's device read (revoked or not; devices[0] was revoked above).
    ["deviceStatus", "devices/me pre-read by (guild, device id), revoked or not", G, { device_id: g.devices[0] }],
    // H-05b1 (appended): the upload batch's own statements, on member 1 (whose device, devices[1], is unrevoked) and its
    // seeded section; the slot on member 2 (its other section refreshed by the slot trigger); the heartbeat on member 3,
    // whose slot the seed ended (it refreshes member 3's one live, covered section).
    ["deviceUploadMark", "upload: the device's first timestamp mark (trigger passes)", M1, { device_id: g.devices[1], upload_ts: T0 + 100 }],
    ["uploadClaim", "upload: consent covers, the stored older row is deleted, the claim is never stored", M1, { kind: "addons.inventory", consent_group: "addons.inventory", catalog_version: 1, section_version: 1, observed_at: T0 + 12, observed_sub_ns: 5 }],
    ["sectionStore", "upload: store the section from the consent row (no conflict after the claim's delete)", M1, { kind: "addons.inventory", observed_at: T0 + 12, observed_sub_ns: 5, expires_at: T0 + 100 + RETENTION_MS, content_hash: bytes(32), body: JSON.stringify({ kind: "addons.inventory", entries: [] }), consent_group: "addons.inventory", catalog_version: 1, section_version: 1 }],
    ["memberUploadSlot", "upload: take a free slot; the slot trigger refreshes the member's 1 other live, covered section", M2, { upload_slot_end: T0 + 100 + 15 * 60_000 }],
    ["uploadClaimClear", "upload: clear the claims (none stored: 0 rows)", M1, {}],
    ["sectionReceipt", "upload: read back the member's live, covered sections (1)", M1, {}],
    ["memberHeartbeatSlot", "heartbeat: take a free slot; the slot trigger refreshes the member's 1 live, covered section", M3, { upload_slot_end: T0 + 100 + 15 * 60_000 }],
    // H-06a (appended): GET /v1/me's own-section list, on member 1 (its section stored above).
    ["sectionListMember", "me: the member's own live, covered sections (1)", M1, {}],
    // H-06b (appended): GET /v1/me's Discord-linked count (member 0, linked above) and the guild addon matrix's reads.
    ["memberDiscordLinked", "me: a 0/1 count of the member's stored Discord ID (linked)", M, {}],
    ["memberListStatus", "matrix: the guild's active members (reads each member row of guild 0, the 5 seeded and those earlier cases added)", G, { status: "active", limit: 1000 }],
    ["sectionMatrixGuild", "matrix: the guild's live, covered sections of one bound kind (addons.inventory)", G, { kind: "addons.inventory", limit: 1000 }],
    // H-07b (appended; no deterministic bytes drawn, so every later measurement keeps its keys): the full-member forget's
    // deletes, in memberForgetCalls' order. Member 4's seeded rows (1 section, 1 consent, 2 contact opt-ins, 1 device, the
    // member row) and a pairing code set up just before its case; the invites and audit rows of member 0 (the seeded
    // invite creator and audit actor) and of the member who redeemed an invite above; member 0's replay rows.
    ["sectionForget", "forget: the member's sections (1)", M4, {}],
    ["consentForget", "forget: the member's consents (1; 0002's delete trigger finds no section left)", M4, {}],
    ["contactForget", "forget: the member's contact opt-ins (2)", M4, {}],
    ["pairingForget", "forget: the member's pairing code (1, set up just before)", M4, {}, () => db.query(M4, "pairingPut", { code_hash: new Uint8Array(32).fill(13), expires_at: T0 + 100 + 10 * 60_000 })],
    ["inviteForgetRedeemer", "forget: the invite the member redeemed (1; guild-scoped, no index on redeemed_by: reads the guild's invites)", G, { redeemed_by: fresh.memberId }],
    ["inviteForgetCreator", "forget: the invites the member created (guild-scoped, no index on created_by: reads the guild's invites)", G, { created_by: M.memberId }],
    ["auditForgetSubject", "forget: audit rows naming the member as subject (2 of the guild's; no index on the subject: reads the guild's audit rows)", G, { subject_member_id: M4.memberId }],
    ["auditForgetActor", "forget: audit rows naming the member as actor (the rest of the seed's; no index on the actor: reads the guild's audit rows)", G, { actor_member_id: M.memberId }],
    ["requestNonceForget", "forget: the member's replay rows, live or expired", M, {}],
    ["deviceForget", "forget: the member's devices (1)", M4, {}],
    ["memberForget", "forget: the member row, last (its children already gone)", M4, {}],
    // H-07c (appended; no deterministic bytes drawn, so every later measurement keeps its keys): replay's member list
    // and the purge's expiry deletes (each on one row set up just before its case, expired at T0 + 50), and the guild
    // cursor (system scope, run through Tenant.guildPage; its first page, and the page after the all-zero id).
    ["memberListAll", "replay: every member of the guild (the seeded and those earlier cases added, the forgotten member 4 gone)", G, { limit: 1000 }],
    ["tombstoneExpire", "purge: the guild's expired tombstones (1, set up just before; LIMIT PURGE_CAP)", G, { limit: 500 }, () => d1.members.prepare("INSERT INTO tombstone (guild_id, kind, key_hash, created_at, expires_at) VALUES (?, 'budget_lockout', ?, ?, ?)").bind(g.guildId, new Uint8Array(32).fill(14), T0, T0 + 50).run()],
    ["sectionExpire", "purge (system scope): the guild's expired sections (1, set up just before; LIMIT PURGE_CAP)", G, { limit: 500 }, () => d1.members.prepare("INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, 'addons.expired', 1, 1, 'addons.expired', ?, ?, ?, ?, ?, '{}')").bind(g.guildId, M.memberId, T0, T0, T0, T0 + 50, new Uint8Array(32).fill(15)).run()],
    ["guildPageFirst", "guild cursor (system scope): the first page of guild ids (every guild of the seed and the cases)", { guildId: "0".repeat(32) }, { limit: 100 }],
    ["guildPageAfter", "guild cursor (system scope): the guild ids after the all-zero id (every guild of the seed and the cases)", { guildId: "0".repeat(32) }, { limit: 100 }],
    // H-07c review 1 (appended; no deterministic bytes drawn): replay's group-off re-check (Medium 1) on a group granted
    // just before its case, and the per-guild member cursor (High 1; member migration 0009): stored, read, cleared.
    ["consentRevokeReplay", "replay: re-apply a group-off to the grant the pre-read saw (granted_at pinned; 1 consent, set up just before; 0002's trigger finds no section)", M, { consent_group: "addons.replayed", revoked_at: T0 + 7, granted_at: T0 }, () => db.query(M, "consentGrant", { consent_group: "addons.replayed", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 })],
    ["replayCursorPut", "replay cursor: a tick deferred mid-guild stores where it stopped (new row)", G, { resume_at: 4660 }],
    ["replayCursorGet", "replay cursor: read on every guild visit (the row just stored)", G, {}],
    ["replayCursorClear", "replay cursor: the guild's pass finished (the row just stored)", G, {}],
    // H-10a (appended; no deterministic bytes drawn): the callback login's day counter (member migration 0010), on a
    // member given a live day, then on one given an ended day, each set up just before its case.
    ["memberLoginCount", "login day: one more login in the member's live UTC day (n 1 -> 2)", M, {}, () => d1.members.prepare("UPDATE member SET login_day_n = 1, login_day_end = ? WHERE guild_id = ? AND member_id = ?").bind(dayEnd(T0), g.guildId, M.memberId).run()],
    ["memberLoginRoll", "login day: an ended day restarts at 1 with the next 00:00 UTC", M1, { login_day_n: 1, login_day_end: dayEnd(T0 + 100) }, () => d1.members.prepare("UPDATE member SET login_day_n = 6, login_day_end = ? WHERE guild_id = ? AND member_id = ?").bind(T0, g.guildId, M1.memberId).run()],
    // hub-h-guild-freeze-routes (appended; no deterministic bytes drawn): the officer freeze / unfreeze status write, on
    // guild 0 (set to its own status, active, so every later reader sees the same guild).
    ["guildSetStatus", "freeze / unfreeze: the guild's status by primary key", G, { status: "active" }],
    // hub-v-claim-data (appended; no deterministic bytes drawn): the character claim statements (member migration 0011).
    ["characterClaimPut", "claims: record one claim (new row)", M3, { char_key: "ōrin-vael", state: "claimed", claimed_at: T0 }],
    ["characterClaimList", "claims: the member's own rows (2, set up just before)", M2, {}, () => seedClaims(M2)],
    ["characterClaimForget", "forget: the member's claims (2, set up just before)", M2, {}, () => seedClaims(M2)],
    // hub-v-claim-routes (appended): drop one unticked key of the claim set.
    ["characterClaimDrop", "claims: drop one unticked key (2 set up just before)", M2, { char_key: "kelvan-doru" }, () => seedClaims(M2)],
    // hub-v-officer-queue (appended): the officer queue's one guild read (member 2's claims reset just before, member 3's put).
    ["characterClaimGuild", "officer queue: every claim of the guild (3: member 2's 2, set up just before, and member 3's 1; LIMIT MAX_LIMIT)", G, { limit: 1000 }, () => seedClaims(M2)],
    // hub-v-officer-decide (appended): the decide's holder pre-read of one key, then the officer's approve of one undecided
    // claim (member 2's, reset just before).
    ["characterClaimKey", "officer decide: the guild's rows of one key (1: member 2's, set up just before; LIMIT MAX_LIMIT)", G, { char_key: "kelvan-doru", limit: 1000 }, () => seedClaims(M2)],
    ["characterClaimDecide", "officer decide: approve one claimed row (member 2's, set up just before; the holder index gains it)", M2, { char_key: "kelvan-doru", state: "approved", decided_at: T0 + 100 }, () => seedClaims(M2)],
    // hub-v-bnet-callback (appended): the Battle.net verify commit's two own-row updates (member 2's key re-claimed just before).
    ["characterClaimVerify", "bnet verify: one claimed row becomes verified (member 2's, re-claimed just before; the holder index gains it)", M2, { char_key: "kelvan-doru", state: "verified", verified_at: T0 + 100 }, () => reclaim(M2)],
    ["characterClaimVerifyRejected", "bnet verify: one rejected row becomes verified, decided_at cleared (member 2's, re-claimed and rejected just before)", M2, { char_key: "kelvan-doru", state: "verified", verified_at: T0 + 100, decided_at: T0 + 50 }, () => reclaim(M2).then(() => db.query(M2, "characterClaimDecide", { char_key: "kelvan-doru", state: "rejected", decided_at: T0 + 50 }))],
  ];
}

/** H-07c: a guild cursor page through Tenant.guildPage on a recording D1, as a QueryResult (rows and D1 meta). */
async function guildPageMeasured(after: string | null, limit: number) {
  const rec = recordingD1(d1.members);
  const ids = await new Tenant(rec.db, clock).guildPage(after, limit);
  const meta = rec.log[0]?.meta;
  return { rows: ids.map((guild_id) => ({ guild_id })), rowsRead: meta?.rows_read ?? 0, rowsWritten: meta?.rows_written ?? 0, changes: meta?.changes ?? 0 };
}

describe("budget rows", () => {
  it("every declared statement has a measured case", () => {
    expect(cases().map(([n]) => n).sort()).toEqual(Object.keys(QUERIES).sort());
  });

  it("matches docs/budget-rows.json", { timeout: 900_000 }, async () => {
    const statements: Record<string, { case: string; rows_read: number; rows_written: number }> = {};
    for (const [name, what, ctx, params, before] of cases()) {
      nowMs = T0 + 100;
      await before?.();
      // H-07c: the guild cursor (system scope) runs only through Tenant.guildPage; its rows meta is read the same way.
      const r = QUERIES[name].scope === "system" && name.startsWith("guildPage") ? await guildPageMeasured(name === "guildPageAfter" ? ctx.guildId : null, (params as { limit: number }).limit) : await db.query(ctx, name, params as never);
      // H-05b1: the upload claim is never stored, so its clear deletes nothing by design.
      expect([name, r.changes > 0 || r.rows.length > 0 || name === "uploadClaimClear"]).toEqual([name, true]);
      statements[`members.${name}`] = { case: what, rows_read: r.rowsRead, rows_written: r.rowsWritten };
    }
    const f = await appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: bytes(32), memberKeyHash: bytes(32), action: "completed", at: T0 });
    statements["forget_log.appendForgetEvent"] = { case: "append", rows_read: f.rowsRead, rows_written: f.rowsWritten };
    const signed = await measureSignedWrites();
    const starts = await measureOAuthStarts();
    const callbacks = await measureCallbacks();
    const pairs = await measurePairs();
    const deviceMe = await measureDeviceMe();
    const meRead = await measureMe();
    const guildAddons = await measureGuildAddons();
    // memberListStatus rows_read on in-memory D1 varies by one (a PK scan of the guild's member rows plus an
    // occasional extra index page). The snapshot records the observed maximum, the figure H-10 should use. The bound-kind
    // sectionMatrixGuild reads 1 index row even when nobody shares (none_sharing 9-10 -> 10-11; five_sharers stays 21-22).
    // hub-h-kit-core-self: five_sharers_with_core is measured in a hub of its own (measureGuildAddons).
    const ADDON_READS = { five_sharers: { min: 21, max: 22 }, five_sharers_with_core: { min: 20, max: 21 }, none_sharing: { min: 10, max: 11 } } as const;
    for (const k of ["five_sharers", "five_sharers_with_core", "none_sharing"] as const) {
      const n = guildAddons[k].rows_read;
      expect(n).toBeGreaterThanOrEqual(ADDON_READS[k].min);
      expect(n).toBeLessThanOrEqual(ADDON_READS[k].max);
      guildAddons[k] = { rows_read: ADDON_READS[k].max, rows_written: guildAddons[k].rows_written };
    }
    // hub-h-matrix-kinds re-measure: the committed snapshot at base ac723c9 (one kind-less sectionMatrixGuild read).
    const ADDON_READS_BEFORE = { five_sharers: 22, none_sharing: 10 } as const;
    const addonRemeasure = {
      case: "hub-h-matrix-kinds re-measure (rows_read, recorded maximum): before = base ac723c9, one kind-less sectionMatrixGuild read; after = one bound sectionMatrixGuild per matrix kind (catalog v1: addons.inventory)",
      before: ADDON_READS_BEFORE,
      after: { five_sharers: guildAddons.five_sharers.rows_read, none_sharing: guildAddons.none_sharing.rows_read },
    };
    expect(addonRemeasure.after).toEqual({ five_sharers: 22, none_sharing: 11 });
    const uploads = await measureUploads();
    const consentHeartbeat = await measureConsentAndHeartbeatRoutes();
    const consentRevoke = await measureConsentRevoke();
    const limiter = await measureLimiterAtCaps();
    const attackDay = await measureAttackDay(limiter);
    const doc = {
      note: "Rows read/written per statement (D1 result meta), measured on local D1 by test/integration/budget-rows.test.ts. Input for H-10's budget test. Writes count index rows; reads count FK and trigger lookups.",
      measured_on: `miniflare ${MINIFLARE} (local D1, in memory)`,
      seed: SEED,
      statements,
      signed_writes: signed,
      oauth_starts: starts,
      oauth_callbacks: callbacks,
      device_pairs: pairs,
      device_me: deviceMe,
      me: meRead,
      guild_addons: { ...guildAddons, matrix_kinds_remeasure: addonRemeasure },
      uploads,
      consent_and_heartbeat: consentHeartbeat,
      consent_revoke: consentRevoke,
      limiter_at_caps: limiter,
      attack_day: attackDay,
    };
    console.log(`budget-rows: per request (read/written): enroll start ${JSON.stringify(starts.enroll_start.request)}, login start ${JSON.stringify(starts.login_start.request)}, 429 refusal ${JSON.stringify(starts.refusal_429.request)}`);
    console.log(`budget-rows: callbacks: enroll ${JSON.stringify(callbacks.enroll.request)}, enroll+linked ${JSON.stringify(callbacks.enroll_linked_roles.request)}, login ${JSON.stringify(callbacks.login.request)}, login+linked ${JSON.stringify(callbacks.login_linked_roles.request)}`);
    console.log(`budget-rows: pair: first device ${JSON.stringify(pairs.first_device.request)}, replacing a device ${JSON.stringify(pairs.replace_device.request)}`);
    // H-04e: a pair is bounded like a callback: O(1) rows, whatever the guild holds.
    for (const c of [pairs.first_device, pairs.replace_device]) {
      expect(c.request.rows_written).toBeLessThanOrEqual(40);
      expect(c.request.rows_read).toBeLessThanOrEqual(80);
    }
    console.log(`budget-rows: uploads: ${Object.entries(uploads.paths).map(([k, v]) => `${k} ${JSON.stringify(v.request)}`).join(", ")}; H-10: ${uploads.h10_handoff.at_ceiling.arithmetic}`);
    // H-05b1 (Kitguide Lead ruling R3): measurement only, no cap. A refusal rolls its batch back: it writes nothing but
    // a frozen guild's one refusal audit (ADR 0002, freeze).
    for (const [k, v] of Object.entries(uploads.refusals)) expect([k, v.batch.rows_written, v.request.rows_written]).toEqual([k, 0, k === "guild_frozen" || k === "heartbeat_frozen_first_in_slot" ? 4 : 0]);
    // H-05b2: the rows ceiling, on every upload path through the mounted route (success and refusal alike).
    console.log(`budget-rows: POST /v1/upload: ${Object.entries({ ...uploads.route.paths, ...uploads.route.refusals }).map(([k, v]) => `${k} ${JSON.stringify(v.request)}`).join(", ")}; worst ${JSON.stringify(uploads.rows_written_ceiling.measured_worst)}`);
    expect(Object.keys(uploads.route.refusals).sort()).toEqual(["auth_replayed", "auth_replayed_invalid_document", "body_too_large", "consent_required", "future_stamp", "guild_closed", "guild_frozen_first_in_window", "guild_frozen_repeat_in_window", "invalid_share", "member_pending", "upload_throttled"]);
    for (const [k, v] of Object.entries({ ...uploads.route.paths, ...uploads.route.refusals })) expect([k, v.request.rows_written <= UPLOAD_ROWS_CEILING]).toEqual([k, true]);
    for (const [k, v] of Object.entries(uploads.route.refusals)) expect([k, v.request.rows_written]).toEqual([k, k === "guild_frozen_first_in_window" ? 4 : 0]);
    expect(uploads.rows_written_ceiling.measured_worst.rows_written).toBeLessThanOrEqual(UPLOAD_ROWS_CEILING);
    // Review 1 F2: an expired-nonce backlog does not raise the worst path (each request trims at most NONCE_TRIM_CAP).
    expect([uploads.route.paths.stored_after_20_expired_nonces.request.rows_written, uploads.route.paths.stored.request.rows_written, uploads.rows_written_ceiling.measured_worst]).toEqual([9, 9, { path: "stored", rows_written: 9 }]);
    expect(uploads.h10_handoff.at_measured_worst.rows_written_per_upload).toBe(uploads.rows_written_ceiling.measured_worst.rows_written);
    // The Lead's 9:32 AM CT ruling: a frozen guild's refused uploads and heartbeats, at most 96 audits per device per day.
    expect(uploads.freeze_audits.per_device_per_day_uploads_and_heartbeats).toEqual({ windows: 96, audits: 96, rows_written: 384, share_of_free_rows_written_pct: 0.38 });
    expect(uploads.refusals.guild_frozen_repeat_in_window.request.rows_written).toBe(0);
    // Rulings F1/F2: a heartbeat in a used slot writes nothing, its replay row included. F4: a repeat refused heartbeat
    // in a frozen guild, same device and slot, writes nothing either.
    expect(uploads.paths.heartbeat_used_slot.request).toEqual({ rows_read: 0, rows_written: 0 });
    expect(uploads.refusals.heartbeat_frozen_repeat_in_slot.request.rows_written).toBe(0);
    console.log(`budget-rows: freeze audits: heartbeat first in slot ${String(uploads.freeze_audits.heartbeat_rows_written_first_in_slot)}, repeat ${String(uploads.freeze_audits.heartbeat_rows_written_repeat_in_slot)}; upload first in window ${String(uploads.freeze_audits.upload_rows_written_first_in_window)}, repeat ${String(uploads.freeze_audits.upload_rows_written_repeat_in_window)}; per device/day (uploads and heartbeats) ${JSON.stringify(uploads.freeze_audits.per_device_per_day_uploads_and_heartbeats)}`);
    // H-05c: both routes priced end to end. The heartbeat route adds only the signed pre-read to commitHeartbeat: a free
    // slot writes exactly what the commit path writes, a used slot writes 0 (rulings F1/F2), and its frozen refusals
    // share the upload's per-device, per-window audit (4 rows, then 0). The grant writes one guarded batch; every
    // refusal writes 0 but a frozen guild's once-per-request audit.
    const ch = consentHeartbeat;
    console.log(`budget-rows: POST /v1/consent/grant: ${Object.entries({ ...ch.consent_grant.paths, ...ch.consent_grant.refusals }).map(([k, v]) => `${k} ${JSON.stringify(v.request)}`).join(", ")}`);
    console.log(`budget-rows: POST /v1/heartbeat: ${Object.entries({ ...ch.heartbeat.paths, ...ch.heartbeat.refusals }).map(([k, v]) => `${k} ${JSON.stringify(v.request)}`).join(", ")}`);
    expect(ch.heartbeat.paths.free_slot.request.rows_written).toBe(uploads.paths.heartbeat_free_slot.request.rows_written);
    expect(ch.heartbeat.paths.used_slot.request.rows_written).toBe(0);
    for (const [k, v] of Object.entries(ch.heartbeat.refusals)) expect([k, v.request.rows_written]).toEqual([k, k === "guild_frozen_first_in_window" ? 4 : 0]);
    for (const [k, v] of Object.entries(ch.consent_grant.refusals)) expect([k, v.request.rows_written]).toEqual([k, k === "guild_frozen" ? 4 : 0]);
    for (const [k, v] of Object.entries({ ...ch.consent_grant.paths, ...ch.heartbeat.paths })) expect([k, v.batches]).toEqual([k, 1]);
    // H-07a (option B): the revoke is the guard probe (never commits), then on forget_log one SELECT-only lookup and a
    // requested append, then one guarded batch on the members D1, then a completed append: two appends (each the rows
    // of forget_log.appendForgetEvent). Every other path writes 0 rows to either D1 but a frozen guild's
    // once-per-request audit (4); an already-revoked group whose cycle is complete only reads forget_log.
    const cr = consentRevoke;
    console.log(`budget-rows: POST /v1/consent/revoke: ${Object.entries({ ...cr.paths, ...cr.refusals }).map(([k, v]) => `${k} ${JSON.stringify(v.request)} forget_log ${JSON.stringify(v.forget_log)}`).join(", ")}`);
    expect(cr.paths.first_revoke.forget_log.rows_written).toBe(2 * (statements["forget_log.appendForgetEvent"]?.rows_written ?? NaN));
    expect(cr.paths.first_revoke.batches).toBe(2);
    expect(cr.paths.already_revoked.request.rows_written).toBe(0);
    for (const [k, v] of Object.entries({ ...cr.refusals, already_revoked: cr.paths.already_revoked })) expect([k, v.request.rows_written, v.forget_log.rows_written]).toEqual([k, k === "guild_frozen" ? 4 : 0, 0]);
    // No new day cap or limiter bucket: the attack day stays 49,299 rows written.
    expect(attackDay.every_day_cap_at_worst_path.rows_written).toBe(49_299);
    console.log(`budget-rows: devices/me: active ${JSON.stringify(deviceMe.active)}, revoked ${JSON.stringify(deviceMe.revoked)}`);
    expect(deviceMe.active.rows_written + deviceMe.revoked.rows_written).toBe(0);
    // H-06a: GET /v1/me reads only (five SELECTs), and a refused read stops at the device pre-read.
    console.log(`budget-rows: me: one section ${JSON.stringify(meRead.one_section)}, no section ${JSON.stringify(meRead.no_section)}, revoked ${JSON.stringify(meRead.revoked)}`);
    expect(meRead.one_section.rows_written + meRead.no_section.rows_written + meRead.revoked.rows_written).toBe(0);
    // H-06b: GET /v1/guild/addons reads only (five SELECTs), and a refused read stops before the guild reads.
    console.log(`budget-rows: guild addons: ${Object.entries(guildAddons).filter(([k]) => k !== "case").map(([k, v]) => `${k} ${JSON.stringify(v)}`).join(", ")}`);
    for (const v of [guildAddons.five_sharers, guildAddons.five_sharers_with_core, guildAddons.none_sharing, guildAddons.pending, guildAddons.revoked]) expect(v.rows_written).toBe(0);
    // H-04e fixup 2 (Kitguide Lead rulings 2026-12-03 9:59 PM CT: pair_day 75; every day cap at its worst path): every
    // day-budgeted bucket's guild cap, each admission at the most rows any measured path of that bucket writes, plus the
    // bucket's lockout audit, in 3 guilds on one UTC day, writes at most half of the D1 Free daily writes. No path is
    // excluded as unreachable. Any future change to a day budget, a cleanup cap, or the rows a start or pair writes
    // must redo this math.
    const every = attackDay.every_day_cap_at_worst_path;
    console.log(`budget-rows: every day cap at its worst path: ${every.arithmetic}`);
    expect(every.buckets.map((b) => b.day_bucket).sort()).toEqual((Object.keys(LIMITS) as Bucket[]).flatMap((b) => LIMITS[b].day?.bucket ?? []).sort());
    for (const b of every.buckets) expect(b.rows_written).toBe(b.guild_day_cap * b.worst_path_rows_written + b.lockout_audit_rows_written);
    expect(every.rows_written).toBe(GUILDS * every.buckets.reduce((n, b) => n + b.rows_written, 0));
    expect(every.rows_written).toBeLessThanOrEqual(FREE.d1_rows_written / 2);
    expect(every.share_of_free_rows_written_pct).toBeLessThanOrEqual(50);
    console.log(`budget-rows: limiter at caps: ${Object.entries(limiter.cases).map(([k, v]) => `${k} ${JSON.stringify(v.request)}`).join(", ")}`);
    console.log(`budget-rows: attack day: worst writes per admitted start ${JSON.stringify(attackDay.worst_per_admitted_start)}, lockout audit ${JSON.stringify(attackDay.lockout_audit.first_refusal_of_the_day)}, one guild/day bound ${JSON.stringify(attackDay.one_guild_day_bound)}, ${attackDay.three_guilds.guilds} guilds ${JSON.stringify(attackDay.three_guilds)}, simulated day ${JSON.stringify(attackDay.simulated_day.measured)}, hub-wide reads ${JSON.stringify(attackDay.hub_wide_reads)}`);
    // H-04d fixup 2 (Kitguide Lead ruling 2026-12-03 4:37 PM CT #5): 3 guilds at their worst start-budget day write at
    // most half of the D1 Free daily writes, and the simulated day stays under its bound.
    expect(attackDay.three_guilds.share_of_free_rows_written_pct).toBeLessThanOrEqual(50);
    // H-04e1: the simulated day runs at the scaled budget, so it is held to the same bound at that budget (admitted x
    // the worst start + the lockout audit); the production-budget bound is that formula at 1,000 (one_guild_day_bound).
    expect(attackDay.simulated_day.measured.rows_written).toBeLessThanOrEqual(attackDay.simulated_day.bound_at_this_budget.rows_written);
    expect(attackDay.simulated_day.measured.rows_written).toBeLessThanOrEqual(attackDay.one_guild_day_bound.rows_written);
    expect(attackDay.one_guild_day_bound.rows_written).toBe(attackDay.one_guild_day_bound.admitted_starts * attackDay.worst_per_admitted_start.rows_written + attackDay.lockout_audit.first_refusal_of_the_day.rows_written);
    // H-04d fixup 0: no attacker can spend the D1 Free daily read allowance; the Workers Free request cap comes first.
    expect(attackDay.hub_wide_reads.share_of_free_rows_read_pct).toBeLessThan(100);
    // Printed for the H-04b landing report (guard cost vs H-10's thresholds).
    console.log(`budget-rows: signed-write overhead per write ${JSON.stringify(signed.daily.overhead_per_write)}; at ${signed.daily.signed_writes_per_day} signed writes/day: ${signed.daily.share_of_free_rows_read_pct}% of rows read, ${signed.daily.share_of_free_rows_written_pct}% of rows written (thresholds ${H10.read_pct}% / ${H10.written_pct}%)`);
    expect(signed.daily.share_of_free_rows_read_pct).toBeLessThan(H10.read_pct);
    expect(signed.daily.share_of_free_rows_written_pct).toBeLessThan(H10.written_pct);
    await expect(`${JSON.stringify(doc, null, 2)}\n`).toMatchFileSnapshot("../../docs/budget-rows.json");
  });
});

// ---- signed writes (H-04b): the guard's cost per signed write, measured on the real routes ----

/** H-10's thresholds (G1-SLICES): share of the Free plan's daily rows. */
const H10 = { members: 24, writes_per_member_per_day: 96, free_rows_read: 5_000_000, free_rows_written: 100_000, read_pct: 5, written_pct: 20 } as const;

type Rows = { rows_read: number; rows_written: number };
const sum = (rs: readonly Recorded[]): Rows => ({
  rows_read: rs.reduce((n, r) => n + (r.meta?.rows_read ?? 0), 0),
  rows_written: rs.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0),
});
const add = (a: Rows, b: Rows): Rows => ({ rows_read: a.rows_read + b.rows_read, rows_written: a.rows_written + b.rows_written });

/**
 * Split one route request's recorded statements into pre-read, guard, route writes, trim. The guard follows the
 * declared replay-class prefix (REPLAY_STATEMENTS; empty on the admin routes measured here), counted as route writes.
 */
function split(log: readonly Recorded[]) {
  const batch = log.filter((r) => r.batch !== null);
  const replaySqls: readonly string[] = REPLAY_STATEMENTS.map((n) => QUERIES[n].sql);
  const at = batch.findIndex((r) => !replaySqls.includes(r.sql));
  const guard = batch[at];
  const trim = batch.at(-1);
  if (!guard?.sql.startsWith("INSERT INTO request_nonce") || !trim?.sql.startsWith("DELETE FROM request_nonce") || trim.meta?.changes !== 1) throw new Error("unexpected signed batch");
  const pre = sum(log.filter((r) => r.batch === null));
  const g = sum([guard]);
  const t = sum([trim]);
  return { pre_read: pre, guard: g, route_writes: sum([...batch.slice(0, at), ...batch.slice(at + 1, -1)]), trim: t, batch: sum(batch), request: sum(log), overhead: add(add(pre, g), t) };
}

/**
 * Steady state: each signed write inserts one nonce row and trims one expired row of its signer (accepted 16
 * minutes earlier). Measures an officer invite and an approve, statement by statement, through handle(); then
 * (hub-h-guild-freeze-routes) a freeze and an unfreeze [guard, auditInsert, guildSetStatus, trim], 16 minutes apart.
 */
async function measureSignedWrites() {
  const hub = await openHub();
  try {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const pending = await addPending(hub, g.guildId);
    const run = async (path: string, body: unknown) => {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(await hub.sign(officer.device, g.guildId, "POST", path, body), rec.db);
      expect(res.status).toBeLessThan(300);
      return rec.log;
    };
    await run("/v1/admin/invites", {}); // leaves the row the next write trims
    hub.now += 16 * MIN;
    const invite = split(await run("/v1/admin/invites", {}));
    hub.now += 16 * MIN;
    const approve = split(await run("/v1/admin/approve", { member_id: pending }));
    hub.now += 16 * MIN;
    const freeze = split(await run("/v1/admin/freeze", {}));
    hub.now += 16 * MIN;
    const unfreeze = split(await run("/v1/admin/unfreeze", {}));
    const per = {
      rows_read: Math.max(invite.overhead.rows_read, approve.overhead.rows_read),
      rows_written: Math.max(invite.overhead.rows_written, approve.overhead.rows_written),
    };
    const perDay = H10.members * H10.writes_per_member_per_day;
    const pct = (n: number, of: number) => Math.round((n * perDay * 10_000) / of) / 100;
    return {
      case: "officer, steady state: the signed batch [guard, route writes, trim] trims one expired nonce row of the signer (oldest first along request_nonce_device_ts: rows read flat in the backlog); pre_read is the device lookup before the signature check",
      overhead: "pre_read + guard + trim: what a signed write adds to its route's own writes (H-05 uploads pay the same)",
      invite,
      approve,
      freeze,
      unfreeze,
      daily: {
        members: H10.members,
        signed_writes_per_member_per_day: H10.writes_per_member_per_day,
        signed_writes_per_day: perDay,
        overhead_per_write: per,
        rows_read_per_day: per.rows_read * perDay,
        rows_written_per_day: per.rows_written * perDay,
        free_rows_read_per_day: H10.free_rows_read,
        free_rows_written_per_day: H10.free_rows_written,
        share_of_free_rows_read_pct: pct(per.rows_read, H10.free_rows_read),
        share_of_free_rows_written_pct: pct(per.rows_written, H10.free_rows_written),
        h10_thresholds_pct: { rows_read: H10.read_pct, rows_written: H10.written_pct },
      },
    };
  } finally {
    await hub.dispose();
  }
}

// ---- uploads (H-05b1): rows per commitUpload / commitHeartbeat path (Kitguide Lead ruling R3: measurement only) ----

/**
 * One member uploading one section (catalog v1 has two kinds; one per upload is measured), path by path, through commitUpload and commitHeartbeat
 * (mounted by POST /v1/upload and, H-05c, POST /v1/heartbeat) on a recording D1. Steady state: each later write comes 16 minutes after the one before, so its
 * batch trims the previous nonce row. D1 reports no meta for an aborted batch, and an abort rolls every write back:
 * a refusal's batch is recorded as 0/0 and only its follow-up statements (the throttle's slot read, a freeze's audit)
 * are counted.
 */
async function measureUploads() {
  const hub = await openHub();
  try {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const KIND = "addons.inventory";
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 });
    const clock = { now: () => hub.now };
    const keys = await importHubKeys(hub.secrets);
    const sec = (ms: number, kind = KIND): UploadSection => ({ kind, consentGroup: kind, catalogVersion: 1, sectionVersion: 1, observedAt: new Date(ms).toISOString(), contentHash: bytes(32), body: JSON.stringify({ kind, entries: [] }) });
    const signer = (ts = hub.now): Signer => ({ guildId: g.guildId, memberId: m.memberId, deviceId: m.device.deviceId, timestamp: ts, body: new Uint8Array(), requestHash: bytes(32) });
    const names = new Map<string, string>(Object.entries(QUERIES).map(([n, q]) => [q.sql, n]));
    const run = async (expectCode: string | null, fn: (d: { tenant: Tenant; clock: typeof clock; keys: typeof keys }) => Promise<unknown>) => {
      const rec = recordingD1(hub.d1.members);
      const err = await fn({ tenant: new Tenant(rec.db, clock), clock, keys }).then(() => null, (e: unknown) => (e as { code?: string }).code ?? String(e));
      expect(err).toBe(expectCode);
      const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
      const first = rec.log.filter((r) => r.batch === batches[0]);
      return {
        batch: sum(first),
        follow_up: sum(rec.log.filter((r) => !first.includes(r))),
        request: sum(rec.log),
        statements: first.map((r) => `${names.get(r.sql) ?? "?"} ${r.meta ? `${r.meta.rows_read}/${r.meta.rows_written}` : "aborted"}`),
      };
    };
    const first_upload = await run(null, (d) => commitUpload(d, signer(), [sec(T0)]));
    hub.now += 16 * MIN;
    const stored = await run(null, (d) => commitUpload(d, signer(), [sec(T0 + 1)]));
    hub.now += 16 * MIN;
    const kept_newer = await run(null, (d) => commitUpload(d, signer(), [sec(T0)]));
    hub.now += 16 * MIN;
    const heartbeat_free_slot = await run(null, (d) => commitHeartbeat(d, signer()));
    hub.now += 2 * MIN;
    const heartbeat_used_slot = await run(null, (d) => commitHeartbeat(d, signer()));
    hub.now += 2 * MIN;
    const upload_throttled = await run("upload_throttled", (d) => commitUpload(d, signer(), [sec(T0 + 2)]));
    hub.now += UPLOAD_SLOT_MS;
    const mark = hub.now;
    const consent_required = await run("consent_required", (d) => commitUpload(d, signer(), [sec(T0 + 2), sec(T0 + 2, "synth.none")]));
    await commitUpload({ tenant: hub.tenant, clock, keys }, signer(mark + 1), [sec(T0 + 2)]);
    hub.now += 16 * MIN;
    const auth_replayed_below_mark = await run("auth_replayed", (d) => commitUpload(d, signer(mark), [sec(T0 + 3)]));
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    const guild_frozen = await run("guild_frozen", (d) => commitUpload(d, signer(), [sec(T0 + 3)]));
    // H-05b2 (Kitguide Lead ruling 2026-12-04 9:32 AM CT): a repeat refused upload of the device in the same 15-minute
    // window writes nothing (the heartbeat's marker, shared).
    const guild_frozen_repeat_in_window = await run("guild_frozen", (d) => commitUpload(d, signer(), [sec(T0 + 3)]));
    // Ruling F4: a frozen guild's refused heartbeats, first of the device's 15-minute slot and a repeat in it.
    hub.now += MIN;
    hub.now = (Math.floor(hub.now / UPLOAD_SLOT_MS) + 1) * UPLOAD_SLOT_MS; // the next window: its first refusal audits
    const heartbeat_frozen_first_in_slot = await run("guild_frozen", (d) => commitHeartbeat(d, signer()));
    hub.now += MIN;
    const heartbeat_frozen_repeat_in_slot = await run("guild_frozen", (d) => commitHeartbeat(d, signer()));
    const paths = { first_upload, stored, kept_newer, heartbeat_free_slot, heartbeat_used_slot };
    const slotsPerDay = (24 * 60 * MIN) / UPLOAD_SLOT_MS;
    const frozenHeartbeatDay = slotsPerDay * heartbeat_frozen_first_in_slot.request.rows_written;
    const route = await measureUploadRoute();
    const routeWorst = Object.entries({ ...route.paths, ...route.refusals }).reduce((w, [path, v]) => (v.request.rows_written > w.rows_written ? { path, rows_written: v.request.rows_written } : w), { path: "", rows_written: -1 });
    const worst = routeWorst.rows_written;
    const perDay = H10.members * H10.writes_per_member_per_day;
    const pct = (rows: number) => Math.round((rows * perDay * 10_000) / H10.free_rows_written) / 100;
    const at = (rows: number) => ({ rows_written_per_upload: rows, rows_written_per_day: rows * perDay, share_of_free_rows_written_pct: pct(rows), arithmetic: `${H10.members} members x ${H10.writes_per_member_per_day} slots/day x ${rows} rows = ${rows * perDay} rows written = ${pct(rows)}% of ${H10.free_rows_written}` });
    return {
      case: "one member, one section (catalog v1 has two section kinds, addons.inventory and core.confirmation; the measured upload holds one), through commitUpload / commitHeartbeat (commitUpload is mounted by POST /v1/upload, measured end to end in `route`; the heartbeat is mounted by H-05c's POST /v1/heartbeat, measured end to end in consent_and_heartbeat). batch: the one signedBatch [deviceUploadMark, guard, uploadClaim, sectionStore, memberUploadSlot, uploadClaimClear, sectionReceipt, trim] (H-05b2 fixup 2: the device mark, a declared replay statement, precedes the guard; heartbeat: [guard, memberHeartbeatSlot, trim]); steady state trims the previous write's nonce row. Refusals: the aborted batch writes nothing and D1 reports no meta for it (0/0); follow_up is the throttle's slot read or a freeze's refusal audit",
      paths,
      refusals: { upload_throttled, consent_required, auth_replayed_below_mark, guild_frozen, guild_frozen_repeat_in_window, heartbeat_frozen_first_in_slot, heartbeat_frozen_repeat_in_slot },
      route,
      rows_written_ceiling: {
        note: "H-05b2 (re-plan §2; ruling R3): at most 10 rows written per upload request on every upload path, measured end to end through POST /v1/upload (pre-reads, the replay probe, the batch and any follow-up), asserted by budget-rows.test.ts; target 8. Catalog v1 has two section kinds (addons.inventory and core.confirmation), and the measured upload holds one section; each further section in an upload would add its claim's delete (0-1) and insert (2-3).",
        ceiling: UPLOAD_ROWS_CEILING,
        target: UPLOAD_ROWS_TARGET,
        measured_worst: routeWorst,
      },
      freeze_audits: {
        note: "Kitguide Lead rulings F1-F4 (2026-12-04 9:12 AM CT) and 9:32 AM CT (uploads, H-05b2). A heartbeat in a used slot writes 0 rows (paths.heartbeat_used_slot: the throttle trigger rolls its whole batch back, replay row included), so a member's writing requests are capped at 96 slots a day. In a frozen guild a refused heartbeat or upload is audited once per device per 15-minute window of the hub clock, the two sharing one marker: the first writes a refused_request marker (keyed hash of device and window index) and one frozen_write_refused audit row; every later one in that window fails the marker's insert and writes 0 rows, with no extra read. So the freeze audit costs at most 96 audits (384 rows) per device per day, uploads and heartbeats together; replays answer auth_replayed and write nothing.",
        heartbeat_rows_written_first_in_slot: heartbeat_frozen_first_in_slot.request.rows_written,
        heartbeat_rows_written_repeat_in_slot: heartbeat_frozen_repeat_in_slot.request.rows_written,
        heartbeat_per_device_per_day: { slots: slotsPerDay, rows_written: frozenHeartbeatDay, share_of_free_rows_written_pct: Math.round((frozenHeartbeatDay * 10_000) / FREE.d1_rows_written) / 100 },
        upload_rows_written_first_in_window: route.refusals.guild_frozen_first_in_window.request.rows_written,
        upload_rows_written_repeat_in_window: route.refusals.guild_frozen_repeat_in_window.request.rows_written,
        per_device_per_day_uploads_and_heartbeats: { windows: slotsPerDay, audits: slotsPerDay, rows_written: frozenHeartbeatDay, share_of_free_rows_written_pct: Math.round((frozenHeartbeatDay * 10_000) / FREE.d1_rows_written) / 100 },
      },
      h10_handoff: {
        note: "Kitguide Lead ruling R3 (2026-12-04): no upload day cap and no limiter bucket in H-05; attack_day (49,299) is unchanged. Uploads are member activity, owned by H-10's budget. One upload or heartbeat per member per 15-minute slot = 96 a day. At the pinned ceiling of 10 written rows per upload (H-05b2, rows_written_ceiling), 24 members write 23.0% of the D1 Free daily writes, over H-10's 20% target: H-10 must hold the target at 8 rows per upload or get a ruling. Measured end to end through POST /v1/upload (H-05b2; at_measured_worst): the stored replace is the worst path, 9 rows (guard 2, device mark 1, the claim's delete of the older row 1, insert 3, slot 1, nonce trim 1; the route's pre-reads and the replay probe write nothing), 20.7% at 24 members; an in-place replace instead of delete + insert would make it 7 (not done: b1 keeps the approved design). Also handed to H-10 by name (Kitguide Lead ruling 2026-12-04 10:33 AM CT #3; H-10 owns cost): the purge of the expired request_nonce backlog. Each signed write trims at most NONCE_TRIM_CAP (1) expired row of its signer, oldest first along request_nonce_device_ts, so rows read and written per write stay flat whatever the backlog (route.paths.stored_after_20_expired_nonces), but under sustained writes the backlog rotates and does not shrink; it is storage only (nothing reads a leftover row) and stays until the member is forgotten or H-10 purges it.",
        members: H10.members,
        slots_per_member_per_day: H10.writes_per_member_per_day,
        uploads_per_day: perDay,
        at_ceiling: at(10),
        at_target: at(8),
        at_measured_worst: at(worst),
        h10_target_pct: H10.written_pct,
      },
    };
  } finally {
    await hub.dispose();
  }
}

// ---- POST /v1/upload (H-05b2): rows per request through the mounted route ----

/** H-05b2 (re-plan §2): rows written per upload request, on every path; target 8 (ADR 0002, H-10 hand-off). */
const UPLOAD_ROWS_CEILING = 10;
const UPLOAD_ROWS_TARGET = 8;

/**
 * One member uploading the valid fixture share (one section) through POST /v1/upload on a recording D1, path by path:
 * pre-reads, the replay probe (a batch that never commits: D1 reports no meta, 0/0), the upload batch and any follow-up
 * (the throttle's slot read, a freeze's audit). Steady state: each accepted upload comes 16 minutes after the last.
 */
async function measureUploadRoute() {
  const hub = await openHub();
  try {
    hub.now = T0;
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const pending = await addMember(hub, g.guildId, "member", "pending");
    const none = await addMember(hub, g.guildId);
    const closed = await seedGuild(hub, "closed");
    const cm = await addMember(hub, closed.guildId);
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 });
    const valid = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    const doc = (observed: number, o: { generated?: number; extra?: boolean } = {}) => {
      const d = structuredClone(valid) as typeof valid & { extra?: number };
      d.generated_at = new Date(o.generated ?? hub.now).toISOString();
      for (const s of d.sections) s.observed_at = new Date(observed).toISOString();
      if (o.extra) d.extra = 1;
      return d;
    };
    const run = async (want: number, req: Request) => {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(req, rec.db);
      expect(res.status).toBe(want);
      const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
      return { status: res.status, batches: batches.length, request: sum(rec.log) };
    };
    const sign = (who: typeof m, body: unknown, gid = g.guildId, opts = {}) => hub.sign(who.device, gid, "POST", "/v1/upload", body, opts);
    const firstReq = await sign(m, doc(T0));
    const replayCopy = firstReq.clone();
    const first_upload = await run(200, firstReq);
    const upload_throttled = await run(429, await sign(m, doc(T0)));
    const auth_replayed = await run(401, replayCopy);
    const auth_replayed_invalid_document = await run(401, await sign(m, doc(T0, { extra: true }), g.guildId, { timestamp: Number(replayCopy.headers.get("Kitguide-Timestamp")) }));
    const invalid_share = await run(422, await sign(m, doc(T0, { extra: true })));
    const future_stamp = await run(422, await sign(m, doc(hub.now + 11 * MIN)));
    const body_too_large = await run(413, await sign(m, undefined, g.guildId, { rawBody: " ".repeat(262_145) }));
    const consent_required = await run(403, await sign(none, doc(T0)));
    const member_pending = await run(403, await sign(pending, doc(T0)));
    const guild_closed = await run(403, await sign(cm, doc(T0), closed.guildId));
    hub.now += 16 * MIN;
    const stored = await run(200, await sign(m, doc(T0 + 1)));
    hub.now += 16 * MIN;
    const kept_newer = await run(200, await sign(m, doc(T0)));
    // Review 1 F2: a burst of signed writes 20+ minutes ago left 20 expired replay rows; a replace upload still trims
    // at most NONCE_TRIM_CAP of them, so it writes what `stored` writes (and, fixup 2, reads no more: the trim walks the index).
    hub.now += 16 * MIN;
    for (let i = 0; i < 20; i++) {
      const at = hub.now - 20 * MIN - i;
      await hub.raw("INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'self_forget', 'member', 'active_pending_suspended', 'allow', ?, ?)", g.guildId, m.memberId, m.device.deviceId, new Uint8Array(32).fill(i + 1), at, at, at + 15 * MIN);
    }
    const stored_after_20_expired_nonces = await run(200, await sign(m, doc(T0 + 3)));
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    hub.now = (Math.floor(hub.now / UPLOAD_SLOT_MS) + 1) * UPLOAD_SLOT_MS;
    const guild_frozen_first_in_window = await run(403, await sign(m, doc(T0 + 2)));
    hub.now += MIN;
    const guild_frozen_repeat_in_window = await run(403, await sign(m, doc(T0 + 2, { extra: true })));
    return {
      case: "POST /v1/upload end to end (H-05b2): one member, the valid fixture share (one section). request = every statement the request ran: pre-reads (device, guild, member), the replay probe when a refusal is found before the batch ([deviceUploadMark, guard, tombstone, tombstone]: replays first, never commits: 0/0), the upload batch (the same replay prefix: [deviceUploadMark, guard, ...]), and any follow-up (the throttle's slot read, a freeze's audit). batches counts D1 batches, aborted ones included.",
      paths: { first_upload, stored, kept_newer, stored_after_20_expired_nonces },
      refusals: { auth_replayed, auth_replayed_invalid_document, guild_closed, guild_frozen_first_in_window, guild_frozen_repeat_in_window, member_pending, invalid_share, future_stamp, consent_required, upload_throttled, body_too_large },
    };
  } finally {
    await hub.dispose();
  }
}

// ---- POST /v1/consent/grant and POST /v1/heartbeat (H-05c): rows per request through the mounted routes ----

/**
 * One member through the two H-05c routes on a recording D1, path by path: the signed pre-read (device), the replay
 * probe when a refusal is found before the batch (never commits: 0/0), the one guarded batch, and any follow-up (a
 * freeze's audit). Steady state: each accepted write comes 16 minutes after the last, so its batch trims that write's
 * expired nonce row.
 */
async function measureConsentAndHeartbeatRoutes() {
  const hub = await openHub();
  try {
    hub.now = T0;
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const valid = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    const doc = () => {
      const d = structuredClone(valid);
      d.generated_at = new Date(hub.now).toISOString();
      for (const s of d.sections) s.observed_at = d.generated_at;
      return d;
    };
    const run = async (want: number, req: Request) => {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(req, rec.db);
      expect(res.status).toBe(want);
      const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
      return { status: res.status, batches: batches.length, request: sum(rec.log) };
    };
    const body = { consent_group: "addons.inventory", catalog_version: 1, section_version: 1 };
    const grant = (b: unknown = body, path = "/v1/consent/grant") => hub.sign(m.device, g.guildId, "POST", path, b);
    const beat = (opts = {}) => hub.sign(m.device, g.guildId, "POST", "/v1/heartbeat", undefined, opts);
    expect((await hub.call(await beat())).status).toBe(200); // leaves the nonce row the next write trims
    hub.now += 16 * MIN;
    const firstReq = await grant();
    const replayCopy = firstReq.clone();
    const first_grant = await run(200, firstReq);
    const auth_replayed = await run(401, replayCopy);
    const unknown_consent_group = await run(422, await grant({ ...body, consent_group: "addons.nope" }));
    const consent_version_mismatch = await run(409, await grant({ ...body, section_version: 2 }));
    const bad_request = await run(400, await grant({ ...body, extra: 1 }));
    const query_string = await run(400, await grant(body, "/v1/consent/grant?x"));
    hub.now += 16 * MIN;
    const regrant = await run(200, await grant());
    hub.now += 16 * MIN;
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/upload", doc()))).status).toBe(200);
    hub.now += 16 * MIN;
    const free_slot = await run(200, await beat());
    hub.now += 2 * MIN;
    const used_slot = await run(200, await beat());
    const heartbeat_bad_request = await run(400, await beat({ rawBody: "{}" }));
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    hub.now = (Math.floor(hub.now / UPLOAD_SLOT_MS) + 1) * UPLOAD_SLOT_MS;
    const guild_frozen_first_in_window = await run(403, await beat());
    hub.now += MIN;
    const guild_frozen_repeat_in_window = await run(403, await beat());
    const guild_frozen = await run(403, await grant());
    return {
      case: "POST /v1/consent/grant and POST /v1/heartbeat end to end (H-05c): one member, one consent group (catalog v1 has two, addons.inventory and core.confirmation). request = every statement the request ran: the signed pre-read (device), the replay probe when a body refusal is found before the batch ([guard, tombstone, tombstone]: never commits, 0/0), the one batch (grant: [guard, consentGrant, auditInsert, trim]; heartbeat: H-05b1's commitHeartbeat [guard, memberHeartbeatSlot, trim]), and any follow-up (a freeze's audit). batches counts D1 batches, aborted ones included.",
      consent_grant: {
        paths: { first_grant, regrant },
        refusals: { auth_replayed, unknown_consent_group, consent_version_mismatch, bad_request, query_string, guild_frozen },
      },
      heartbeat: {
        paths: { free_slot, used_slot },
        refusals: { bad_request: heartbeat_bad_request, guild_frozen_first_in_window, guild_frozen_repeat_in_window },
      },
      note: "H-05c adds no day cap and no limiter bucket: attack_day (49,299) and the 701-write headroom are unchanged. A heartbeat shares the member's 15-minute slot with uploads (ruling R4), so it adds no writing request: at most 96 slots per member per day, and a used-slot heartbeat writes 0 rows; its free-slot path writes what uploads.paths.heartbeat_free_slot writes (the route adds only the signed pre-read). A consent grant is member activity behind a device key, priced here for H-10: one guarded batch per accepted grant, with no hub-side rate bound of its own (like the officer routes); a frozen guild's refused grants are audited once per distinct request (no per-window marker, which is for uploads and heartbeats).",
    };
  } finally {
    await hub.dispose();
  }
}

// ---- POST /v1/consent/revoke (H-07a): rows per request on both D1s, through the mounted route ----

/**
 * One member with one live, covered section (granted and uploaded through the routes), on recording D1s for the
 * members D1 and the forget_log D1, path by path. Steady state: the revoke comes 16 minutes after the member's last
 * write, so its batch trims that write's expired nonce row.
 */
async function measureConsentRevoke() {
  const hub = await openHub();
  try {
    hub.now = T0;
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const valid = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    const doc = structuredClone(valid);
    doc.generated_at = new Date(hub.now).toISOString();
    for (const s of doc.sections) s.observed_at = doc.generated_at;
    const body = { consent_group: "addons.inventory", catalog_version: 1, section_version: 1 };
    const sign = (who = m, b: unknown = body, path = "/v1/consent/revoke") => hub.sign(who.device, g.guildId, "POST", path, b);
    const run = async (want: number, req: Request) => {
      const rec = recordingD1(hub.d1.members);
      const fl = recordingD1(hub.d1.forgetLog);
      const res = await hub.call(req, rec.db, fl.db);
      expect(res.status).toBe(want);
      const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
      return { status: res.status, batches: batches.length, request: sum(rec.log), forget_log: sum(fl.log) };
    };
    expect((await hub.call(await sign(m, body, "/v1/consent/grant"))).status).toBe(200);
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/upload", doc))).status).toBe(200);
    hub.now += 16 * MIN;
    const firstReq = await sign();
    const replayCopy = firstReq.clone();
    const first_revoke = await run(200, firstReq);
    const auth_replayed = await run(401, replayCopy);
    const already_revoked = await run(200, await sign());
    const never = await addMember(hub, g.guildId);
    const consent_not_granted = await run(404, await sign(never));
    const unknown_consent_group = await run(422, await sign(m, { ...body, consent_group: "addons.nope" }));
    const bad_request = await run(400, await sign(m, { ...body, extra: 1 }));
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    const guild_frozen = await run(403, await sign());
    return {
      case: "POST /v1/consent/revoke end to end (H-07a, Kitguide Lead option B): one member with one live, covered section (one of catalog v1's two consent groups, addons.inventory and core.confirmation). request = every members-D1 statement the request ran: the signed pre-read (device), the consent pre-read (consentList), the replay probe ([guard, tombstone, tombstone]: never commits, 0/0; on every path that gets past the body, the accepted one included), the one batch [guard, consentRevoke (member migration 0002's trigger deletes the group's section in the same statement), auditInsert, trim], and any follow-up (a freeze's audit). forget_log = the forget_log D1's statements: the SELECT-only group lookup (keyed hashes plus the catalog key) on the accepted and already-revoked paths, the requested append before the batch and the completed append after it commits (accepted path only; an already-revoked group whose cycle has no completed appends one, a heal not measured here: the rows of forget_log.appendForgetEvent). batches counts members-D1 batches, aborted ones included.",
      paths: { first_revoke, already_revoked },
      refusals: { auth_replayed, consent_not_granted, unknown_consent_group, bad_request, guild_frozen },
      note: "H-07a adds no day cap and no limiter bucket: attack_day (49,299) is unchanged. A revoke is member activity behind a device key, like the grant: one guarded batch plus two forget_log appends (requested, completed) per accepted revoke, and a revoke needs an active consent, so each accepted revoke follows an accepted grant. A second revoke of the same group is a 200 no-op that writes nothing to either D1 once the cycle has its completed event (it reads forget_log once).",
    };
  } finally {
    await hub.dispose();
  }
}

// ---- OAuth starts (H-04c): rows per request, measured on the real routes ----

/** Split one start request's recorded statements: pre-reads, the reservation batch, the state (or cleanup) batch. */
function splitStart(log: readonly Recorded[]) {
  const batches = [...new Set(log.map((r) => r.batch).filter((b): b is number => b !== null))];
  if (batches.length !== 2) throw new Error("unexpected start: not two batches");
  const [first, second] = batches;
  return {
    pre_read: sum(log.filter((r) => r.batch === null)),
    reservation: sum(log.filter((r) => r.batch === first)),
    second_batch: sum(log.filter((r) => r.batch === second)),
    request: sum(log),
  };
}

/**
 * Steady state, one client in one guild: its previous start was 16 minutes earlier, so the measured start's
 * reservation trims that start's expired attempt rows and its state batch trims the expired state. The 429 case
 * is the 6th failed invite in the window: the reservation batch, then the cleanup of its own rows.
 */
async function measureOAuthStarts() {
  const hub = await openHub();
  try {
    const g = await seedGuild(hub);
    const ip = { "CF-Connecting-IP": "198.51.100.40" };
    const run = async (path: string, body: unknown, status: number) => {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(post(path, body, ip), rec.db);
      expect(res.status).toBe(status);
      return rec.log;
    };
    const code = (await createInvite(hub, g)).code;
    const enroll = { guild_id: g.guildId, invite_code: code };
    const login = { guild_id: g.guildId };
    await run("/v1/enroll/start", enroll, 200);
    hub.now += 16 * MIN;
    const enrollStart = splitStart(await run("/v1/enroll/start", enroll, 200));
    hub.now += 16 * MIN;
    await run("/v1/login/start", login, 200);
    hub.now += 16 * MIN;
    const loginStart = splitStart(await run("/v1/login/start", login, 200));
    hub.now += 16 * MIN;
    for (let i = 0; i < LIMITS.invite.perClient; i++) await run("/v1/enroll/start", { guild_id: g.guildId, invite_code: "A".repeat(22) }, 403);
    // H-04d: a 429 is one aborted reservation batch (no cleanup batch), composed as in limiter_at_caps.
    const refusal = await composedRefusal(hub, g.guildId, "/v1/enroll/start", enroll, ["oauth", "invite"], ip["CF-Connecting-IP"]);
    return {
      case: "one client, one guild, steady state: each measured start trims its previous start's expired rows (16 minutes earlier; fixup 2: at most CLEANUP_CAP a batch). pre_read is the guild lookup (and, for enroll, the invite lookup); second_batch is the state batch [oauthStatePut, (attemptUncount x2), oauthStateTrim]. H-04d: a 429 is one aborted reservation batch (composed: see limiter_at_caps) and, fixup 2, one read of a day counter",
      enroll_start: enrollStart,
      login_start: loginStart,
      refusal_429: { case: "enroll start, the client's 6th failed invite in the window (the client's invite counter refuses; nothing is counted or written; the client's oauth day counter is read, not full)", ...refusal },
    };
  } finally {
    await hub.dispose();
  }
}

// ---- OAuth callbacks (H-04d): rows per request, measured on the real routes ----

/** Split one callback's recorded statements: pre-reads, the state take, the one write batch. */
function splitCallback(log: readonly Recorded[]) {
  const batches = [...new Set(log.map((r) => r.batch).filter((b): b is number => b !== null))];
  if (batches.length !== 2) throw new Error("unexpected callback: not two batches");
  const [take, write] = batches;
  return {
    pre_read: sum(log.filter((r) => r.batch === null)),
    take: sum(log.filter((r) => r.batch === take)),
    write_batch: sum(log.filter((r) => r.batch === write)),
    request: sum(log),
  };
}

/**
 * Each path through the callback once, after its start (the start's own rows are in oauth_starts): a default enroll,
 * an enroll with linked roles, a login replacing the member's earlier pairing code, and a login with linked roles.
 */
async function measureCallbacks() {
  // One fresh D1 per case: the members' keyed hashes are random, and a second member's hash sorting next to the
  // measured one would add a read to a unique-index check.
  const measure = async (steps: (hub: Hub, g: Awaited<ReturnType<typeof seedGuild>>, discordId: string) => Promise<ReturnType<typeof splitCallback>>) => {
    const hub = await openHub();
    try {
      return await steps(hub, await seedGuild(hub), fakeSnowflake());
    } finally {
      await hub.dispose();
    }
  };
  const run = async (hub: Hub, flow: { state: string; cookie: string }, code: string) => {
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(callbackRequest({ code, state: flow.state }, flow.cookie), rec.db);
    expect(res.status).toBe(200);
    return splitCallback(rec.log);
  };
  const enrollOnce = async (hub: Hub, g: Awaited<ReturnType<typeof seedGuild>>, discordId: string, linkedRoles: boolean) => {
    const flow = await startFlow(hub, g.guildId, { inviteCode: (await createInvite(hub, g)).code, linkedRoles });
    return run(hub, flow, hub.idp.consent(discordId, linkedRoles ? "identify_linked_roles" : "identify").code);
  };
  const loginOnce = async (hub: Hub, g: Awaited<ReturnType<typeof seedGuild>>, discordId: string, linkedRoles: boolean) => {
    const flow = await startFlow(hub, g.guildId, { linkedRoles });
    return run(hub, flow, hub.idp.consent(discordId, linkedRoles ? "identify_linked_roles" : "identify").code);
  };
  const enroll = await measure((hub, g, id) => enrollOnce(hub, g, id, false));
  const enrollLinked = await measure((hub, g, id) => enrollOnce(hub, g, id, true));
  const login = await measure(async (hub, g, id) => (await enrollOnce(hub, g, id, false), loginOnce(hub, g, id, false)));
  const loginLinked = await measure(async (hub, g, id) => (await enrollOnce(hub, g, id, false), await loginOnce(hub, g, id, false), loginOnce(hub, g, id, true)));
  return {
    case: "one member in a fresh guild per case: pre_read is the state, guild, member-by-login-hash (and, for enroll, invite) lookups; take is the single-use state delete; write_batch is the one guarded batch. A login replaces the member's earlier pairing code (the upsert's update path). Add the start's own rows (oauth_starts) for a whole Discord login.",
    enroll,
    enroll_linked_roles: enrollLinked,
    login,
    login_linked_roles: loginLinked,
  };
}

// ---- device pairs (H-04e): rows per request, measured on the real route ----

/**
 * One pair per case in a fresh guild: a pending member's first device, and an active member's new PC replacing the
 * one device it had. pre_read: guild, pairing by code hash, the member's status after; reservation: the pair
 * attempt's counters (window and day, client and guild) and trims; write_batch: the one guarded batch.
 */
async function measurePairs() {
  const once = async (replace: boolean) => {
    const hub = await openHub();
    try {
      const keys = await importHubKeys(hub.secrets);
      const g = await seedGuild(hub);
      // The measured member's id sorts after the owner's (and every row keyed by it last in the guild), so the range
      // checks read the same rows every run.
      const memberId = "f".repeat(32);
      const ctx = { guildId: g.guildId, memberId };
      await hub.tenant.query(ctx, "memberInsert", { role: "member", status: replace ? "active" : "pending", created_at: hub.now, updated_at: hub.now });
      if (replace) {
        const old = await TestDevice.create();
        await hub.tenant.query(ctx, "deviceInsert", { device_id: old.deviceId, key_alg: "ed25519", public_key: old.publicKey, created_at: hub.now });
      }
      const code = newPairingCode();
      await hub.tenant.batch({ guildId: g.guildId, memberId }, [["pairingPut", { code_hash: await lookupHash(keys, "pairing-code", normalisePairingCode(code) ?? ""), expires_at: hub.now + PAIRING_TTL_MS }]]);
      // The new device id sorts after every device id already in the guild, so the unique-index checks read the same
      // neighbours every run (a random id on either side of the old one made the count flap by one).
      const ids = (await hub.d1.members.prepare("SELECT device_id FROM device WHERE guild_id = ?").bind(g.guildId).all<{ device_id: string }>()).results.map((r) => r.device_id);
      let d = await TestDevice.create();
      while (ids.some((id) => id >= d.deviceId)) d = await TestDevice.create();
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(await hub.sign(d, g.guildId, "POST", "/v1/devices/pair", { public_key: toBase64Url(d.publicKey), pairing_code: code }), rec.db);
      expect(res.status).toBe(201);
      const batches = [...new Set(rec.log.map((r) => r.batch).filter((b): b is number => b !== null))];
      if (batches.length !== 2) throw new Error("unexpected pair: not two batches");
      const [reservation, write] = batches;
      return {
        pre_read: sum(rec.log.filter((r) => r.batch === null)),
        reservation: sum(rec.log.filter((r) => r.batch === reservation)),
        write_batch: sum(rec.log.filter((r) => r.batch === write)),
        request: sum(rec.log),
      };
    } finally {
      await hub.dispose();
    }
  };
  return {
    case: "one pair per fresh guild. pre_read: guild, pairing by code hash, member status after; reservation: the pair window and pair_day counters (client, guild) and their trims; write_batch: [pairClaim (guard), pairingTake, deviceRevokeAll, deviceInsert, requestNonceInsert, auditInsert, attemptUncount x2, pairClaimClear]. Add the login's own rows (oauth_starts, oauth_callbacks.login) for a whole new-PC pairing.",
    first_device: await once(false),
    replace_device: await once(true),
  };
}

/** H-04e part B: GET /v1/devices/me per call, on the real route: an active device and a revoked one. Reads only. */
async function measureDeviceMe() {
  const hub = await openHub();
  try {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    const once = async (d: TestDevice) => {
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(await hub.sign(d, g.guildId, "GET", "/v1/devices/me"), rec.db)).status).toBe(200);
      return sum(rec.log);
    };
    return {
      case: "one signed GET: active = deviceStatus + memberGet; revoked = deviceStatus only. No write (no request_nonce row, no reservation)",
      active: await once(g.owner.device),
      revoked: await once(m.device),
    };
  } finally {
    await hub.dispose();
  }
}

/**
 * H-06a: GET /v1/me per call, on the real route: a member with one live, covered section (and its consent), a member
 * with none, and a revoked device (401 after the device pre-read). Reads only.
 */
async function measureMe() {
  const hub = await openHub();
  try {
    const g = await seedGuild(hub);
    const ctx = { guildId: g.guildId, memberId: g.owner.memberId };
    await hub.tenant.query(ctx, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    const body = JSON.stringify({ kind: "addons.inventory", section_version: 1, consent_group: "addons.inventory", observed_at: new Date(hub.now).toISOString(), source: "addon_files", confidence: "verified", entries: [] });
    await hub.tenant.query(ctx, "sectionStore", { kind: "addons.inventory", observed_at: hub.now, observed_sub_ns: 0, expires_at: hub.now + RETENTION_MS, content_hash: bytes(32), body, consent_group: "addons.inventory", catalog_version: 1, section_version: 1 });
    const none = await addMember(hub, g.guildId);
    const revoked = await addMember(hub, g.guildId);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, revoked.device.deviceId);
    const once = async (d: TestDevice, status: number) => {
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(await hub.sign(d, g.guildId, "GET", "/v1/me"), rec.db)).status).toBe(status);
      return sum(rec.log);
    };
    return {
      case: "one signed GET: deviceFind + guildGet + memberGet + sectionListMember + consentList + contactList + memberDiscordLinked (H-06b) (a revoked device: deviceFind only, 401). No write (no request_nonce row, no reservation)",
      one_section: await once(g.owner.device, 200),
      no_section: await once(none.device, 200),
      revoked: await once(revoked.device, 401),
    };
  } finally {
    await hub.dispose();
  }
}

/**
 * H-06b: GET /v1/guild/addons per call, on the real route: a guild of 6 members (the viewer and 5 others) where all
 * 5 others share one live, covered section; the same guild size with nobody sharing; a pending viewer (403 after
 * memberGet); a revoked device (401 after the device pre-read). Reads only.
 */
async function measureGuildAddons() {
  // Fixed bytes, not bytes(): later measurements keep their place in the deterministic sequence.
  const body = (at: number, kind: string) => JSON.stringify(kind === "addons.inventory"
    ? { kind, section_version: 1, consent_group: kind, observed_at: new Date(at).toISOString(), source: "addon_files", confidence: "verified", entries: [] }
    : { kind, section_version: 1, consent_group: kind, observed_at: new Date(at).toISOString(), source: "saved_variables", confidence: "verified", core_revision: 1, result: "observed" });
  const store = async (at: Hub, guildId: string, memberId: string, kind = "addons.inventory") => {
    const ctx = { guildId, memberId };
    await at.tenant.query(ctx, "consentGrant", { consent_group: kind, audience: kind === "addons.inventory" ? "guild" : "self", catalog_version: 1, section_version: 1, granted_at: at.now });
    await at.tenant.query(ctx, "sectionStore", { kind, observed_at: at.now, observed_sub_ns: 0, expires_at: at.now + RETENTION_MS, content_hash: new Uint8Array(32).fill(9), body: body(at.now, kind), consent_group: kind, catalog_version: 1, section_version: 1 });
  };
  const once = async (at: Hub, d: TestDevice, guildId: string, status: number, matrixReads?: number[]) => {
    const rec = recordingD1(at.d1.members);
    expect((await at.call(await at.sign(d, guildId, "GET", "/v1/guild/addons"), rec.db)).status).toBe(status);
    matrixReads?.push(...rec.log.filter((r) => r.sql === QUERIES.sectionMatrixGuild.sql).map((r) => r.meta?.rows_read ?? -1));
    return sum(rec.log);
  };
  const plain: number[] = [];
  const hub = await openHub();
  let base: Record<"five_sharers" | "none_sharing" | "pending" | "revoked", ReturnType<typeof sum>>;
  try {
    const sharing = await seedGuild(hub);
    for (let i = 0; i < 5; i++) await store(hub, sharing.guildId, (await addMember(hub, sharing.guildId)).memberId);
    const quiet = await seedGuild(hub);
    for (let i = 0; i < 5; i++) await addMember(hub, quiet.guildId);
    const pending = await addMember(hub, sharing.guildId, "member", "pending");
    const revoked = await addMember(hub, sharing.guildId);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, sharing.guildId, revoked.device.deviceId);
    base = {
      five_sharers: await once(hub, sharing.owner.device, sharing.guildId, 200, plain),
      none_sharing: await once(hub, quiet.owner.device, quiet.guildId, 200),
      pending: await once(hub, pending.device, sharing.guildId, 403),
      revoked: await once(hub, revoked.device, sharing.guildId, 401),
    };
  } finally {
    await hub.dispose();
  }
  // In a hub of its own, opened only after the first is disposed: nested hubs share one global fetch spy, and the
  // inner dispose would restore the real fetch under the outer one (and run a second workerd at once). The five
  // sharers also share core.confirmation (audience self). The matrix reads only addons.inventory: the 5 core rows are
  // never read; at most 1 more row, the index range's end probe landing on the next kind.
  expect(vi.isMockFunction(globalThis.fetch), "no hub may still be open").toBe(false);
  const coreHub = await openHub();
  const coreReads: number[] = [];
  let five_sharers_with_core: ReturnType<typeof sum>;
  try {
    const withCore = await seedGuild(coreHub);
    for (let i = 0; i < 5; i++) {
      const memberId = (await addMember(coreHub, withCore.guildId)).memberId;
      for (const kind of ["addons.inventory", "core.confirmation"]) await store(coreHub, withCore.guildId, memberId, kind);
    }
    five_sharers_with_core = await once(coreHub, withCore.owner.device, withCore.guildId, 200, coreReads);
  } finally {
    await coreHub.dispose();
  }
  expect([coreReads.length, plain.length]).toEqual([1, 1]);
  expect((coreReads[0] ?? 99) - (plain[0] ?? 0)).toBeLessThanOrEqual(1);
  return {
    case: "one signed GET: deviceFind + guildGet + memberGet + memberListStatus + one sectionMatrixGuild per matrix kind (catalog v1: addons.inventory; core.confirmation has audience self and is never read) (a pending or suspended viewer stops after memberGet, 403; a revoked device after deviceFind, 401). No write (no request_nonce row, no reservation). Grows with the guild: one row per member and one per live, covered section (MATRIX_LIMIT 1000 each; hitting the cap is 500 matrix_too_large, not a truncated 200)",
    five_sharers: base.five_sharers,
    five_sharers_with_core,
    none_sharing: base.none_sharing,
    pending: base.pending,
    revoked: base.revoked,
  };
}

/**
 * H-04e part B: the most rows one admitted pair can write and read, on the real route, with a backlog in both pair
 * buckets so each trim deletes its CLEANUP_CAP: a failed pair (well signed, unknown code: the reservation only) and
 * a successful pair replacing a device (the reservation and the write batch).
 */
async function measurePairWorst() {
  const hub = await openHub();
  try {
    const keys = await importHubKeys(hub.secrets);
    const g = await seedGuild(hub);
    hub.now += 20 * MIN;
    let tag = 0;
    const backlog = async () => {
      const end = windowEnd(hub.now, LIMITS.pair.windowMs) - LIMITS.pair.windowMs;
      const t = ++tag;
      const put = (bucket: string, i: number) => hub.d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, ?, ?, 'client', ?, ?, 1, 5)")
        .bind(g.guildId, bucket, end, det32(`pair-backlog-${t}-${bucket}-${i}`), end - 60_000);
      await hub.d1.members.batch(["pair", "pair_day"].flatMap((b) => [0, 1, 2, 3].map((i) => put(b, i))));
    };
    const memberId = "f".repeat(32);
    const ctx = { guildId: g.guildId, memberId };
    await hub.tenant.query(ctx, "memberInsert", { role: "member", status: "active", created_at: hub.now, updated_at: hub.now });
    const old = await TestDevice.create();
    await hub.tenant.query(ctx, "deviceInsert", { device_id: old.deviceId, key_alg: "ed25519", public_key: old.publicKey, created_at: hub.now });
    const ids = (await hub.d1.members.prepare("SELECT device_id FROM device WHERE guild_id = ?").bind(g.guildId).all<{ device_id: string }>()).results.map((r) => r.device_id);
    const fresh = async () => {
      let d = await TestDevice.create();
      while (ids.some((id) => id >= d.deviceId)) d = await TestDevice.create();
      ids.push(d.deviceId);
      return d;
    };
    let client = 10;
    const measure = async (d: TestDevice, code: string, status: number) => {
      await backlog();
      const req = await hub.sign(d, g.guildId, "POST", "/v1/devices/pair", { public_key: toBase64Url(d.publicKey), pairing_code: code });
      const headers = new Headers(req.headers);
      headers.set("CF-Connecting-IP", `198.51.100.${++client}`);
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(new Request(req, { headers }), rec.db)).status).toBe(status);
      hub.now += LIMITS.pair.windowMs;
      return sum(rec.log);
    };
    const failed = await measure(await fresh(), newPairingCode(), 403);
    const code = newPairingCode();
    await hub.tenant.batch(ctx, [["pairingPut", { code_hash: await lookupHash(keys, "pairing-code", normalisePairingCode(code) ?? ""), expires_at: hub.now + PAIRING_TTL_MS }]]);
    const replaced = await measure(await fresh(), code, 201);
    return { failed_pair_unknown_code: failed, pair_replacing_a_device: replaced };
  } finally {
    await hub.dispose();
  }
}

// ---- the limiter at the new caps (H-04d, Kitguide Lead ruling 2026-12-03 #2; fixup 0: counter rows) ----

const det32 = (tag: string) => new Uint8Array(createHash("sha256").update(tag).digest());
/** Seeded client keys start with 4 zero bytes, so they sort before any real client key (an HMAC) in the key. */
const seedKey = (i: number) => {
  const k = det32(`limiter-seed-${i}`);
  k.fill(0, 0, 4);
  return k;
};

/**
 * Fill `bucket` of `guildId`'s current window with `n` attempts from `n` distinct seeded clients (one counter row
 * each, and the guild's counter at `n`), and the guild with `states` live states.
 */
async function fill(hub: Hub, guildId: string, bucket: Bucket, n: number, states = 0) {
  const { perClient, perGuild, windowMs } = LIMITS[bucket];
  const end = windowEnd(hub.now, windowMs);
  const put = (scope: string, key: Uint8Array, count: number, limit: number) => hub.d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(guildId, bucket, end, scope, key, hub.now, count, limit);
  for (let i = 0; i < n; i += 100) await hub.d1.members.batch(Array.from({ length: Math.min(100, n - i) }, (_, j) => put("client", seedKey(i + j), 1, perClient)));
  if (n > 0) await put("guild", new Uint8Array(32), n, perGuild).run();
  const state = (i: number) => hub.d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, 'identify', ?, ?)")
    .bind(guildId, det32(`limiter-state-${i}`), det32(`limiter-browser-${i}`), hub.now, hub.now + 10 * MIN);
  for (let i = 0; i < states; i += 100) await hub.d1.members.batch(Array.from({ length: Math.min(100, states - i) }, (_, j) => state(i + j)));
}

/** Set `guildId`'s oauth day counter for the hub clock's UTC day to `n` (fixup 2; seeded directly). */
async function fillDay(hub: Hub, guildId: string, n: number) {
  await hub.d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, 'oauth_day', ?, 'guild', ?, ?, ?, ?)")
    .bind(guildId, dayEnd(hub.now), new Uint8Array(32), hub.now, n, LIMITS.oauth.day?.perGuild ?? 0).run();
}

/**
 * Rows an aborted reservation reads. D1 reports no meta for a batch that fails, so this runs the same counter
 * statements (reservationCalls), at the same state, with the limit lifted so they succeed, up to and including the
 * one whose count passes its real limit (an upsert reads the same rows whether its CHECK then passes or fails). The
 * lifted counts stay, so this is the last thing a scenario does. A refusal writes nothing: the abort rolls it back.
 */
async function refusedReservation(hub: Hub, guildId: string, buckets: readonly Bucket[], key: Uint8Array): Promise<Rows> {
  let read = 0;
  for (const call of reservationCalls(hub.now, buckets, key, hub.limits)) {
    const [name, params] = call;
    if (name !== "attemptCount") break;
    read += (await hub.tenant.query({ guildId }, name, { ...params, n_limit: 65_535 })).rowsRead;
    const n = await hub.count("SELECT n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND expires_at = ? AND scope = ? AND key_hash = ?", guildId, String(params.bucket), Number(params.expires_at), String(params.scope), params.key_hash as never);
    if (n > Number(params.n_limit)) return { rows_read: read, rows_written: 0 };
  }
  throw new Error("refusedReservation: nothing was refused");
}

/**
 * A refused start's rows, on the real route: its reads outside any batch (the guild pre-read and, fixup 2, the day
 * counter read), its lockout audit batch if it wrote one (measured), and its aborted reservation (composed).
 */
async function composedRefusal(hub: Hub, guildId: string, path: string, body: unknown, buckets: readonly Bucket[], ip: string) {
  const rec = recordingD1(hub.d1.members);
  expect((await hub.call(post(path, body, { "CF-Connecting-IP": ip }), rec.db)).status).toBe(429);
  const pre = sum(rec.log.filter((r) => r.batch === null));
  const audit = sum(rec.log.filter((r) => r.batch !== null && r.meta !== undefined));
  const key = await lookupHash(await importHubKeys(hub.secrets), "client", ip);
  const reservation = await refusedReservation(hub, guildId, buckets, key);
  return { pre_read: pre, reservation, lockout_audit: audit, request: add(add(pre, reservation), audit) };
}

/**
 * Worst cases at the new caps (one guild): an admission when the bucket holds cap - 1 (and the guild that many live
 * states), a refusal when the guild cap is reached, a flooding client's refusal at its own limit in a full guild, and
 * the first admission of a window after a full one (it deletes the ended window's counters). Admissions are measured
 * on the real routes; refusals (aborted batches) are composed by refusedReservation. Every refusal writes nothing.
 */
async function measureLimiterAtCaps() {
  // One fresh D1 per scenario: guild ids are random, and another guild's rows sorting right after the measured
  // guild's would add a boundary read to every range scan.
  const scenario = async <T>(f: (hub: Hub) => Promise<T>): Promise<T> => {
    const hub = await openHub();
    try {
      return await f(hub);
    } finally {
      await hub.dispose();
    }
  };
  const route = async (hub: Hub, path: string, body: unknown, ip: string, status: number) => {
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(post(path, body, { "CF-Connecting-IP": ip }), rec.db);
    expect(res.status).toBe(status);
    return splitStart(rec.log);
  };
  const loginAdmitted = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    await fill(hub, g.guildId, "oauth", LIMITS.oauth.perGuild - 1, LIMITS.oauth.perGuild - 1);
    return route(hub, "/v1/login/start", { guild_id: g.guildId }, "198.51.100.150", 200);
  });
  const guildFull = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    await fill(hub, g.guildId, "oauth", LIMITS.oauth.perGuild);
    return composedRefusal(hub, g.guildId, "/v1/login/start", { guild_id: g.guildId }, ["oauth"], "198.51.100.151");
  });
  const enrollAdmitted = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    await fill(hub, g.guildId, "oauth", LIMITS.oauth.perGuild - 1, LIMITS.oauth.perGuild - 1);
    await fill(hub, g.guildId, "invite", LIMITS.invite.perGuild - 1);
    return route(hub, "/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, "198.51.100.152", 200);
  });
  const flooder = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    await fill(hub, g.guildId, "oauth", LIMITS.oauth.perGuild - LIMITS.oauth.perClient);
    for (let i = 0; i < LIMITS.oauth.perClient; i++) await route(hub, "/v1/login/start", { guild_id: g.guildId }, "198.51.100.153", 200);
    return composedRefusal(hub, g.guildId, "/v1/login/start", { guild_id: g.guildId }, ["oauth"], "198.51.100.153");
  });
  const guildDayFull = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    await fillDay(hub, g.guildId, 1000);
    const first = await composedRefusal(hub, g.guildId, "/v1/login/start", { guild_id: g.guildId }, ["oauth"], "198.51.100.155");
    const later = await composedRefusal(hub, g.guildId, "/v1/login/start", { guild_id: g.guildId }, ["oauth"], "198.51.100.156");
    return { first, later };
  });
  const afterFull = await scenario(async (hub) => {
    const g = await seedGuild(hub);
    await fill(hub, g.guildId, "oauth", LIMITS.oauth.perGuild, LIMITS.oauth.perGuild);
    hub.now += LIMITS.oauth.windowMs + 11 * MIN;
    return route(hub, "/v1/login/start", { guild_id: g.guildId }, "198.51.100.154", 200);
  });
  return {
    case: "worst cases at the new caps, one guild, one 15-minute window. Admissions: real routes (pre_read, reservation batch, state batch). Refusals: one aborted reservation batch, which D1 reports no meta for, so reservation is composed from the same counter statements, at the same state, with the limit lifted, up to the one that aborts; a refusal counts nothing (pre_read includes fixup 2's day counter read; lockout_audit is the once-a-day audit batch, measured). H-04d fixup 0: counter rows, so these do not grow with the cap (H-04d's count-based limiter read 1507 / 2014 / 503 / 12 here).",
    caps: LIMITS,
    cleanup_cap: CLEANUP_CAP,
    cases: {
      login_start_admitted_at_cap: { case: "oauth bucket at cap - 1 (499 clients counted, 499 live states)", ...loginAdmitted },
      enroll_start_admitted_at_cap: { case: "oauth bucket at cap - 1 and invite bucket at cap - 1 (a valid invite)", ...enrollAdmitted },
      refusal_guild_cap: { case: "login start from a new client, the oauth bucket full (500 counted): the client's count passes, the guild's refuses", ...guildFull },
      refusal_flooding_client: { case: "login start from a client at its own limit (10) in a guild at the cap: the client's counter refuses first", ...flooder },
      refusal_guild_day_budget_first: { case: "fixup 2: login start from a new client, the guild's oauth day budget full (1000): the guild's day counter refuses; the first such refusal of the UTC day writes the lockout audit [tombstoneAdd budget_lockout, auditInsert start_budget_exhausted]", ...guildDayFull.first },
      refusal_guild_day_budget_later: { case: "fixup 2: the next such refusal that day: the audit batch aborts on the day's tombstone, nothing written", ...guildDayFull.later },
      first_admission_after_full_window: { case: "login start 11 minutes into the window after a full one (500 client counters, the guild's, 500 states, all ended): fixup 2: it deletes CLEANUP_CAP of them (1 counter per bucket, 2 states), not all (H-04d before fixup 2: 501 counters and 500 states, ~1,005 rows written); later admissions take the rest", ...afterFull },
    },
  };
}

// ---- the attack day (H-04d fixup 2) vs the D1 Free daily allowance ----

/** Cloudflare Free plan daily limits (MODULE rule 16: Workers Free, D1 Free). */
const FREE = { worker_requests: 100_000, d1_rows_read: 5_000_000, d1_rows_written: 100_000 } as const;
/** Guilds the hub budgets for through G1 (the real one and H-11's two test guilds; ADR 0002 "H-04d fixup 2"). */
const GUILDS = 3;

/**
 * Seed a backlog in `guildId` for every bucket a start trims (ended counters, ended states), so each trim of the next
 * start deletes its full cap: the most a start can write (fixup 2's per-batch maximum).
 */
let backlogs = 0;
async function backlogAll(hub: Hub, guildId: string) {
  const end = windowEnd(hub.now, LIMITS.oauth.windowMs) - LIMITS.oauth.windowMs; // the window that just ended
  const tag = ++backlogs;
  const put = (bucket: string, i: number) => hub.d1.members.prepare("INSERT INTO attempt_counter (guild_id, bucket, expires_at, scope, key_hash, created_at, n, n_limit) VALUES (?, ?, ?, 'client', ?, ?, 1, 5)")
    .bind(guildId, bucket, end, det32(`backlog-${tag}-${bucket}-${i}`), end - 60_000);
  const state = (i: number) => hub.d1.members.prepare("INSERT INTO oauth_state (guild_id, state_hash, browser_hash, invite_id, scope_set, created_at, expires_at) VALUES (?, ?, ?, NULL, 'identify', ?, ?)")
    .bind(guildId, det32(`backlog-${tag}-state-${i}`), det32(`backlog-${tag}-browser-${i}`), end - 10 * MIN, end - 1);
  await hub.d1.members.batch([...["oauth", "oauth_day", "invite"].flatMap((b) => [0, 1, 2, 3].map((i) => put(b, i))), ...[0, 1, 2, 3].map(state)]);
}

/**
 * The worst UTC day one guild's start budget allows an unauthenticated flood (Kitguide Lead ruling 2026-12-03 4:37
 * PM CT #5): every one of the guild's 1,000 admitted starts at the most rows any start path can write (login, enroll
 * with a bad invite, enroll with a valid invite, each with every trim deleting its cap), plus the day's one lockout
 * audit; every refusal writes nothing else. Then the bound for 3 guilds against the D1 Free 100,000 writes, and a
 * simulated day on the real routes (1,000 enroll starts with a valid invite from 50 addresses, after a day like it,
 * then 100 refused starts) that must stay under the bound. Reads: every Workers Free request at the worst per request.
 */
async function measureAttackDay(limiter: Awaited<ReturnType<typeof measureLimiterAtCaps>>) {
  const day = LIMITS.oauth.day;
  if (!day) throw new Error("the oauth bucket has a day budget");
  const paths = async () => {
    const hub = await openHub();
    try {
      const g = await seedGuild(hub);
      const code = (await createInvite(hub, g)).code;
      hub.now += 20 * MIN;
      let client = 170;
      const measure = async (path: string, body: unknown, status: number) => {
        await backlogAll(hub, g.guildId);
        const rec = recordingD1(hub.d1.members);
        const res = await hub.call(post(path, body, { "CF-Connecting-IP": `198.51.100.${++client}` }), rec.db);
        expect(res.status).toBe(status);
        hub.now += LIMITS.oauth.windowMs;
        return sum(rec.log);
      };
      return {
        login_start: await measure("/v1/login/start", { guild_id: g.guildId }, 200),
        enroll_start_bad_invite: await measure("/v1/enroll/start", { guild_id: g.guildId, invite_code: "B".repeat(22) }, 403),
        enroll_start_valid_invite: await measure("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, 200),
      };
    } finally {
      await hub.dispose();
    }
  };
  const worst = await paths();
  const perStart = {
    rows_read: Math.max(...Object.values(worst).map((r) => r.rows_read)),
    rows_written: Math.max(...Object.values(worst).map((r) => r.rows_written)),
  };
  const lockout = limiter.cases.refusal_guild_day_budget_first.lockout_audit;
  const refusals = Object.entries(limiter.cases).filter(([name]) => name.startsWith("refusal_")).map(([, c]) => c.request);
  const perRefusal = { rows_read: Math.max(...refusals.map((r) => r.rows_read)), rows_written: limiter.cases.refusal_guild_day_budget_later.request.rows_written };
  const pct = (x: number, of: number) => Math.round((x * 10_000) / of) / 100;
  const guildDay = { rows_written: day.perGuild * perStart.rows_written + lockout.rows_written, rows_read: day.perGuild * perStart.rows_read + lockout.rows_read };
  const three = { guilds: GUILDS, rows_written: GUILDS * guildDay.rows_written, share_of_free_rows_written_pct: pct(GUILDS * guildDay.rows_written, FREE.d1_rows_written) };
  // H-04e part B: the pair bucket's UTC-day budget (pair_day) on the same day, in the same 3 guilds: every admitted
  // pair at the most rows any pair path writes (with full trims), plus the day's one pair lockout audit (the same two
  // rows as the start lockout: tombstone + audit).
  const pairDay = LIMITS.pair.day;
  if (!pairDay) throw new Error("the pair bucket has a day budget");
  const pairPaths = await measurePairWorst();
  const perPair = {
    rows_read: Math.max(...Object.values(pairPaths).map((r) => r.rows_read)),
    rows_written: Math.max(...Object.values(pairPaths).map((r) => r.rows_written)),
  };
  const pairGuildDay = { rows_written: pairDay.perGuild * perPair.rows_written + lockout.rows_written, rows_read: pairDay.perGuild * perPair.rows_read + lockout.rows_read };
  const withPairs = {
    case: `H-04e: the pair bucket's UTC-day budget (pair_day ${pairDay.perGuild} per guild; Kitguide Lead rulings 2026-12-03 9:35 and 9:59 PM CT, was 500 then 250), every admitted pair at the most rows any pair path writes (with full trims), plus the day's one pair lockout audit`,
    pair_day_budget: pairDay,
    per_admitted_pair_with_full_trims: pairPaths,
    worst_per_admitted_pair: perPair,
    one_guild_pair_day_bound: { admitted_pairs: pairDay.perGuild, ...pairGuildDay, share_of_free_rows_written_pct: pct(pairGuildDay.rows_written, FREE.d1_rows_written) },
    informational: {
      failed_pair_unknown_code_rows_written: pairPaths.failed_pair_unknown_code.rows_written,
      note: "informational only, not used in any bound: an anonymous failed pair (well signed, unknown code) writes only its reservation; every bound prices each admitted pair at worst_per_admitted_pair",
    },
  };
  // H-04e fixup 2 (Kitguide Lead rulings 2026-12-03 9:59 PM CT): every day-budgeted bucket at its guild day cap, each
  // admission at the most expensive measured path of that bucket, plus its lockout audit; no reachability exclusions.
  const worstByBucket: Record<string, { what: string; worst: Rows }> = { oauth: { what: "worst_per_admitted_start", worst: perStart }, pair: { what: "worst_per_admitted_pair", worst: perPair } };
  const dayBuckets = (Object.keys(LIMITS) as Bucket[]).flatMap((b) => {
    const d = LIMITS[b].day;
    if (!d) return [];
    const w = worstByBucket[b];
    if (!w) throw new Error(`day budget ${d.bucket} has no measured worst path`);
    return [{ bucket: b, day_bucket: d.bucket, guild_day_cap: d.perGuild, worst_path: w.what, worst_path_rows_written: w.worst.rows_written, lockout_audit_rows_written: lockout.rows_written, rows_written: d.perGuild * w.worst.rows_written + lockout.rows_written }];
  });
  const everyPerGuild = dayBuckets.reduce((n, b) => n + b.rows_written, 0);
  const everyWritten = GUILDS * everyPerGuild;
  const everyDayCap = {
    case: "every day-budgeted bucket of every guild at its guild day cap, each admitted attempt at the most rows written by any measured path of that bucket (full trims), plus that bucket's lockout audit, in 3 guilds on the same UTC day; no path excluded as unreachable. Asserted <= 50% of the D1 Free writes. The 50% covers attempts the limiter admits; writes behind a member's Discord login or device key are member activity (H-10)",
    guilds: GUILDS,
    buckets: dayBuckets,
    arithmetic: `${GUILDS} x (${dayBuckets.map((b) => `${b.guild_day_cap.toLocaleString("en-US")} x ${b.worst_path_rows_written}`).join(" + ")} + ${dayBuckets.map((b) => b.lockout_audit_rows_written).join(" + ")}) = ${GUILDS} x ${everyPerGuild.toLocaleString("en-US")} = ${everyWritten.toLocaleString("en-US")} rows written = ${pct(everyWritten, FREE.d1_rows_written).toFixed(2)}% of ${FREE.d1_rows_written.toLocaleString("en-US")}`,
    rows_written: everyWritten,
    share_of_free_rows_written_pct: pct(everyWritten, FREE.d1_rows_written),
  };
  const perRequestRead = Math.max(perStart.rows_read, perRefusal.rows_read, perPair.rows_read);
  return {
    case: "fixup 2: the worst UTC day of one guild's start budget, and 3 guilds, against the D1 Free daily allowance. Admitted starts are bounded by the guild day budget (1,000, login and enroll together); a refusal counts nothing and writes nothing but the day's one lockout audit. worst_per_admitted_start: each start path measured on the real routes with a backlog in every bucket it trims (each trim deletes its CLEANUP_CAP); the bound takes the worst path for every start.",
    free_plan_per_day: FREE,
    day_budget: day,
    cleanup_cap: CLEANUP_CAP,
    per_admitted_start_with_full_trims: worst,
    worst_per_admitted_start: perStart,
    lockout_audit: { first_refusal_of_the_day: lockout, later_refusals: perRefusal },
    one_guild_day_bound: { admitted_starts: day.perGuild, ...guildDay, share_of_free_rows_written_pct: pct(guildDay.rows_written, FREE.d1_rows_written) },
    three_guilds: three,
    with_pairs: withPairs,
    every_day_cap_at_worst_path: everyDayCap,
    simulated_day: await simulateAttackDay(perStart, perRefusal, lockout),
    hub_wide_reads: { note: "every Workers Free request of the day (any guilds, addresses, admitted or refused) at the worst rows read per request", requests_per_day: FREE.worker_requests, rows_read_per_request: perRequestRead, rows_read: perRequestRead * FREE.worker_requests, share_of_free_rows_read_pct: pct(perRequestRead * FREE.worker_requests, FREE.d1_rows_read) },
  };
}

/**
 * One guild, two simulated UTC days on the real routes: each day the guild's whole day budget of enroll starts with
 * one valid invite code (the costliest admitted path: three counter buckets and the invite slot's release), each
 * address its own day budget, spread over the day's 96 windows; the second day is measured, with the first day's
 * leftovers to trim, and ends with a tenth as many refused starts (the first writes the lockout audit).
 * H-04e1: on the scaled limits (test/helpers-limits.ts: 120 a day, 6 per address, 20 addresses; production 1,000,
 * 20, 50), so it takes ~260 requests, not 2,200. What it checks is per start: measured <= admitted x the worst start
 * + the lockout audit (bound_at_this_budget), the same inequality one_guild_day_bound states at the production
 * budget, whose per-start figures are measured at the production caps (per_admitted_start_with_full_trims).
 */
async function simulateAttackDay(worstPerStart: Rows, perRefusal: Rows, lockout: Rows) {
  const hub = await openHub({ limits: SCALED });
  try {
    const g = await seedGuild(hub);
    const day = SCALED.oauth.day?.perGuild ?? 0;
    const addresses = day / (SCALED.oauth.day?.perClient ?? 1);
    const refusals = day / 10;
    const runDay = async (start: number, db?: ReturnType<typeof recordingD1>) => {
      hub.now = start;
      const code = (await createInvite(hub, g)).code;
      const tally = { admitted: 0, refused: 0 };
      for (let i = 0; i < day; i++) {
        hub.now = start + Math.floor((i * 86_400_000) / day);
        const res = await hub.call(post("/v1/enroll/start", { guild_id: g.guildId, invite_code: code }, { "CF-Connecting-IP": `198.19.${start % 7}.${i % addresses}` }), db?.db);
        expect(res.status).toBe(200);
        tally.admitted++;
      }
      for (let i = 0; i < refusals; i++) {
        const res = await hub.call(post("/v1/login/start", { guild_id: g.guildId }, { "CF-Connecting-IP": `198.19.200.${i}` }), db?.db);
        expect(res.status).toBe(429);
        tally.refused++;
      }
      return tally;
    };
    const first = dayEnd(T0);
    await runDay(first);
    const rec = recordingD1(hub.d1.members);
    const tally = await runDay(first + 86_400_000, rec);
    const bound = { rows_read: tally.admitted * worstPerStart.rows_read + tally.refused * perRefusal.rows_read + lockout.rows_read, rows_written: tally.admitted * worstPerStart.rows_written + lockout.rows_written };
    return {
      case: `one guild, day 2 of two, on scaled limits (H-04e1; day budget ${day}, ${day / addresses} per address): ${day} enroll starts with a valid invite (${addresses} addresses x ${day / addresses}), then ${refusals} refused starts; measured on the real routes (each admitted start's reservation and state batch, the refusals' reads and the one lockout audit). bound_at_this_budget: admitted x worst_per_admitted_start (+ refused x the worst refusal's reads) + the lockout audit, the one_guild_day_bound formula at this budget`,
      limits: SCALED.oauth,
      ...tally,
      measured: sum(rec.log),
      bound_at_this_budget: bound,
      lockout_audits_both_days: await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'start_budget_exhausted'", g.guildId),
    };
  } finally {
    await hub.dispose();
  }
}
