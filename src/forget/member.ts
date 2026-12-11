// Full-member forget (H-07b): the declared statements that delete every row naming one member, and the one residue.
// MODULE rule 12 and FORGET_MANIFEST: for each delete_rows table, one statement per member key (audit actor and
// subject, invite creator and redeemer, consent, contact opt-ins, character claims, sections, devices, pairing, the pair
// and upload claims, replay rows, and the member row with its D-025 Discord columns). ON DELETE CASCADE would take several of
// these with the member row; each is still explicit, so the forget is complete whatever the foreign keys do and
// verifyMemberForgotten (src/forget/verify.ts) is clean. keep_hashed and no_member_data tables are not touched,
// except for the one member tombstone this adds.
//
// Nothing here prepares a statement: memberForgetCalls returns declared tenant calls (src/db/queries.ts) that the
// route runs inside its one signedBatch (src/routes/forget.ts), so every statement is guild-scoped to the signer's
// guild and the member-keyed ones are member-scoped to the batch context (the forgotten member). H-07c's replay
// (src/forget/replay.ts) re-applies a restored or orphan forget with the same list.
import { RETENTION_MS } from "../db/columns.ts";
import type { QueryName } from "../db/queries.ts";
import type { Call } from "../db/tenant.ts";

/**
 * Per FORGET_MANIFEST delete_rows table, per member key: the statement that deletes the member's rows. A unit test
 * (test/unit/forget-member.test.ts) pins this map to the manifest, so a new member key needs a statement here.
 */
export const MEMBER_FORGET_STATEMENTS = {
  section: { member_id: "sectionForget" },
  consent: { member_id: "consentForget" },
  contact_consent: { member_id: "contactForget" },
  character_claim: { member_id: "characterClaimForget" },
  upload_claim: { member_id: "uploadClaimClear" },
  pair_claim: { member_id: "pairClaimClear" },
  pairing: { member_id: "pairingForget" },
  invite: { created_by: "inviteForgetCreator", redeemed_by: "inviteForgetRedeemer" },
  audit: { actor_member_id: "auditForgetActor", subject_member_id: "auditForgetSubject" },
  request_nonce: { member_id: "requestNonceForget" },
  device: { member_id: "deviceForget" },
  member: { member_id: "memberForget" },
} as const satisfies Record<string, Record<string, QueryName>>;

/** The member tombstone's lifetime: created at the forget's clock reading, expires RETENTION_MS (30 days) later. */
export const MEMBER_TOMBSTONE_MS = RETENTION_MS;

/**
 * The forget calls for `memberId`, in order: every member-keyed delete (the member row last), then the residue: one
 * tombstone (kind "member", `tombstoneKey` = lookupHash "member-tombstone" of the member id; never the raw id) living
 * MEMBER_TOMBSTONE_MS from `now`, and one hub audit row (forget_complete, no actor, no subject: the action and time
 * only). Run them in a batch whose context is { guildId, memberId } (the member-scoped deletes take the member from it);
 * the guild-scoped deletes bind `memberId` as an ordinary id param. Pure.
 */
export function memberForgetCalls(memberId: string, now: number, tombstoneKey: Uint8Array): Call[] {
  return [
    ["sectionForget", {}],
    ["consentForget", {}],
    ["contactForget", {}],
    ["characterClaimForget", {}],
    ["uploadClaimClear", {}],
    ["pairClaimClear", {}],
    ["pairingForget", {}],
    ["inviteForgetCreator", { created_by: memberId }],
    ["inviteForgetRedeemer", { redeemed_by: memberId }],
    ["auditForgetActor", { actor_member_id: memberId }],
    ["auditForgetSubject", { subject_member_id: memberId }],
    ["requestNonceForget", {}],
    ["deviceForget", {}],
    ["memberForget", {}],
    ["tombstonePut", { kind: "member", key_hash: tombstoneKey, created_at: now, expires_at: now + MEMBER_TOMBSTONE_MS }],
    ["auditInsert", { at: now, actor_member_id: null, action: "forget_complete", subject_member_id: null }],
  ];
}
