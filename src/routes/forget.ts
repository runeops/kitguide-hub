// H-07b: leave-and-forget-me and officer removal, both a full-member forget (contract: docs/device-auth.md
// "Forget me (H-07b)" and "Remove a member (H-07b)"; design: ADR 0001 "Forget", ADR 0002 "H-07b").
//   POST /v1/me/forget              signed action self_forget: the signer forgets themselves. Body exactly {}.
//                                   Active, pending and suspended members; active, frozen and closed guilds (the
//                                   request_nonce guard v2 of member migration 0008 lets self_forget through a closed
//                                   guild; on_freeze = allow lets it through a freeze).
//   POST /v1/admin/members/remove   signed action member_remove: an active officer or owner forgets another member of
//                                   the same guild. Body exactly {"member_id":"<32 lowercase hex>"} (the subject).
//                                   Officers remove plain members; owners remove officers and members; nobody removes
//                                   an owner or themselves (an owner leaves through POST /v1/me/forget). Refused while
//                                   frozen or closed.
//
// Both handlers, in this order. One clock read per request (fixedClock, Tenant.withClock), as in revokeConsent.
//   0. forget_log not bound: ConfigError (503 hub_not_configured) before any read or write.
//   1. requireSigner (refuseQuery first: any "?" is 400 bad_request; SIGNED_BODY_LIMIT; 401 for an unknown, revoked or
//      forgotten device: a forgotten member's old device is simply unknown, so nothing confirms that a forget happened).
//   2. guardFirst: replays (401 auth_replayed) and the guard's codes (403 guild_closed / guild_frozen (audited once per
//      request) / member_pending / member_suspended / forbidden_role) answer before anything else, and before any
//      forget_log read or write. The probe never commits.
//   3. The body (400 bad_request, never echoed). Removal only: the subject is the signer (403 forbidden_self); a
//      pre-read of the subject in the signer's guild (memberGet, member-scoped to the subject): missing (never a member,
//      a member of another guild, or already forgotten) is 404 member_not_found, after a heal if a prior cycle of that
//      subject is open; the signer's rank against the subject's role (403 forbidden_role).
//   4. forget_log, both events BEFORE the members batch (Kitguide Lead option B, full-member order): latestMemberEvent
//      (SELECT only; keyed hashes "forget-guild" and "forget-member" of the forgotten member, consent_group IS NULL; no
//      raw id), read once.
//      a. Unless that latest event is `requested` or `completed`, append `requested` (its own receipt id, consent_group
//         null). If this fails: 500, members untouched, no event.
//      b. Unless that latest event is `completed`, append `completed` (a distinct receipt id). If this fails: 500,
//         members untouched, at most one `requested` and no `completed`; the member still exists, so the signer (or
//         the remover) can retry, and the retry appends no second `requested`.
//      `completed` goes before the batch, not after it, because after the batch the self-forget signer's device is gone:
//      a retry would be 401 and could never append a missing `completed`. The group-off revoke (H-07a) keeps its
//      requested / batch / completed order: its signer survives the batch.
//   5. ONE signedBatch on the members D1: [guard, (removal only: auditInsert member_remove, the rank guard carrier of
//      member migration 0008, re-checking the subject inside the transaction), ...memberForgetCalls (src/forget/member.ts:
//      every member-keyed row of every FORGET_MANIFEST delete_rows table, the member row last with its Discord
//      columns, then one member tombstone and one hub audit row forget_complete with no actor or subject), trim]. If it
//      fails: 500, the member is untouched and forget_log already holds `requested` and `completed`. A retry finds
//      `completed` latest, appends nothing, runs this batch only and answers the existing `completed` receipt id. A
//      removal whose subject was forgotten after the pre-read (kg_remove_missing) answers 404 and writes nothing more
//      (the cycle is already complete).
//   6. 200 {"ok":true,"kind":"self_forget"|"member_remove","receipt_id","at"}: the receipt id of the `completed` event
//      (appended in 4b, or found there on a retry) and the request's one clock reading. No member, guild, device or
//      Discord id, no hash, no section body. The Worker holds no signing key: this JSON is the receipt (Nathan's signed
//      offline export is the restore fallback, RULINGS #1 and #2, and is not minted here).
// Already gone: a self-forget signer is 401 at step 1 (nothing confirms a forget). A removal of a gone subject is 404
// member_not_found after the heal: if the subject's latest full-member event is `requested` (a crash between 4a and 4b,
// or a cycle from before this order), append one `completed`; a completed cycle, or no event at all, writes nothing.
// No error carries a body value. Nothing here logs.
import { guardFirst, requireSigner, signedBatch, type SignerDeps } from "../auth/device-key.ts";
import { ConfigError, lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { newHubId } from "../crypto/encoding.ts";
import type { D1Database } from "../db/d1.ts";
import { ID_RE, type Call, type QueryResult } from "../db/tenant.ts";
import { appendForgetEvent, latestMemberEvent, type MemberKey } from "../forget/log.ts";
import { memberForgetCalls } from "../forget/member.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import type { HubDeps } from "./deps.ts";

export type ForgetKind = "self_forget" | "member_remove";

/** The 200 body of both routes: the forget receipt. No id but the receipt's own. */
export interface ForgetReceipt {
  readonly ok: true;
  readonly kind: ForgetKind;
  readonly receipt_id: string;
  readonly at: number;
}

/** Pure: the body as a JSON object, or null for anything else (bad UTF-8, not JSON, not an object). Never echoed. */
function jsonObject(body: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Pure: POST /v1/me/forget's body is exactly the empty JSON object. */
export function isEmptyObject(body: Uint8Array): boolean {
  const o = jsonObject(body);
  return o !== null && Object.keys(o).length === 0;
}

/** Pure: POST /v1/admin/members/remove's subject, or null unless the body is exactly {"member_id":"<32 lowercase hex>"}. */
export function removeSubject(body: Uint8Array): string | null {
  const o = jsonObject(body);
  if (!o) return null;
  const keys = Object.keys(o);
  const id = o["member_id"];
  return keys.length === 1 && keys[0] === "member_id" && typeof id === "string" && ID_RE.test(id) ? id : null;
}

/**
 * Pure: the rank rule of a removal, as member migration 0008's audit_member_remove_guard_v1 decides it: an owner is
 * never removed; an officer is removed only by an owner; a plain member by an officer or an owner.
 */
export function rankAllows(actorRole: unknown, subjectRole: unknown): boolean {
  if (subjectRole === "member") return actorRole === "officer" || actorRole === "owner";
  if (subjectRole === "officer") return actorRole === "owner";
  return false;
}

/** One member's forget cycle on forget_log (option B, full-member order), and the members-D1 calls that forget them. */
interface MemberCycle {
  readonly calls: Call[];
  /** Step 4: before the members batch, make sure the cycle has `requested` and `completed`; the `completed` receipt id. */
  close(): Promise<string>;
  /** Heal: the member is gone; append `completed` once if the latest full-member event is `requested`. */
  heal(): Promise<void>;
}

async function memberCycle(keys: HubKeys, forgetLog: D1Database, guildId: string, memberId: string, now: number): Promise<MemberCycle> {
  // Keyed hashes only: no raw guild, member or Discord id reaches forget_log, in SQL, binds or rows.
  const key: MemberKey = { guildKeyHash: await lookupHash(keys, "forget-guild", guildId), memberKeyHash: await lookupHash(keys, "forget-member", memberId) };
  const calls = memberForgetCalls(memberId, now, await lookupHash(keys, "member-tombstone", memberId));
  const append = async (action: "requested" | "completed"): Promise<string> => {
    const receiptId = newHubId();
    await appendForgetEvent(forgetLog, { ...key, receiptId, action, at: now, consentGroup: null });
    return receiptId;
  };
  return {
    calls,
    async close() {
      const latest = await latestMemberEvent(forgetLog, key);
      if (latest?.action === "completed") return latest.receiptId;
      if (latest?.action !== "requested") await append("requested");
      return append("completed");
    },
    async heal() {
      if ((await latestMemberEvent(forgetLog, key))?.action === "requested") await append("completed");
    },
  };
}

/** Step 6: the batch committed; its member delete must have taken the row (the guard saw the member in it). */
function receipt(kind: ForgetKind, receiptId: string, now: number, calls: readonly Call[], results: readonly QueryResult[]): Response {
  const deleted = results[calls.findIndex(([name]) => name === "memberForget")];
  if (!deleted || deleted.changes < 1) throw new Error("forget: member row not deleted");
  const body: ForgetReceipt = { ok: true, kind, receipt_id: receiptId, at: now };
  return json(body);
}

/** The request's one clock reading and the signer deps on it. */
function requestClock(hub: HubDeps): { now: number; at: Pick<SignerDeps, "tenant" | "clock" | "keys"> } {
  const now = hub.clock.now();
  const clock = fixedClock(now);
  return { now, at: { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys } };
}

/** POST /v1/me/forget (self_forget): see the top of this file for the order and the response shape. */
export async function forgetMe(request: Request, hub: HubDeps): Promise<Response> {
  const forgetLog = hub.forgetLog;
  if (!forgetLog) throw new ConfigError("forget_log binding");
  const { now, at } = requestClock(hub);
  const signer = await requireSigner(request, at);
  // Replays and the guard's codes answer before the body, and before any forget_log read or write.
  await guardFirst(at, signer, "self_forget");
  if (!isEmptyObject(signer.body)) throw new HttpError(400, "bad_request");
  const cycle = await memberCycle(hub.keys, forgetLog, signer.guildId, signer.memberId, now);
  // Both forget_log events land while the signer can still authenticate, so a failure anywhere is retryable by them.
  const receiptId = await cycle.close();
  const results = await signedBatch(at, signer, "self_forget", { guildId: signer.guildId, memberId: signer.memberId }, cycle.calls);
  return receipt("self_forget", receiptId, now, cycle.calls, results);
}

/** POST /v1/admin/members/remove (member_remove): see the top of this file for the order and the response shape. */
export async function removeMember(request: Request, hub: HubDeps): Promise<Response> {
  const forgetLog = hub.forgetLog;
  if (!forgetLog) throw new ConfigError("forget_log binding");
  const { now, at } = requestClock(hub);
  const signer = await requireSigner(request, at);
  const subject = removeSubject(signer.body);
  // Replays and the guard's codes (an active officer or owner of an active guild) answer before anything else.
  await guardFirst(at, signer, "member_remove");
  if (subject === null) throw new HttpError(400, "bad_request");
  if (subject === signer.memberId) throw new HttpError(403, "forbidden_self");
  const cycle = await memberCycle(hub.keys, forgetLog, signer.guildId, subject, now);
  // The subject in the signer's guild only: a member of another guild is not found here, and nothing of theirs is read.
  const target = (await at.tenant.query({ guildId: signer.guildId, memberId: subject }, "memberGet", {})).rows[0];
  if (!target) {
    await cycle.heal();
    throw new HttpError(404, "member_not_found");
  }
  const actor = (await at.tenant.query({ guildId: signer.guildId, memberId: signer.memberId }, "memberGet", {})).rows[0];
  if (!rankAllows(actor?.["role"], target["role"])) throw new HttpError(403, "forbidden_role");
  const receiptId = await cycle.close();
  // A subject forgotten by another request after the pre-read is 404 here (kg_remove_missing); the cycle is complete.
  const results = await signedBatch(at, signer, "member_remove", { guildId: signer.guildId, memberId: subject }, [
    ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "member_remove", subject_member_id: subject }],
    ...cycle.calls,
  ]);
  return receipt("member_remove", receiptId, now, cycle.calls, results.slice(1));
}
