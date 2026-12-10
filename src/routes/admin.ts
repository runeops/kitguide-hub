// Officer routes (H-04b). Each is a signed device request (docs/device-auth.md) that writes only through
// signedBatch: one D1 batch whose first statement is the guard, so the signer's device, status, role and the
// guild's state are re-checked inside the write's own transaction, and each signed request writes at most once.
//   POST /v1/admin/invites {role?}     -> 201: a single-use invite, 7-day expiry; only its keyed hash is stored
//                                         and the code is returned once. role "officer" needs the owner.
//   POST /v1/admin/approve {member_id} -> 200: a pending member becomes active.
//   POST /v1/admin/freeze {}           -> 200: the signer's guild becomes frozen (hub-h-guild-freeze-routes).
//   POST /v1/admin/unfreeze {}         -> 200: the signer's guild becomes active (also when it already was).
// The routes check nothing themselves before the batch except the signature and the body's shape.
import { requireSigner, signedBatch, type Signer } from "../auth/device-key.ts";
import { INVITE_TTL_MS, newInviteCode } from "../auth/invite.ts";
import { lookupHash } from "../crypto/at-rest.ts";
import { newHubId } from "../crypto/encoding.ts";
import { ID_RE, type Call } from "../db/tenant.ts";
import { HttpError, json, parseJsonObject } from "../http.ts";
import type { HubDeps } from "./deps.ts";

export async function createInvite(request: Request, hub: HubDeps): Promise<Response> {
  const signer = await requireSigner(request, hub);
  const role = parseJsonObject(signer.body, { role: "string?" })["role"] ?? "member";
  if (role !== "member" && role !== "officer") throw new HttpError(400, "bad_request");
  const code = newInviteCode();
  const inviteId = newHubId();
  const codeHash = await lookupHash(hub.keys, "invite-code", code);
  const now = hub.clock.now();
  const expiresAt = now + INVITE_TTL_MS;
  await signedBatch(hub, signer, role === "officer" ? "invite_officer" : "invite_member", { guildId: signer.guildId }, [
    ["inviteInsert", { invite_id: inviteId, code_hash: codeHash, role, created_by: signer.memberId, created_at: now, expires_at: expiresAt }],
    ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "invite_create", subject_member_id: null }],
  ]);
  return json({ ok: true, invite_id: inviteId, invite_code: code, role, expires_at: expiresAt }, 201);
}

/**
 * Approve: [guard, member_approve audit row, pending -> active, trim], one transaction. Member migration 0003's
 * audit trigger refuses the audit row unless the subject is pending at that moment (404 member_not_found, 409
 * already_active, 409 member_suspended), so a concurrent approve or suspend aborts the whole batch.
 */
export async function approveMember(request: Request, hub: HubDeps): Promise<Response> {
  const signer = await requireSigner(request, hub);
  const memberId = parseJsonObject(signer.body, { member_id: "string" })["member_id"];
  if (typeof memberId !== "string" || !ID_RE.test(memberId)) throw new HttpError(400, "bad_request");
  const now = hub.clock.now();
  const [, set] = await signedBatch(hub, signer, "member_approve", { guildId: signer.guildId, memberId }, [
    ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "member_approve", subject_member_id: memberId }],
    ["memberSetStatus", { status: "active", updated_at: now }],
  ]);
  // The trigger saw the member pending inside this transaction, so the update must have changed one row.
  if (set?.changes !== 1) throw new Error("approve: status not changed");
  return json({ ok: true, member_id: memberId, status: "active" });
}

/**
 * Freeze / unfreeze (hub-h-guild-freeze-routes; Kitguide Lead R-F1..R-F3 a): [guard, guild_freeze or guild_unfreeze
 * audit row, guild status update], one transaction. The guild is only the verified signer's: the body is exactly {}.
 * The guard refuses a closed guild (guild_closed) and, for freeze (not freeze-exempt), a frozen one (guild_frozen,
 * audited as a refusal). unfreeze is freeze-exempt; on an active guild it is an audited no-op. HUB_UPLOAD_FREEZE and
 * the signed config are separate (src/killswitch/**) and untouched.
 */
async function statusSigner(request: Request, hub: HubDeps): Promise<Signer> {
  const signer = await requireSigner(request, hub);
  parseJsonObject(signer.body, {});
  return signer;
}
const statusCalls = (signer: Signer, now: number, status: "frozen" | "active"): Call[] => [
  ["auditInsert", { at: now, actor_member_id: signer.memberId, action: status === "frozen" ? "guild_freeze" : "guild_unfreeze", subject_member_id: null }],
  ["guildSetStatus", { status }],
];

export async function freezeGuild(request: Request, hub: HubDeps): Promise<Response> {
  const signer = await statusSigner(request, hub);
  await signedBatch(hub, signer, "freeze", { guildId: signer.guildId }, statusCalls(signer, hub.clock.now(), "frozen"));
  return json({ ok: true, status: "frozen" });
}

export async function unfreezeGuild(request: Request, hub: HubDeps): Promise<Response> {
  const signer = await statusSigner(request, hub);
  await signedBatch(hub, signer, "unfreeze", { guildId: signer.guildId }, statusCalls(signer, hub.clock.now(), "active"));
  return json({ ok: true, status: "active" });
}
