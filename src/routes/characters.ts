// The member's own character claims (hub-v-claim-routes; guildhub-verify v1, formats/guildhub-verify/v1/README.md; member
// migration 0011). Contract: docs/device-auth.md "Character claims". No Blizzard call, nothing external; one clock read
// per request (fixedClock, Tenant.withClock). Nothing here logs, and no error carries a body value.
//
// POST /v1/verify/bnet/claim (signed write, action character_claim: an active member; refused while frozen or closed):
//   1. requireSigner (a query is 400 bad_request; over SIGNED_BODY_LIMIT 413; 401 on the device or signature).
//   2. validateClaim on the verified bytes. A refusal is 422 invalid_claim with one {code, path} reason (never a value),
//      answered only after guardFirst has let a replay (401 auth_replayed) and the guard's codes answer first.
//   3. Set semantics: the listed keys are the member's whole claim set. Pre-read the member's own rows
//      (characterClaimList), then ONE signedBatch [guard, characterClaimDrop per stored key not listed (any state),
//      characterClaimPut per listed key not stored (claimed), trim]. A stored key still listed is never touched. An
//      unchanged set writes only the guard's request_nonce row, so its replay is still auth_replayed (Lead Q4).
//      The 20-key cap is the reader's; two claims in flight at once can leave more than 20 rows until the next claim
//      (docs/device-auth.md; the dialect cannot count inside an insert, V7's trigger is the in-database cap).
//   4. 200 {"ok":true,"added":<n>,"removed":<n>}.
// POST /v1/verify/bnet/unlink (signed write, action character_unlink: any live member, freeze-exempt; closed refuses it):
// body exactly {} (else guardFirst, then 400 bad_request); ONE signedBatch [guard, characterClaimForget, auditInsert
// character_unlink (actor = subject = the signer, so forget deletes it), trim]; 200 {"ok":true,"removed":<n>}.
// GET /v1/me/characters (signed read like GET /v1/me, writes nothing): a body is 400 bad_request; a closed guild 403
// guild_closed (frozen still serves); no member row 401 auth_invalid; then the member's own rows as the characters
// document (keys sorted; instants whole-second UTC; verified_at null unless verified).
// GET /v1/admin/characters (hub-v-officer-queue; signed read, writes nothing): as GET /v1/me/characters to the member
// row, then pending 403 member_pending, suspended 403 member_suspended, a plain member 403 forbidden_role. One guild read
// (characterClaimGuild; MAX_LIMIT rows fail closed), then the queue document: claimed and contested rows only, ordered
// claimed_at (whole seconds), key, member_id; at most QUEUE_CAP, truncated when more; rivals = the other members holding
// the key in any state but rejected, capped at 99.
// POST /v1/admin/characters/decide (hub-v-officer-decide; signed write, action character_decide: an active officer or
// owner; refused while frozen or closed). validateDecide first: a refusal is 422 invalid_decide [{code, path}] before any
// guard probe or batch, so it writes nothing, frozen or not (KH-45). Then guardPrecheck (the guard's codes answer first),
// then two exact pre-reads, neither bounded by the guild's size: the claimant's own rows (characterClaimList, scoped to
// the claimant): no claimed or contested row of (member_id, key) is 404 unknown_character; for approve, the key's rows
// (characterClaimKey): another member holding it verified or approved is 409 character_taken (both after guardFirst, so a
// replay is auth_replayed; both write nothing). A truncated key read only skips this early answer: the holder index is
// the authority. Then ONE signedBatch [guard, characterClaimDecide, auditInsert character_approve|character_reject (actor
// the officer, subject the claimant), trim] in {signer's guild, claimant}. Member migration 0012's audit trigger refuses
// the audit row unless the UPDATE right before it applied: a claimant forgotten after the pre-read is 404
// unknown_character (kg_decide_gone), a row decided meanwhile 409 character_taken (approve) or 404 unknown_character
// (reject) (kg_decide_lost), and the holder index refusing the UPDATE 409 character_taken; each aborts the whole batch,
// so nothing is written. 200 {"ok":true,"member_id","key","state"}.
import { guardFirst, guardPrecheck, requireSigner, signedBatch, type SignerDeps } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import { MAX_LIMIT } from "../db/tenant.ts";
import { fixedClock } from "../time.ts";
import { validateClaim, validateDecide } from "../verify/documents.ts";
import type { HubDeps } from "./deps.ts";

const MEMBER_STATUSES: ReadonlySet<unknown> = new Set(["pending", "active", "suspended"]);
const STATES: ReadonlySet<unknown> = new Set(["claimed", "verified", "contested", "approved", "rejected"]);
/** The queue document's claims cap (formats/guildhub-verify/v1/queue.schema.json maxItems) and rivals maximum. */
const [QUEUE_CAP, RIVALS_MAX] = [100, 99];
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Pure: an epoch-ms instant as YYYY-MM-DDTHH:MM:SSZ, truncated to the second (never rounded up). */
export function isoSecond(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isSafeInteger(ms) || ms < 0) throw new Error("characters: bad stored time");
  return new Date(ms - (ms % 1000)).toISOString().slice(0, 19) + "Z";
}

/** The request's one clock reading, and the signer dependencies bound to it. */
function pinned(hub: HubDeps): { now: number; at: Pick<SignerDeps, "tenant" | "clock" | "keys"> } {
  const now = hub.clock.now();
  const clock = fixedClock(now);
  return { now, at: { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys } };
}

/** POST /v1/verify/bnet/claim: see the top of this file. */
export async function claimCharacters(request: Request, hub: HubDeps): Promise<Response> {
  const { now, at } = pinned(hub);
  const signer = await requireSigner(request, at);
  const claim = validateClaim(signer.body);
  if (!claim.ok) {
    await guardFirst(at, signer, "character_claim");
    return json({ ok: false, error: "invalid_claim", reasons: [{ code: claim.code, path: claim.path }] }, 422);
  }
  const self = { guildId: signer.guildId, memberId: signer.memberId };
  const stored = new Set((await at.tenant.query(self, "characterClaimList", {})).rows.map((r) => String(r["char_key"])));
  const listed = new Set(claim.characters);
  const drop = [...stored].filter((k) => !listed.has(k));
  const add = claim.characters.filter((k) => !stored.has(k));
  await signedBatch(at, signer, "character_claim", self, [
    ...drop.map((char_key) => ["characterClaimDrop", { char_key }] as const),
    ...add.map((char_key) => ["characterClaimPut", { char_key, state: "claimed", claimed_at: now }] as const),
  ]);
  return json({ ok: true, added: add.length, removed: drop.length });
}

/** POST /v1/verify/bnet/unlink: see the top of this file. */
export async function unlinkCharacters(request: Request, hub: HubDeps): Promise<Response> {
  const { now, at } = pinned(hub);
  const signer = await requireSigner(request, at);
  if (new TextDecoder().decode(signer.body) !== "{}") {
    await guardFirst(at, signer, "character_unlink");
    throw new HttpError(400, "bad_request");
  }
  const self = { guildId: signer.guildId, memberId: signer.memberId };
  const [forgot] = await signedBatch(at, signer, "character_unlink", self, [
    ["characterClaimForget", {}],
    ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "character_unlink", subject_member_id: signer.memberId }],
  ]);
  return json({ ok: true, removed: forgot?.changes ?? 0 });
}

/** GET /v1/me/characters: see the top of this file. */
export async function readCharacters(request: Request, hub: HubDeps): Promise<Response> {
  const { now, at } = pinned(hub);
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  const self = { guildId: signer.guildId, memberId: signer.memberId };
  const status = (await at.tenant.query({ guildId: signer.guildId }, "guildGet", {})).rows[0]?.["status"];
  if (status !== "active" && status !== "frozen") throw new HttpError(403, "guild_closed");
  const member = (await at.tenant.query(self, "memberGet", {})).rows[0];
  if (!member || !MEMBER_STATUSES.has(member["status"])) throw new HttpError(401, "auth_invalid");
  const characters = (await at.tenant.query(self, "characterClaimList", {})).rows
    .map((r) => {
      const key = r["char_key"];
      if (typeof key !== "string" || !STATES.has(r["state"])) throw new Error("characters: bad stored row");
      return { key, state: r["state"], claimed_at: isoSecond(r["claimed_at"]), verified_at: r["state"] === "verified" ? isoSecond(r["verified_at"]) : null };
    })
    .sort((a, b) => cmp(a.key, b.key));
  return json({ format: "guildhub-verify", schema_version: 1, kind: "characters", served_at: isoSecond(now), characters });
}

/** GET /v1/admin/characters: see the top of this file. */
export async function readCharacterQueue(request: Request, hub: HubDeps): Promise<Response> {
  const { now, at } = pinned(hub);
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  const guild = { guildId: signer.guildId };
  const status = (await at.tenant.query(guild, "guildGet", {})).rows[0]?.["status"];
  if (status !== "active" && status !== "frozen") throw new HttpError(403, "guild_closed");
  const member = (await at.tenant.query({ ...guild, memberId: signer.memberId }, "memberGet", {})).rows[0];
  if (!member || !MEMBER_STATUSES.has(member["status"])) throw new HttpError(401, "auth_invalid");
  if (member["status"] === "pending") throw new HttpError(403, "member_pending");
  if (member["status"] === "suspended") throw new HttpError(403, "member_suspended");
  if (member["role"] !== "officer" && member["role"] !== "owner") throw new HttpError(403, "forbidden_role");
  const rows = (await at.tenant.query(guild, "characterClaimGuild", { limit: MAX_LIMIT })).rows;
  if (rows.length >= MAX_LIMIT) throw new Error("characters: guild claims at MAX_LIMIT");
  const holders = new Map<string, number>();
  const open = rows.flatMap((r) => {
    const [member_id, key, state] = [r["member_id"], r["char_key"], r["state"]];
    if (typeof member_id !== "string" || typeof key !== "string" || !STATES.has(state)) throw new Error("characters: bad stored row");
    if (state !== "rejected") holders.set(key, (holders.get(key) ?? 0) + 1);
    return state === "claimed" || state === "contested" ? [{ member_id, key, state, claimed_at: isoSecond(r["claimed_at"]) }] : [];
  });
  open.sort((a, b) => cmp(a.claimed_at, b.claimed_at) || cmp(a.key, b.key) || cmp(a.member_id, b.member_id));
  const claims = open.slice(0, QUEUE_CAP).map((c) => ({ ...c, rivals: Math.min((holders.get(c.key) ?? 1) - 1, RIVALS_MAX) }));
  return json({ format: "guildhub-verify", schema_version: 1, kind: "queue", served_at: isoSecond(now), truncated: open.length > QUEUE_CAP, claims });
}

/** In-batch refusals of a decide (nothing in the batch is written): the holder index (migration 0011
 * character_claim_holder: another approve won the key) and member migration 0012's audit_character_decide_guard_v1. */
const HOLDER = /\bUNIQUE constraint failed: character_claim\.guild_id, character_claim\.char_key\b/;
const DECIDE_ABORT = /\bkg_decide_(gone|lost)\b/;

/** POST /v1/admin/characters/decide: see the top of this file. */
export async function decideCharacter(request: Request, hub: HubDeps): Promise<Response> {
  const { now, at } = pinned(hub);
  const signer = await requireSigner(request, at);
  const doc = validateDecide(signer.body);
  if (!doc.ok) return json({ ok: false, error: "invalid_decide", reasons: [{ code: doc.code, path: doc.path }] }, 422);
  await guardPrecheck(at, signer, "character_decide");
  const claimant = { guildId: signer.guildId, memberId: doc.memberId };
  const state = (await at.tenant.query(claimant, "characterClaimList", {})).rows.find((r) => r["char_key"] === doc.key)?.["state"];
  const approve = doc.decision === "approve";
  const held = approve && (await at.tenant.query({ guildId: signer.guildId }, "characterClaimKey", { char_key: doc.key, limit: MAX_LIMIT })).rows
    .some((r) => r["member_id"] !== doc.memberId && (r["state"] === "verified" || r["state"] === "approved"));
  const refusal = state !== "claimed" && state !== "contested" ? new HttpError(404, "unknown_character") : held ? new HttpError(409, "character_taken") : null;
  if (refusal) {
    await guardFirst(at, signer, "character_decide"); // a replay of an applied decision is auth_replayed, never 404
    throw refusal;
  }
  const next = approve ? "approved" : "rejected";
  let changes: number | undefined;
  try {
    changes = (await signedBatch(at, signer, "character_decide", claimant, [
      ["characterClaimDecide", { char_key: doc.key, state: next, decided_at: now }], // must stay right before the audit row (0012)
      ["auditInsert", { at: now, actor_member_id: signer.memberId, action: approve ? "character_approve" : "character_reject", subject_member_id: doc.memberId }],
    ]))[0]?.changes;
  } catch (e) {
    const text = e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "";
    const abort = DECIDE_ABORT.exec(text)?.[1];
    if (HOLDER.test(text) || (abort === "lost" && approve)) throw new HttpError(409, "character_taken");
    if (abort) throw new HttpError(404, "unknown_character");
    throw e;
  }
  if (changes !== 1) throw new Error("characters: decide applied no row"); // 0012's trigger refuses this batch first
  return json({ ok: true, member_id: doc.memberId, key: doc.key, state: next });
}
