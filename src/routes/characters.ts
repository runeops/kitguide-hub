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
import { guardFirst, requireSigner, signedBatch, type SignerDeps } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { validateClaim } from "../verify/documents.ts";
import type { HubDeps } from "./deps.ts";

const MEMBER_STATUSES: ReadonlySet<unknown> = new Set(["pending", "active", "suspended"]);
const STATES: ReadonlySet<unknown> = new Set(["claimed", "verified", "contested", "approved", "rejected"]);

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
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return json({ format: "guildhub-verify", schema_version: 1, kind: "characters", served_at: isoSecond(now), characters });
}
