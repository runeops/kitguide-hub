// POST /v1/heartbeat (H-05c; Kitguide Lead ruling R4, RULINGS #3 "or heartbeat"): keep the signer's live, covered
// sections from expiring, without a re-upload. Contract: docs/device-auth.md "Heartbeat (H-05c)". The route mounts
// H-05b1's commitHeartbeat (src/routes/upload.ts) unchanged; every decision stays in its one signedBatch("heartbeat").
//
// postHeartbeat, in this order. One clock read per request (fixedClock, Tenant.withClock), as in uploadShare.
//   0. Any "?" in the raw request URL, a bare trailing one included, is 400 bad_request and is never read.
//   1. requireSigner with SIGNED_BODY_LIMIT (4,096; 413 body_too_large), then the device pre-read and the signature (401).
//   2. The body must be empty (a heartbeat carries nothing); any byte is 400 bad_request, answered only after
//      guardFirst has let replay (401 auth_replayed) and the guard's codes answer first (guild_frozen audited with the
//      shared per-device, per-window slotRefusalMarker). The probe never commits and writes nothing.
//   3. commitHeartbeat: [guard, memberHeartbeatSlot, trim]. In a free slot it takes the member's 15-minute slot, shared
//      with uploads, and the slot's trigger refreshes the signer's live, covered sections only (never an expired,
//      revoked or uncovered one). In a used slot (an upload or a heartbeat already took it) the batch is refused and
//      rolled back, replay row included: zero rows written, never 429, and the same bytes stay a no-op while the slot
//      lasts (not consumed). A replay of an accepted heartbeat is 401 auth_replayed; the guard's codes keep theirs; a
//      frozen guild's refusals are audited at most once per device per 15-minute window, uploads and heartbeats together.
//   4. 200 {"ok":true,"slot_taken":true|false}: true when this heartbeat took the slot (and refreshed whatever live,
//      covered rows the member has, possibly none); false for the no-op in a used slot. Nothing else.
// No error carries a body value. Nothing here logs.
import { guardFirst, requireSigner, type SignerDeps } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import type { HubDeps } from "./deps.ts";
import { commitHeartbeat, slotRefusalMarker } from "./upload.ts";

/** POST /v1/heartbeat: see the top of this file for the order and the response shape. */
export async function postHeartbeat(request: Request, hub: HubDeps): Promise<Response> {
  if (request.url.includes("?")) throw new HttpError(400, "bad_request");
  // The one clock read of this request: everything below (commitHeartbeat's own pinned reading included) runs on `now`.
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at: Pick<SignerDeps, "tenant" | "clock" | "keys"> = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) {
    await guardFirst(at, signer, "heartbeat", { marker: slotRefusalMarker(hub.keys, signer, now) });
    throw new HttpError(400, "bad_request");
  }
  return json({ ok: true, slot_taken: await commitHeartbeat(at, signer) });
}
