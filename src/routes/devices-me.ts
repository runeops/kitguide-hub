// GET /v1/devices/me (H-04e): the calling device's own status, so the App can tell "paired" from "not paired"
// after a pair whose 201 was lost. Contract: docs/device-auth.md "Device status"; design: docs/adr/0002-signed-writes.md
// "H-04e".
//
// A signed READ (KG-SIG-V1 over the GET, empty body, no query string: readSignedRequest refuses any "?" first, H-06a).
// It changes no state, so it writes nothing:
// no request_nonce row, no attempt reservation. The clock window still applies (401 auth_stale); a copy of the same
// signed GET inside that window gets the same answer, which is only the signer's own status.
//
//   1. readSignedRequest: 400 bad_request for any query string (refuseQuery), then 401 auth_missing / auth_stale.
//   2. One read of the device the header names, in the header's guild, revoked or not (deviceStatus). Unknown
//      device, a device of another guild, or a bad signature against the STORED key: 401 auth_invalid.
//   3. Revoked: 200 {"ok":true,"device":{"status":"revoked"}} (nothing about the member: a revoked device no
//      longer speaks for it). Unrevoked: one read of the member's status, then
//      200 {"ok":true,"device":{"status":"active"},"member":{"status":"pending"|"active"|"suspended"}}.
// No id, key, code, Discord ID or time is returned. Nothing here logs.
import { readSignedRequest, verifyEd25519 } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import type { HubDeps } from "./deps.ts";

const MEMBER_STATUSES: ReadonlySet<unknown> = new Set(["pending", "active", "suspended"]);

export async function deviceMe(request: Request, hub: HubDeps): Promise<Response> {
  const req = await readSignedRequest(request, hub.clock);
  if (req.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  const dev = (await hub.tenant.query({ guildId: req.guildId }, "deviceStatus", { device_id: req.deviceId })).rows[0];
  const publicKey = dev?.["public_key"];
  const memberId = dev?.["member_id"];
  if (!(publicKey instanceof Uint8Array) || typeof memberId !== "string") throw new HttpError(401, "auth_invalid");
  if (!(await verifyEd25519(publicKey, req.signature, req.message))) throw new HttpError(401, "auth_invalid");
  if (dev?.["revoked_at"] !== null) return json({ ok: true, device: { status: "revoked" } });
  const status = (await hub.tenant.query({ guildId: req.guildId, memberId }, "memberGet", {})).rows[0]?.["status"];
  if (!MEMBER_STATUSES.has(status)) throw new Error("devices/me: device without a member");
  return json({ ok: true, device: { status: "active" }, member: { status } });
}
