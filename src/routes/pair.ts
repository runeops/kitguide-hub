// Device pairing (H-04e). POST /v1/devices/pair {public_key, pairing_code}, signed (KG-SIG-V1) by the NEW device's
// key: the Kitguide-Device header is that key's device id. Contract: docs/device-auth.md "Device pairing"; design:
// docs/adr/0002-signed-writes.md "H-04e"; schema: member migration 0006_device_pair.sql.
//
// Flow (W1: one attempt reservation, then at most ONE state-changing batch, every authorizing predicate inside it):
//   1. readSignedRequest: 400 bad_request for any query string (refuseQuery, H-06a), then 401 auth_missing /
//      auth_stale (headers and clock window only).
//   2. Pre-read the guild (404 guild_not_found, 403 guild_frozen / guild_closed); then reserve one `pair` attempt for
//      this client (window + UTC-day budget; 429 rate_limited). Every later failure keeps the reservation.
//   3. Body: exactly {public_key, pairing_code} (400 bad_request). The key must be 32 raw bytes (base64url), its
//      device id must be the header's, and the signature must verify with it (401 auth_invalid).
//   4. Pre-read the live pairing row by the code's keyed hash: it names the member (403 pairing_invalid otherwise).
//   5. ONE batch (commitPair): [pairClaim (guard: migration 0006), pairingTake, deviceRevokeAll, deviceInsert,
//      requestNonceInsert (device_pair; migration 0003's guard), auditInsert device_pair, attemptUncount x2 (the
//      window slot back), pairClaimClear]. Any abort rolls all of it back and maps to a stable code.
//   6. 201 {ok, device_id, member_id, status}, Cache-Control: no-store.
// A re-sent pair after a success finds its code gone (403 pairing_invalid) and writes nothing; a lost 201 is
// recovered with GET /v1/devices/me (part B), never by pairing again. Nothing here logs. The code, the public key,
// the client address and the signature never appear in a response, an error or an audit row.
import { guardError, readSignedRequest, deviceIdFor, NONCE_TTL_MS, SIGNED_ACTIONS, verifyEd25519 } from "../auth/device-key.ts";
import { normalisePairingCode } from "../auth/invite.ts";
import { clientKey, releaseCalls, reserveAttempts } from "../auth/rate-limit.ts";
import { lookupHash } from "../crypto/at-rest.ts";
import { fromBase64 } from "../crypto/encoding.ts";
import type { Call, TenantContext } from "../db/tenant.ts";
import { HttpError, json, parseJsonObject } from "../http.ts";
import type { HubDeps } from "./deps.ts";

/** A raw Ed25519 public key on the wire: 32 bytes, base64url without padding (43 characters). */
const PUBLIC_KEY_RE = /^[A-Za-z0-9_-]{43}$/;
/** The typed code before normalising (Crockford base32 with optional spaces and dashes); bounded. */
const CODE_MAX = 32;

export async function pairDevice(request: Request, hub: HubDeps): Promise<Response> {
  const req = await readSignedRequest(request, hub.clock);
  const G: TenantContext = { guildId: req.guildId };
  const status = (await hub.tenant.query(G, "guildGet", {})).rows[0]?.["status"];
  if (status === undefined) throw new HttpError(404, "guild_not_found");
  if (status === "frozen") throw new HttpError(403, "guild_frozen");
  if (status !== "active") throw new HttpError(403, "guild_closed");
  const [reserved] = await reserveAttempts(hub.tenant, hub.clock, req.guildId, ["pair"], await clientKey(hub.keys, request), hub.limits);
  if (!reserved) throw new Error("pair: no reservation");

  const body = parseJsonObject(req.body, { public_key: "string", pairing_code: "string" });
  const publicKey = PUBLIC_KEY_RE.test(body.public_key) ? fromBase64(body.public_key) : null;
  if (!publicKey || publicKey.byteLength !== 32) throw new HttpError(400, "bad_request");
  if ((await deviceIdFor(publicKey)) !== req.deviceId || !(await verifyEd25519(publicKey, req.signature, req.message))) throw new HttpError(401, "auth_invalid");

  const code = body.pairing_code.length <= CODE_MAX ? normalisePairingCode(body.pairing_code) : null;
  if (code === null) throw new HttpError(403, "pairing_invalid");
  const codeHash = await lookupHash(hub.keys, "pairing-code", code);
  const memberId = (await hub.tenant.query(G, "pairingFind", { code_hash: codeHash })).rows[0]?.["member_id"];
  if (typeof memberId !== "string") throw new HttpError(403, "pairing_invalid");

  const now = hub.clock.now();
  const nonce = SIGNED_ACTIONS.device_pair;
  const calls: Call[] = [
    ["pairClaim", { code_hash: codeHash, device_id: req.deviceId }],
    ["pairingTake", { code_hash: codeHash }],
    ["deviceRevokeAll", {}],
    ["deviceInsert", { device_id: req.deviceId, key_alg: "ed25519", public_key: publicKey, created_at: now }],
    ["requestNonceInsert", {
      device_id: req.deviceId,
      request_hash: await lookupHash(hub.keys, "signed-request", req.message),
      request_ts: req.timestamp,
      action: "device_pair",
      min_role: nonce.minRole,
      member_statuses: nonce.memberStatuses,
      on_freeze: nonce.onFreeze,
      created_at: now,
      expires_at: now + NONCE_TTL_MS,
    }],
    ["auditInsert", { at: now, actor_member_id: memberId, action: "device_pair", subject_member_id: memberId }],
    ...releaseCalls(reserved),
    ["pairClaimClear", {}],
  ];
  const memberStatus = await commitPair(hub, { guildId: req.guildId, memberId }, calls);
  return json({ ok: true, device_id: req.deviceId, member_id: memberId, status: memberStatus }, 201);
}

/** RAISE tokens of member migration 0006's pair guard → the stable error each one means. */
const ABORTS: Readonly<Record<string, readonly [number, string]>> = {
  kg_pair_closed: [403, "guild_closed"],
  kg_pair_frozen: [403, "guild_frozen"],
  kg_pair_code: [403, "pairing_invalid"],
  kg_pair_status: [403, "member_suspended"],
  kg_pair_key: [409, "device_key_reused"],
};
const TOKEN = /\bkg_pair_[a-z_]+\b/;
/** A device id already in the guild (migration 0003's device_guild_device), if the guard did not see it first. */
const KEY_REUSED = /\bUNIQUE constraint failed: device\.guild_id, device\.device_id\b/;

/** Pure: the HttpError a D1 abort from the pair batch stands for, or null for any other error (→ 500). */
export function pairAbort(e: unknown): HttpError | null {
  const text = e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "";
  if (KEY_REUSED.test(text)) return new HttpError(409, "device_key_reused");
  const token = TOKEN.exec(text)?.[0];
  const hit = token !== undefined && Object.hasOwn(ABORTS, token) ? ABORTS[token] : undefined;
  if (hit) return new HttpError(hit[0], hit[1]);
  // The replay row's own guard (migration 0003) and keys: auth_replayed, guild_closed / guild_frozen, member_suspended.
  return guardError(e);
}

/** The pair's one state-changing batch; returns the member's status as the batch left it. */
async function commitPair(hub: HubDeps, ctx: TenantContext & { memberId: string }, calls: readonly Call[]): Promise<string> {
  let results;
  try {
    results = await hub.tenant.batch(ctx, calls);
  } catch (e) {
    throw pairAbort(e) ?? e;
  }
  // claim, take, device, nonce, audit and the claim's clear must each change one row (revoke-all may change none,
  // the releases may find nothing to give back). Anything else is a 500.
  const must = [0, 1, 3, 4, 5, calls.length - 1];
  if (results.length !== calls.length || must.some((i) => results[i]?.changes !== 1)) throw new Error("pair: a write changed nothing");
  const status = (await hub.tenant.query(ctx, "memberGet", {})).rows[0]?.["status"];
  return typeof status === "string" ? status : "pending";
}
