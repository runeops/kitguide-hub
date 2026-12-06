// Per-device Ed25519 keys and signed writes (H-04b; the App-lane contract is docs/device-auth.md, the design
// docs/adr/0002-signed-writes.md).
//
// Every signed request carries Kitguide-Guild, Kitguide-Device, Kitguide-Timestamp and Kitguide-Signature and
// is signed over the KG-SIG-V1 canonical string (canonicalString below). The timestamp must be within ±5
// minutes of the hub's injected clock. A device id is derived from its public key, so one key is one device.
//
// W1 (one transaction): requireSigner is a pre-read. It finds the device's public key and checks the signature,
// and it decides nothing else. Every state-changing signed route writes through signedBatch: ONE D1 batch
// [...declared replay statements, request_nonce insert as the signer (the guard), ...route writes, trim of the signer's
// expired rows]. One batch; only declared replay-class statements (REPLAY_STATEMENTS: today the upload's device mark)
// may precede the guard (Kitguide Lead ruling 2026-12-04 10:33 AM CT #1), so a replay answers before the guard's codes
// inside the batch; atomicity is unchanged.
// Member migration 0003's request_nonce_guard_v1 trigger aborts the whole batch unless, inside that transaction, the device is
// still the signer's unrevoked device and the action's requirements (bound on the row from SIGNED_ACTIONS)
// still hold; the row's keys abort a replay. So a device revoked or replaced, a member suspended or demoted, or
// a guild frozen after the pre-read writes nothing.
//
// Freeze (Kitguide Lead ruling 2026-12-03 #3): in a frozen guild every signed write is refused except the
// freeze-exempt actions (self_forget, unfreeze). A refusal is audited by a separate, bounded write after the
// abort (the aborted batch rolled back): one audit row per distinct signed request, no IDs other than the
// signer's hub member id, no body. A caller may bound it further with a RefusalMarker: the heartbeat's makes it
// one audit row per device per 15-minute slot (Kitguide Lead ruling F4, 2026-12-04).
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { concatBytes, fromBase64, sha256, toHex, utf8Bytes } from "../crypto/encoding.ts";
import type { MEMBER_STATUS_SETS, SIGNED_ACTION_KINDS } from "../db/columns.ts";
import type { QueryName } from "../db/queries.ts";
import { ID_RE, type Call, type MemberCall, type QueryResult, type Tenant, type TenantContext } from "../db/tenant.ts";
import { HttpError, readBody } from "../http.ts";
import type { Clock } from "../time.ts";

export const HEADERS = {
  guild: "Kitguide-Guild",
  device: "Kitguide-Device",
  timestamp: "Kitguide-Timestamp",
  signature: "Kitguide-Signature",
} as const;

/** ±5 minutes. */
export const CLOCK_WINDOW_MS = 5 * 60 * 1000;
/**
 * A request_nonce row lives this long after acceptance. A request accepted at hub time t has a timestamp
 * <= t + window, so a replay can pass the window only until t + 2 x window (10 minutes); 15 minutes adds a
 * skew margin between Worker isolates. The schema holds it to [10, 15] minutes.
 */
export const NONCE_TTL_MS = 15 * 60 * 1000;
/** Body cap for H-04b's signed routes (H-05 sets its own for uploads). */
export const SIGNED_BODY_LIMIT = 4096;

export type Role = "member" | "officer" | "owner";
export type SignedAction = (typeof SIGNED_ACTION_KINDS)[number];

/** What a signed write needs from its signer, bound on its request_nonce row and enforced by the guard. */
export interface Requirement {
  readonly minRole: Role;
  /** Allowed member statuses, joined by "_" (request_nonce.member_statuses). */
  readonly memberStatuses: (typeof MEMBER_STATUS_SETS)[number];
  /** "allow": passes in a frozen guild (freeze-exempt). */
  readonly onFreeze: "refuse" | "allow";
}

/**
 * Requirements per action kind. Routes name an action; they never pass requirements themselves. self_forget
 * (H-07), unfreeze (H-08), upload (H-05b1's commitUpload; mounted by H-05b2) and heartbeat (H-05b1's
 * commitHeartbeat; mounted by H-05c) are mounted by no route yet; tests drive them through signedBatch.
 */
export const SIGNED_ACTIONS: Readonly<Record<SignedAction, Requirement>> = {
  invite_member: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
  invite_officer: { minRole: "owner", memberStatuses: "active", onFreeze: "refuse" },
  member_approve: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
  self_forget: { minRole: "member", memberStatuses: "active_pending_suspended", onFreeze: "allow" },
  unfreeze: { minRole: "officer", memberStatuses: "active", onFreeze: "allow" },
  /** H-04e: the pair request's own replay row, written by src/routes/pair.ts after the new device row (not signedBatch). */
  device_pair: { minRole: "member", memberStatuses: "active_pending", onFreeze: "refuse" },
  /** H-05b1: share sections (an active member; refused while frozen, KG §2 upload freeze). */
  upload: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
  /** H-05b1: keep the member's live sections from expiring; shares the upload's 15-minute slot (ruling R4). */
  heartbeat: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
};

export interface SignedParts {
  readonly method: string;
  readonly path: string;
  readonly timestamp: string;
  readonly guildId: string;
  readonly deviceId: string;
  readonly bodySha256Hex: string;
}

/** Pure: the exact string a device signs (UTF-8, seven lines joined by "\n", no trailing newline). */
export function canonicalString(p: SignedParts): string {
  return ["KG-SIG-V1", p.method, p.path, p.timestamp, p.guildId, p.deviceId, p.bodySha256Hex].join("\n");
}

/** Device id for a raw 32-byte Ed25519 public key: hex of the first 16 bytes of a domain-separated SHA-256. */
export async function deviceIdFor(publicKey: Uint8Array): Promise<string> {
  return toHex((await sha256(concatBytes(utf8Bytes("kitguide-hub/device-id/v1\0"), publicKey))).slice(0, 16));
}

/** Ed25519 verify; any malformed key or signature is a plain false. */
export async function verifyEd25519(publicKey: Uint8Array, signature: Uint8Array, message: string): Promise<boolean> {
  if (publicKey.byteLength !== 32 || signature.byteLength !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, utf8Bytes(message));
  } catch {
    return false;
  }
}

/** Timestamp header shape: epoch ms as 13 decimal digits. */
const TIMESTAMP_RE = /^[1-9][0-9]{12}$/;

/** Pure: the timestamp is well-formed and within ±5 minutes of `now`. */
export function timestampOk(ts: string, now: number): boolean {
  return TIMESTAMP_RE.test(ts) && Math.abs(Number(ts) - now) <= CLOCK_WINDOW_MS;
}

export interface SignedRequest {
  readonly guildId: string;
  readonly deviceId: string;
  readonly timestamp: number;
  readonly signature: Uint8Array;
  readonly body: Uint8Array;
  readonly message: string;
}

/**
 * Read the signing headers and body and build the canonical string; does not check the signature. Missing or
 * malformed headers: 401 auth_missing. Outside the window: 401 auth_stale with the hub's Date header (App
 * contract (c)), echoing nothing.
 */
export async function readSignedRequest(request: Request, clock: Clock, bodyLimit = SIGNED_BODY_LIMIT): Promise<SignedRequest> {
  const h = (name: string) => request.headers.get(name) ?? "";
  const guildId = h(HEADERS.guild);
  const deviceId = h(HEADERS.device);
  const timestamp = h(HEADERS.timestamp);
  const signature = fromBase64(h(HEADERS.signature));
  if (!ID_RE.test(guildId) || !ID_RE.test(deviceId) || !TIMESTAMP_RE.test(timestamp) || !signature || signature.byteLength !== 64) throw new HttpError(401, "auth_missing");
  const now = clock.now();
  if (!timestampOk(timestamp, now)) throw new HttpError(401, "auth_stale", { Date: new Date(now).toUTCString() });
  const body = await readBody(request, bodyLimit);
  const url = new URL(request.url);
  const message = canonicalString({ method: request.method, path: url.pathname + url.search, timestamp, guildId, deviceId, bodySha256Hex: toHex(await sha256(body)) });
  return { guildId, deviceId, timestamp: Number(timestamp), signature, body, message };
}

/** What signed requests need from the hub (src/routes/deps.ts HubDeps satisfies it). */
export interface SignerDeps {
  readonly tenant: Tenant;
  readonly clock: Clock;
  readonly keys: HubKeys;
}

/** A request whose signature checked out against a device that was unrevoked at the pre-read. */
export interface Signer {
  readonly guildId: string;
  readonly memberId: string;
  readonly deviceId: string;
  /** The Kitguide-Timestamp (epoch ms); unique per device (request_nonce_device_ts). */
  readonly timestamp: number;
  /** The verified request body. */
  readonly body: Uint8Array;
  /** Keyed hash of the canonical string: the replay key. The signature itself is not kept. */
  readonly requestHash: Uint8Array;
}

/**
 * The pre-read (no write): 401 auth_missing / auth_stale, or auth_invalid for an unknown, revoked or replaced
 * device, a device of another guild, or a bad signature. It checks no status, role or guild state: the guard in
 * signedBatch decides those inside the write's own transaction, and its abort gives the stable error code.
 */
export async function requireSigner(request: Request, deps: SignerDeps, bodyLimit?: number): Promise<Signer> {
  const req = await readSignedRequest(request, deps.clock, bodyLimit);
  const dev = (await deps.tenant.query({ guildId: req.guildId }, "deviceFind", { device_id: req.deviceId })).rows[0];
  const publicKey = dev?.["public_key"];
  const memberId = dev?.["member_id"];
  if (!(publicKey instanceof Uint8Array) || typeof memberId !== "string") throw new HttpError(401, "auth_invalid");
  if (!(await verifyEd25519(publicKey, req.signature, req.message))) throw new HttpError(401, "auth_invalid");
  const requestHash = await lookupHash(deps.keys, "signed-request", req.message);
  return { guildId: req.guildId, memberId, deviceId: req.deviceId, timestamp: req.timestamp, body: req.body, requestHash };
}

/** The guard statement: `signer`'s request_nonce row with `action`'s requirements. signedBatch puts it right after the declared replay statements. */
export function guardCall(signer: Signer, action: SignedAction, now: number): MemberCall {
  const r = SIGNED_ACTIONS[action];
  return {
    memberId: signer.memberId,
    call: ["requestNonceInsert", {
      device_id: signer.deviceId,
      request_hash: signer.requestHash,
      request_ts: signer.timestamp,
      action,
      min_role: r.minRole,
      member_statuses: r.memberStatuses,
      on_freeze: r.onFreeze,
      created_at: now,
      expires_at: now + NONCE_TTL_MS,
    }],
  };
}

/** RAISE tokens of member migrations 0003 and 0007's triggers → the stable error each one means. */
const ABORTS: Readonly<Record<string, readonly [number, string]>> = {
  kg_guard_device: [401, "auth_invalid"],
  kg_guard_closed: [403, "guild_closed"],
  kg_guard_frozen: [403, "guild_frozen"],
  kg_guard_pending: [403, "member_pending"],
  kg_guard_status: [403, "member_suspended"],
  kg_guard_role: [403, "forbidden_role"],
  kg_approve_missing: [404, "member_not_found"],
  kg_approve_active: [409, "already_active"],
  kg_approve_not_pending: [409, "member_suspended"],
  // H-05b1 (member migration 0007; docs/adr/0002-signed-writes.md "H-05b1"). A timestamp at or below the device's last
  // accepted upload's is a replay (ruling R2). The throttle is upload_throttled; H-05b2's route answers it 429 with
  // Retry-After (src/routes/upload.ts UploadThrottled carries the seconds left). The same token aborts a heartbeat in
  // a used slot, and commitHeartbeat answers that as a no-op success (false), never an error (rulings F1/F2).
  kg_upload_sequence: [401, "auth_replayed"],
  kg_upload_consent: [403, "consent_required"],
  kg_upload_throttle: [429, "upload_throttled"],
};
/** Either replay key of request_nonce: the request hash, or the device's timestamp. */
const REPLAY = /\bUNIQUE constraint failed: request_nonce\.guild_id, request_nonce\.(?:request_hash|member_id, request_nonce\.device_id, request_nonce\.request_ts)\b/;
const TOKEN = /\bkg_(?:guard|approve|upload)_[a-z_]+\b/;
const REFUSAL_SEEN = /\bUNIQUE constraint failed: tombstone\.guild_id, tombstone\.kind, tombstone\.key_hash\b/;

const errorText = (e: unknown): string => (e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "");

/** Pure: the HttpError a D1 abort from a signed batch stands for, or null for any other error (→ 500). */
export function guardError(e: unknown): HttpError | null {
  const text = errorText(e);
  if (REPLAY.test(text)) return new HttpError(401, "auth_replayed");
  const token = TOKEN.exec(text)?.[0];
  const hit = token !== undefined && Object.hasOwn(ABORTS, token) ? ABORTS[token] : undefined;
  return hit ? new HttpError(hit[0], hit[1]) : null;
}

/**
 * A wider dedup key for a freeze refusal's audit than the request hash (Kitguide Lead ruling F4). `key` (a keyed hash,
 * 32 bytes) is computed only when a freeze refusal is audited; its tombstone lives until `expiresAt`, which must be
 * after the refusal's clock reading. commitHeartbeat's keys (device, 15-minute slot): one audit per device per slot.
 */
export interface RefusalMarker {
  readonly key: () => Promise<Uint8Array>;
  readonly expiresAt: number;
}

/**
 * Audit a write refused because the guild is frozen. Runs after the aborted batch, as its own batch: a
 * refused_request tombstone keyed by the request hash (or the caller's RefusalMarker), then one frozen_write_refused
 * audit row (actor = the signer's hub member id; no device id, hash, body or Discord ID). The tombstone's key makes it
 * once per distinct signed request (or once per marker key): a replay, a parallel copy or, under a marker, any later
 * refusal with the same key fails the insert, rolls the audit back and writes nothing. No read comes first.
 */
async function auditFrozenRefusal(deps: Pick<SignerDeps, "tenant" | "clock">, signer: Signer, marker?: RefusalMarker): Promise<void> {
  const now = deps.clock.now();
  const key = marker ? await marker.key() : signer.requestHash;
  try {
    await deps.tenant.batch({ guildId: signer.guildId }, [
      ["tombstoneAdd", { kind: "refused_request", key_hash: key, expires_at: marker ? marker.expiresAt : now + NONCE_TTL_MS }],
      ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "frozen_write_refused", subject_member_id: null }],
    ]);
  } catch (e) {
    if (!REFUSAL_SEEN.test(errorText(e))) throw e;
  }
}

/**
 * The only statements that may precede the guard in a signed batch (Kitguide Lead ruling 2026-12-04 10:33 AM CT #1):
 * replay checks whose triggers refuse only with auth_replayed. deviceUploadMark: the device's Kitguide-Timestamp
 * high-water mark (ruling R2, member migration 0007's kg_upload_sequence). Its WHERE holds revoked_at IS NULL, so a
 * revoked device's mark matches no row and the guard still answers auth_invalid.
 */
export const REPLAY_STATEMENTS: readonly QueryName[] = ["deviceUploadMark"];

/** What a route hands signedBatch: the freeze audit's marker, and its replay-class statements. */
export interface ProbeOpts {
  /** Bounds a freeze refusal's audit (one per marker key). */
  readonly marker?: RefusalMarker;
  /**
   * Replay checks other than the guard row's own keys, each a REPLAY_STATEMENTS statement (the upload's
   * deviceUploadMark). signedBatch runs them BEFORE the guard, so a replay answers before the guard's codes and is
   * never audited as a freeze refusal. Each must not depend on the guard row.
   */
  readonly replay?: readonly (Call | MemberCall)[];
}

/** The declared replay prefix of `opts`; throws (a 500, before any D1 call) on any other statement. */
function replayPrefix(opts: ProbeOpts): readonly (Call | MemberCall)[] {
  const replay = opts.replay ?? [];
  for (const c of replay) {
    const [name] = "call" in c ? c.call : c;
    if (!REPLAY_STATEMENTS.includes(name)) throw new Error("signed write: only a declared replay statement may precede the guard");
  }
  return replay;
}

/**
 * Run a signed write: ONE D1 batch [...opts.replay, guard, ...calls, trim], in the signer's guild. Only declared
 * replay statements (REPLAY_STATEMENTS) may precede the guard: a replay answers auth_replayed before the guard's codes
 * and is never audited, even if the guard changed after the pre-read. If a replay statement, the guard or a trigger
 * aborts, nothing in the batch is written and this throws the matching HttpError (401 auth_invalid / auth_replayed,
 * 403 …, 404 / 409 for approve); any other error propagates (500). A guild_frozen refusal is audited first (once per
 * request, or once per `opts.marker` key). Returns the results of `calls` only.
 */
export async function signedBatch(deps: Pick<SignerDeps, "tenant" | "clock">, signer: Signer, action: SignedAction, ctx: TenantContext, calls: readonly (Call | MemberCall)[], opts: ProbeOpts = {}): Promise<QueryResult[]> {
  if (ctx.guildId !== signer.guildId) throw new Error("signed write: the batch must be in the signer's guild");
  const replay = replayPrefix(opts);
  let results: QueryResult[];
  try {
    results = await deps.tenant.batch(ctx, [...replay, guardCall(signer, action, deps.clock.now()), ...calls, { memberId: signer.memberId, call: ["requestNonceTrim", {}] }]);
  } catch (e) {
    const mapped = guardError(e);
    if (!mapped) throw e;
    if (mapped.code === "guild_frozen") await auditFrozenRefusal(deps, signer, opts.marker);
    throw mapped;
  }
  if (results[replay.length]?.changes !== 1) throw new Error("signed write: guard row not written");
  return results.slice(replay.length + 1, -1);
}
