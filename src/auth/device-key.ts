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
// expired rows (at most NONCE_TRIM_CAP)]. Only a declared replay-class statement (REPLAY_STATEMENTS: today the upload's
// device mark) may precede the guard (H-05b2 fixup 2, Kitguide Lead ruling 2026-12-04 10:33 AM CT #1), so a replay
// answers before the guard's codes inside the batch as it does in the probe; atomicity is unchanged.
// The request_nonce guard trigger (member migration 0003's v1; since H-07b, migration 0008's request_nonce_guard_v2) aborts the whole batch unless, inside that transaction, the device is
// still the signer's unrevoked device and the action's requirements (bound on the row from SIGNED_ACTIONS)
// still hold; the row's keys abort a replay. So a device revoked or replaced, a member suspended or demoted, or
// a guild frozen after the pre-read writes nothing.
//
// Closed (H-07b, request_nonce_guard v2; Kitguide Lead ruling 2026-12-03 1:39 PM CT): a closed guild refuses every
// signed write except self_forget, so a member can always leave and be forgotten.
// Freeze (Kitguide Lead ruling 2026-12-03 #3): in a frozen guild every signed write is refused except the
// freeze-exempt actions (self_forget, unfreeze). A refusal is audited by a separate, bounded write after the
// abort (the aborted batch rolled back): one audit row per distinct signed request, no IDs other than the
// signer's hub member id, no body. A caller may bound it further with a RefusalMarker: the heartbeat's and the
// upload's (one shared marker) make it one audit row per device per 15-minute slot of the hub clock (Kitguide Lead
// ruling F4, 2026-12-04; extended to uploads by the Lead's 9:32 AM CT ruling, H-05b2).
//
// Replays first (H-05b2, ported from the closed H-05a fixup 2): an accepted request's replay is 401 auth_replayed and
// writes nothing on every path. In a batch the declared replay statements run first and the row's keys fail before the
// trigger runs; a refusal a route finds before its batch is answered only after guardFirst has let the replay
// statements and the guard (and so the replay keys) answer. Probe and batch run the same prefix in the same order.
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
/**
 * The most expired request_nonce rows one signed batch trims (H-05b2 review 1 F2; kept at 1 by the Kitguide Lead's
 * ruling of 2026-12-04 10:33 AM CT #2). Each accepted signed write inserts one row and trims at most this many, oldest
 * first along request_nonce_device_ts (src/db/queries.ts requestNonceTrim), so an expired backlog never raises one
 * write's rows written (the upload's pinned worst stays 9, ceiling 10) or its rows read (measured flat at 1, 20 and 200
 * expired rows). The backlog does NOT shrink under sustained writes: each write adds one row and trims one, so it rotates
 * oldest-first at its size, which is at most the signer's busiest NONCE_TTL_MS of writes (the count grows only while none
 * of its rows has expired). Purging that backlog is handed to H-10 (ADR 0002, "Replay"). Cap 2 would drain it but put
 * the worst upload at 10 rows.
 */
export const NONCE_TRIM_CAP = 1;
/** Body cap for every signed route except POST /v1/upload (H-05b2: the catalog's max_bytes, src/routes/upload.ts). */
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
 * Requirements per action kind. Routes name an action; they never pass requirements themselves. upload is POST
 * /v1/upload (H-05b2, through H-05b1's commitUpload); heartbeat is POST /v1/heartbeat (H-05c, through H-05b1's
 * commitHeartbeat); consent_grant is POST /v1/consent/grant (H-05c); consent_revoke is POST /v1/consent/revoke (H-07a);
 * self_forget is POST /v1/me/forget and member_remove POST /v1/admin/members/remove (H-07b). freeze and unfreeze are
 * POST /v1/admin/freeze and /v1/admin/unfreeze (hub-h-guild-freeze-routes); freeze is not freeze-exempt, so a second
 * freeze is a guild_frozen refusal. self_forget is the one action request_nonce_guard v2 (member migration 0008) lets
 * through a closed guild (guardRefusal mirrors that).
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
  /** H-05c: the signer's own share consent for one catalog group at the current versions (KG §2 opt-in; refused while frozen). */
  consent_grant: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
  /** H-07a: turn the signer's own consent group off (the same requirements as the grant; refused while frozen). */
  consent_revoke: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
  /**
   * H-07b: an officer or owner removes (forgets) another member of the guild. The rank rules (officers remove plain
   * members; owners remove officers and members; nobody removes an owner or themselves) are member migration 0008's
   * audit_member_remove_guard_v1, inside the batch. Refused while frozen or closed.
   */
  member_remove: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
  /** hub-h-guild-freeze-routes: an active officer or owner sets the guild frozen (Kitguide Lead R-F2 a, R-F3 a). */
  freeze: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
  /** hub-v-claim-routes: an active member sets their own character claim set (refused while frozen; Lead Q3 a). */
  character_claim: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
  /** hub-v-claim-routes: any live member deletes all their own claims, also while frozen (Lead Q2 a, like self_forget). */
  character_unlink: { minRole: "member", memberStatuses: "active_pending_suspended", onFreeze: "allow" },
  /** hub-v-officer-decide: an active officer or owner approves or rejects one claim of their guild (refused while frozen). */
  character_decide: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
  /** hub-v-bnet-start-begin: an active member starts Battle.net verify (only the replay row is written; refused while frozen). */
  bnet_start: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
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
 * The no-query rule of every signed route (H-06a; Kitguide Lead ruling 2026-12-06 12:39 AM CT): any "?" in the raw
 * request URL, a bare trailing one included, is 400 bad_request. It looks at `request.url` only, never URL.search or
 * URL.href (a parsed URL can drop a bare "?"), and reads no header, clock or body. The member and guild come only from
 * the verified signer, so nothing in a query could ever name them. readSignedRequest calls it first, which covers
 * every signed route (requireSigner, the pair and the signed reads) in one place; the unsigned OAuth start and
 * callback never call it (the callback's query is its input).
 */
export function refuseQuery(request: Request): void {
  if (request.url.includes("?")) throw new HttpError(400, "bad_request");
}

/**
 * Read the signing headers and body and build the canonical string; does not check the signature. Any query string
 * (refuseQuery): 400 bad_request, before anything else is read. Missing or malformed headers: 401 auth_missing.
 * Outside the window: 401 auth_stale with the hub's Date header (App contract (c)), echoing nothing. A NUL in the body:
 * 400 bad_request before any read or write, so no guard probe or freeze audit runs for it (ADR 0001, "The NUL blind spot").
 */
export async function readSignedRequest(request: Request, clock: Clock, bodyLimit = SIGNED_BODY_LIMIT): Promise<SignedRequest> {
  refuseQuery(request);
  const h = (name: string) => request.headers.get(name) ?? "";
  const guildId = h(HEADERS.guild);
  const deviceId = h(HEADERS.device);
  const timestamp = h(HEADERS.timestamp);
  const signature = fromBase64(h(HEADERS.signature));
  if (!ID_RE.test(guildId) || !ID_RE.test(deviceId) || !TIMESTAMP_RE.test(timestamp) || !signature || signature.byteLength !== 64) throw new HttpError(401, "auth_missing");
  const now = clock.now();
  if (!timestampOk(timestamp, now)) throw new HttpError(401, "auth_stale", { Date: new Date(now).toUTCString() });
  const body = await readBody(request, bodyLimit);
  if (hasNul(body)) throw new HttpError(400, "bad_request");
  // No query reaches here (refuseQuery), so the signed path is the pathname exactly as sent.
  const message = canonicalString({ method: request.method, path: new URL(request.url).pathname, timestamp, guildId, deviceId, bodySha256Hex: toHex(await sha256(body)) });
  return { guildId, deviceId, timestamp: Number(timestamp), signature, body, message };
}

/** A raw 0x00 byte, or a JSON \u0000 escape (not one whose own backslash is escaped). */
export const hasNul = (body: Uint8Array): boolean => body.includes(0) || /(?<!\\)(?:\\\\)*\\u0000/.test(new TextDecoder().decode(body));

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

/** RAISE tokens of member migrations 0003, 0007 and 0008's triggers → the stable error each one means. */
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
  // H-07b (member migration 0008's audit_member_remove_guard_v1): the officer removal's subject, inside the batch.
  kg_remove_missing: [404, "member_not_found"],
  kg_remove_self: [403, "forbidden_self"],
  kg_remove_rank: [403, "forbidden_role"],
};
/** Either replay key of request_nonce: the request hash, or the device's timestamp. */
const REPLAY = /\bUNIQUE constraint failed: request_nonce\.guild_id, request_nonce\.(?:request_hash|member_id, request_nonce\.device_id, request_nonce\.request_ts)\b/;
const TOKEN = /\bkg_(?:guard|approve|upload|remove)_[a-z_]+\b/;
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
 * after the refusal's clock reading. src/routes/upload.ts slotRefusalMarker, shared by the heartbeat and the upload
 * (keys: device, 15-minute window of the hub clock): one audit per device per window.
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
 * Pure: the refusal the request_nonce guard (v2 since member migration 0008) would give `action` for this guild status
 * and member row, in the trigger's own order (closed, frozen, pending, status, role), or null when the guard would pass.
 * A missing guild is closed and a missing member is suspended, as in the trigger; a closed guild refuses every action
 * but self_forget (v2). (H-05b2: ported from the closed H-05a, 2de0aee.)
 */
export function guardRefusal(guildStatus: unknown, member: { status: unknown; role: unknown } | undefined, action: SignedAction): HttpError | null {
  const r = SIGNED_ACTIONS[action];
  const open = guildStatus === "active" || guildStatus === "frozen" || (guildStatus === "closed" && action === "self_forget");
  if (!open) return new HttpError(403, "guild_closed");
  if (guildStatus === "frozen" && r.onFreeze !== "allow") return new HttpError(403, "guild_frozen");
  const allowed = r.memberStatuses.split("_");
  if (member?.status === "pending" && !allowed.includes("pending")) return new HttpError(403, "member_pending");
  if (typeof member?.status !== "string" || !allowed.includes(member.status)) return new HttpError(403, "member_suspended");
  if (r.minRole !== "member" && member.role !== r.minRole && member.role !== "owner") return new HttpError(403, "forbidden_role");
  return null;
}

/**
 * The only statements that may precede the guard in a signed batch or the probe (H-05b2 fixup 2, Kitguide Lead ruling
 * 2026-12-04 10:33 AM CT #1): replay checks whose triggers refuse only with auth_replayed. deviceUploadMark: the
 * device's Kitguide-Timestamp high-water mark (ruling R2, member migration 0007's kg_upload_sequence). Its WHERE holds
 * revoked_at IS NULL, so a revoked device's mark matches no row and the guard still answers auth_invalid.
 */
export const REPLAY_STATEMENTS: readonly QueryName[] = ["deviceUploadMark"];

/** What a route hands signedBatch and the replay probe: the freeze audit's marker, and its replay-class statements. */
export interface ProbeOpts {
  /** Bounds a freeze refusal's audit (one per marker key). */
  readonly marker?: RefusalMarker;
  /**
   * Replay checks other than the guard row's own keys, each a REPLAY_STATEMENTS statement (the upload's
   * deviceUploadMark). signedBatch and the probe both run them BEFORE the guard, so a replay answers before the guard's
   * codes and is never audited as a freeze refusal (H-05b2 review 1 F1: replay first; fixup 2: in the batch too). Each
   * must not depend on the guard row; in the probe it writes nothing that outlives the probe (it never commits).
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
 * Let the guard answer first (H-05b2, ported from the closed H-05a fixup 2): call this before answering any refusal a
 * route finds outside its batch. It runs the route's replay checks and the request's guard row in a batch that never
 * commits: [...replay, guard, tombstoneAdd K, tombstoneAdd K] with K the request's refused_request key, so the second
 * insert always fails and rolls the batch back. Replays first, then the guard's codes:
 *   * a statement in `replay` refuses (kg_upload_sequence: a timestamp at or below the device's upload mark): this
 *     throws 401 auth_replayed, writing nothing, never a freeze audit;
 *   * the request (its hash) or its device timestamp was already accepted: the row's keys fail first (the trigger
 *     is AFTER INSERT) and this throws 401 auth_replayed, writing nothing, never a freeze audit (App contract (a), (b));
 *   * the guard's trigger refuses: this throws its code; guild_frozen is audited exactly as signedBatch audits it
 *     (once per request, or once per `marker` key);
 *   * all pass: nothing was written and this returns; the caller answers its own refusal.
 * D1 reports no rows for a failed batch: it writes nothing (budget-rows.test.ts measures the request).
 */
export async function guardFirst(deps: Pick<SignerDeps, "tenant" | "clock">, signer: Signer, action: SignedAction, opts: ProbeOpts = {}): Promise<void> {
  const replay = replayPrefix(opts);
  const now = deps.clock.now();
  const key: Call = ["tombstoneAdd", { kind: "refused_request", key_hash: signer.requestHash, expires_at: now + NONCE_TTL_MS }];
  try {
    await deps.tenant.batch({ guildId: signer.guildId }, [...replay, guardCall(signer, action, now), key, key]);
  } catch (e) {
    const mapped = guardError(e);
    if (mapped) {
      if (mapped.code === "guild_frozen") await auditFrozenRefusal(deps, signer, opts.marker);
      throw mapped;
    }
    if (REFUSAL_SEEN.test(errorText(e))) return;
    throw e;
  }
  throw new Error("guard probe: the batch committed");
}

/**
 * A pre-read (no write): finds a guard-class refusal (guild_closed, guild_frozen, member_pending, member_suspended,
 * forbidden_role) before a route's own checks, so a route that validates before its batch cannot answer anything else
 * first. It answers nothing itself: when the pre-read sees a refusal, guardFirst lets the guard answer (a replay of an
 * accepted request is auth_replayed and writes nothing; a guild_frozen refusal is audited as in signedBatch). If the
 * guard passes (the state changed after the pre-read), the route goes on; the guard in its signedBatch stays the
 * authority.
 */
export async function guardPrecheck(deps: Pick<SignerDeps, "tenant" | "clock">, signer: Signer, action: SignedAction, opts: ProbeOpts = {}): Promise<void> {
  const status = (await deps.tenant.query({ guildId: signer.guildId }, "guildGet", {})).rows[0]?.["status"];
  const member = (await deps.tenant.query({ guildId: signer.guildId, memberId: signer.memberId }, "memberGet", {})).rows[0];
  if (guardRefusal(status, member && { status: member["status"], role: member["role"] }, action)) await guardFirst(deps, signer, action, opts);
}

/**
 * Run a signed write: ONE D1 batch [...opts.replay, guard, ...calls, trim], in the signer's guild. Only declared
 * replay statements (REPLAY_STATEMENTS) may precede the guard, the same prefix guardFirst probes, in the same order: a
 * replay answers auth_replayed before the guard's codes and is never audited, even if the guard changed after the
 * pre-read (H-05b2 fixup 2). If a replay statement, the guard or a trigger aborts, nothing in the batch is written and
 * this throws the matching HttpError (401 auth_invalid / auth_replayed, 403 …, 404 / 409 for approve); any other error
 * propagates (500). A guild_frozen refusal is audited first (once per request, or once per `opts.marker` key). Returns
 * the results of `calls` only.
 */
export async function signedBatch(deps: Pick<SignerDeps, "tenant" | "clock">, signer: Signer, action: SignedAction, ctx: TenantContext, calls: readonly (Call | MemberCall)[], opts: ProbeOpts = {}): Promise<QueryResult[]> {
  if (ctx.guildId !== signer.guildId) throw new Error("signed write: the batch must be in the signer's guild");
  const replay = replayPrefix(opts);
  let results: QueryResult[];
  try {
    results = await deps.tenant.batch(ctx, [...replay, guardCall(signer, action, deps.clock.now()), ...calls, { memberId: signer.memberId, call: ["requestNonceTrim", { limit: NONCE_TRIM_CAP }] }]);
  } catch (e) {
    const mapped = guardError(e);
    if (!mapped) throw e;
    if (mapped.code === "guild_frozen") await auditFrozenRefusal(deps, signer, opts.marker);
    throw mapped;
  }
  if (results[replay.length]?.changes !== 1) throw new Error("signed write: guard row not written");
  return results.slice(replay.length + 1, -1);
}
