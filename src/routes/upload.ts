// H-05b1: one atomic upload decision (member migration 0007). Exported, NOT mounted: no route in src/index.ts serves
// POST /v1/upload until H-05b2 adds the handler (document validation, stamp bounds, the 429 face), which calls
// commitUpload. Kitguide Lead ruling R1 (2026-12-04): tested through signedBatch, the H-04b self_forget precedent.
// Design: docs/adr/0002-signed-writes.md "H-05b1"; triggers: ADR 0001, Consequences.
//
// commitUpload runs ONE signedBatch("upload") and decides nothing from a pre-read:
//   [deviceUploadMark, guard, uploadClaim x N, sectionStore x N, memberUploadSlot, uploadClaimClear, sectionReceipt,
//    trim]
// (only the declared replay statement, the device mark, precedes the guard: uploadReplay, passed as ProbeOpts.replay;
// Kitguide Lead ruling 2026-12-04 10:33 AM CT #1). Refusals, each an abort that writes nothing (nonce, device mark,
// slot and sections included), in this order of precedence inside the batch: replays (401 auth_replayed: the device's
// upload high-water mark, then the guard row's keys), the guard's own codes (403 guild_frozen, member_pending, ...,
// 401 auth_invalid), consent (403 consent_required: any one section uncovered refuses all), then the 15-minute slot
// (429 upload_throttled, thrown as UploadThrottled with the seconds left). So a below-mark upload that meets a guard
// change after the caller's pre-read (the guild frozen or closed, the member pending or suspended) is still 401
// auth_replayed with nothing written and no audit or tombstone; a device revoked in flight is auth_invalid (its mark
// matches no row: revoked_at IS NULL). Tested: upload-transaction.test.ts "replay first inside the batch".
// The receipt comes from the batch's own read-back of the stored rows, never from `changes`:
// "stored" when the row now holds this upload's stamp, "kept_newer" when a strictly newer row stayed (its body, hash,
// stamp and received_at unchanged, its expiry refreshed), and in both cases the expiry actually stored.
//
// commitHeartbeat (mounted by H-05c) runs [guard, memberHeartbeatSlot, trim]: in a free slot the slot's trigger
// refreshes the member's live, covered sections. In a used slot the throttle trigger aborts the whole batch, its replay
// row included, so it writes ZERO rows, and commitHeartbeat answers that one refusal (upload_throttled) as a no-op
// success, false: never an error or 429, no pre-read (Kitguide Lead rulings R4, F1, F2, 2026-12-04). The heartbeat has
// no replay prefix, so its guard is first: a replay is auth_replayed, and a frozen/closed guild, pending/suspended
// member or revoked device keep their codes. A no-op heartbeat is not consumed (F3): its replay row rolled back, so the same bytes get the same no-op
// while the slot lasts and may take the slot once it frees (within the route's clock window), then replay as
// auth_replayed; an accepted heartbeat replays as auth_replayed. Under a freeze, refused heartbeats are audited at most
// once per device per 15-minute slot (F4; heartbeatRefusalMarker), not once per request.
// A member who never uploaded or heartbeat (e.g. rows carried forward from before 0007) has slot end 0: a FREE slot.
// One clock: each call reads the injected clock exactly once and runs on that reading (pinned()): the guard row, the
// slot end, last_upload_at and the throttle comparison, received_at / refreshed_at / expires_at, the receipt and the
// seconds left all derive from it, so an upload at 15 min - 1 ms can never be admitted by a later second reading.
// Nothing here logs, and no error carries a body, stamp, hash or id.
import { signedBatch, type RefusalMarker, type Signer, type SignerDeps } from "../auth/device-key.ts";
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { RETENTION_MS } from "../db/columns.ts";
import type { Call, MemberCall, QueryResult } from "../db/tenant.ts";
import { HttpError } from "../http.ts";
import { fixedClock } from "../time.ts";
import { compareStamps, parseStamp, type Stamp } from "../validate/stamp.ts";

/** One upload or heartbeat per member per 15 minutes (MODULE rule 7; R3 #3; ruling R4: a shared slot). */
export const UPLOAD_SLOT_MS = 15 * 60 * 1000;

/** One section as H-05b2's handler hands it over: already validated against the catalog. */
export interface UploadSection {
  readonly kind: string;
  readonly consentGroup: string;
  readonly catalogVersion: number;
  readonly sectionVersion: number;
  /** The section's catalog `observed_at` (RFC 3339 UTC, 0-9 fractional digits), held exactly (H-05a). */
  readonly observedAt: string;
  readonly contentHash: Uint8Array;
  /** The stored JSON text of the section. */
  readonly body: string;
}

export type SectionResult = "stored" | "kept_newer";

export interface SectionReceipt {
  readonly kind: string;
  readonly result: SectionResult;
  /** The expiry the database now holds for this section (epoch ms). */
  readonly expiresAt: number;
}

/**
 * The throttle refusal (kg_upload_throttle). H-05b2 answers it 429 with Retry-After = retryAfterSeconds; this slice
 * only exposes the value (one primary-key read of the member's slot, after the abort).
 */
export class UploadThrottled extends HttpError {
  readonly retryAfterSeconds: number;
  constructor(retryAfterSeconds: number) {
    super(429, "upload_throttled");
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/**
 * The upload's replay prefix (ruling R2): the device's upload timestamp high-water mark, which member migration 0007
 * aborts at or below the mark (auth_replayed). commitUpload's batch runs it before the guard (signedBatch
 * ProbeOpts.replay).
 */
export const uploadReplay = (signer: Signer): MemberCall[] => [{ memberId: signer.memberId, call: ["deviceUploadMark", { device_id: signer.deviceId, upload_ts: signer.timestamp }] }];

/** Pure: the batch's calls between the guard and the trim (exported for the row-cost measurement). */
export function uploadCalls(sections: readonly (UploadSection & { readonly stamp: Stamp })[], now: number): Call[] {
  const claims: Call[] = sections.map((s) => ["uploadClaim", {
    kind: s.kind, consent_group: s.consentGroup, catalog_version: s.catalogVersion, section_version: s.sectionVersion,
    observed_at: s.stamp.ms, observed_sub_ns: s.stamp.subMsNs,
  }]);
  const stores: Call[] = sections.map((s) => ["sectionStore", {
    kind: s.kind, observed_at: s.stamp.ms, observed_sub_ns: s.stamp.subMsNs, expires_at: now + RETENTION_MS,
    content_hash: s.contentHash, body: s.body, consent_group: s.consentGroup, catalog_version: s.catalogVersion, section_version: s.sectionVersion,
  }]);
  return [
    ...claims,
    ...stores,
    ["memberUploadSlot", { upload_slot_end: now + UPLOAD_SLOT_MS }],
    ["uploadClaimClear", {}],
    ["sectionReceipt", {}],
  ];
}

type Deps = Pick<SignerDeps, "tenant" | "clock">;

/** ONE reading of the injected clock, and deps whose tenant and clock both answer that reading for the whole call. */
function pinned(deps: Deps): { now: number; deps: Deps } {
  const now = deps.clock.now();
  const clock = fixedClock(now);
  return { now, deps: { tenant: deps.tenant.withClock(clock), clock } };
}

/**
 * Seconds until the member's slot ends (1..900), from one read of the member row after a throttle abort, against the
 * call's own clock reading `now`. If a free slot is read back (ended or never taken, 0: the row changed after the
 * abort, or the member row is gone), the answer is the minimum, 1.
 */
async function secondsLeft(deps: Deps, signer: Signer, now: number): Promise<number> {
  const row = (await deps.tenant.query({ guildId: signer.guildId, memberId: signer.memberId }, "memberGet", {})).rows[0];
  const end = row?.["upload_slot_end"];
  const left = typeof end === "number" ? Math.ceil((end - now) / 1000) : 1;
  return Math.min(Math.max(left, 1), UPLOAD_SLOT_MS / 1000);
}

/**
 * Commit one upload of `sections` (validated, distinct kinds, at least one) for the signer, atomically. Returns one
 * receipt entry per section, in order. Throws HttpError (auth_replayed, consent_required, the guard's codes) or
 * UploadThrottled; any other error propagates (500).
 */
export async function commitUpload(callerDeps: Deps, signer: Signer, sections: readonly UploadSection[]): Promise<SectionReceipt[]> {
  if (sections.length === 0) throw new Error("commitUpload: no sections");
  if (new Set(sections.map((s) => s.kind)).size !== sections.length) throw new Error("commitUpload: a kind appears twice");
  const parsed = sections.map((s) => {
    const stamp = parseStamp(s.observedAt);
    if (!stamp) throw new Error("commitUpload: unparsed stamp");
    return { ...s, stamp };
  });
  const { now, deps } = pinned(callerDeps);
  const ctx = { guildId: signer.guildId, memberId: signer.memberId };
  let results: QueryResult[];
  try {
    results = await signedBatch(deps, signer, "upload", ctx, uploadCalls(parsed, now), { replay: uploadReplay(signer) });
  } catch (e) {
    if (e instanceof HttpError && e.code === "upload_throttled") throw new UploadThrottled(await secondsLeft(deps, signer, now));
    throw e;
  }
  const slot = results.at(-3);
  if ((slot?.changes ?? 0) < 1) throw new Error("upload: member slot not taken");
  const stored = new Map((results.at(-1)?.rows ?? []).map((r) => [r["kind"], r]));
  return parsed.map((s) => {
    const row = stored.get(s.kind);
    const ms = row?.["observed_at"];
    const ns = row?.["observed_sub_ns"];
    const expiresAt = row?.["expires_at"];
    if (typeof ms !== "number" || typeof ns !== "number" || typeof expiresAt !== "number") throw new Error("upload: section not stored");
    const order = compareStamps({ ms, subMsNs: ns, key: "" }, s.stamp);
    if (order < 0) throw new Error("upload: stored section older than the upload");
    return { kind: s.kind, result: order === 0 ? "stored" : "kept_newer", expiresAt };
  });
}

/**
 * Ruling F4: the freeze-refusal audit marker of a heartbeat. Its key is a keyed hash (domain "refused-slot") of the
 * signing device and the index of the 15-minute slot of the hub clock that `now` falls in (floor(now / 15 min)); it
 * lives until that slot ends. The first refused heartbeat of a device in a slot writes the marker and one audit row;
 * every later one that slot fails the marker's insert and writes nothing. At most 96 audits per device per day.
 */
export function heartbeatRefusalMarker(keys: HubKeys, signer: Signer, now: number): RefusalMarker {
  const slot = Math.floor(now / UPLOAD_SLOT_MS);
  return { key: () => lookupHash(keys, "refused-slot", `heartbeat\0${signer.deviceId}\0${String(slot)}`), expiresAt: (slot + 1) * UPLOAD_SLOT_MS };
}

/**
 * Heartbeat (ruling R4; mounted by H-05c): take the member's slot if it is free (ended, or 0: never taken), which
 * refreshes their live, covered sections, and return true. In a used slot the batch is refused and rolled back (zero
 * rows written) and this returns false: a no-op success (rulings F1, F2). Throws HttpError for the guard's codes
 * (auth_replayed, auth_invalid, guild_frozen, ...); any other error propagates (500).
 */
export async function commitHeartbeat(callerDeps: Pick<SignerDeps, "tenant" | "clock" | "keys">, signer: Signer): Promise<boolean> {
  const { now, deps } = pinned(callerDeps);
  let results: QueryResult[];
  try {
    results = await signedBatch(deps, signer, "heartbeat", { guildId: signer.guildId, memberId: signer.memberId }, [
      ["memberHeartbeatSlot", { upload_slot_end: now + UPLOAD_SLOT_MS }],
    ], { marker: heartbeatRefusalMarker(callerDeps.keys, signer, now) });
  } catch (e) {
    if (e instanceof HttpError && e.code === "upload_throttled") return false;
    throw e;
  }
  if ((results[0]?.changes ?? 0) < 1) throw new Error("heartbeat: member slot not taken");
  return true;
}
