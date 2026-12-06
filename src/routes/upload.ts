// POST /v1/upload (H-05b2) over H-05b1's one atomic upload decision (member migration 0007). Contract:
// docs/device-auth.md "Upload (H-05b2)"; design: docs/adr/0002-signed-writes.md "H-05b1" and "H-05b2"; triggers: ADR
// 0001, Consequences. The route decides nothing the batch decides: consent, newest-wins, the device mark and the
// 15-minute slot stay in commitUpload's ONE signedBatch, with no deciding pre-read.
//
// uploadShare, in this pinned order (test/integration/upload.test.ts "check order"). One clock read per request: the
// route reads the hub clock once and runs everything on it (fixedClock, Tenant.withClock).
//   0. A query string is 400 bad_request (nothing but the verified signer names the member or guild): requireSigner's
//      readSignedRequest refuses any "?" in the raw URL first, before any header or body read (refuseQuery, H-06a).
//   1. requireSigner with the catalog's max_bytes (262,144) as the body cap (413 body_too_large before any parsing;
//      every other signed route keeps SIGNED_BODY_LIMIT, 4,096), then the device pre-read and the signature (401).
//   1b. H-08b: the hub-wide env-var upload freeze (src/killswitch/freeze.ts): unless HUB_UPLOAD_FREEZE is exactly "off"
//      (on, missing or invalid: fail closed), 503 upload_frozen. Before the replay probe, the guard and the document,
//      so nothing is read past the device, written or audited, and the request is not consumed. Never 403 guild_frozen;
//      no frozen_write_refused audit. Officers can't lift it (the operator's kill switch; docs/MODULE.md).
//   2. Replay, then the guard's codes: guardPrecheck (guild and member pre-reads); if they show a refusal, guardFirst
//      probes [deviceUploadMark, guard] in a batch that never commits, so a replay (a timestamp at or below the
//      device's upload mark, ruling R2, or an accepted request's hash or device timestamp) is 401 auth_replayed with
//      no audit, else 403 guild_closed / guild_frozen (audited: at most once per device per 15-minute window,
//      slotRefusalMarker) / member_pending / member_suspended / forbidden_role. The device mark comes FIRST because
//      it is a replay check and replays outrank the guard (H-05b2 review 1 F1), in the probe and the batch alike.
//   3. The document (checkShare): validateShare on the verified bytes; any H-02 reason is 422 invalid_share with
//      {code, path} reasons only, never a value.
//   4. Stamps (checkShare): generated_at, then every observed_at, through stampRefusal on the request's one clock read
//      (422 implausible_stamp / future_stamp). Steps 3 and 4 answer only after guardFirst has let replay and the
//      guard answer first.
//   5-6. commitUpload: consent (403 consent_required: any section uncovered refuses the whole upload) and then the
//      slot (429 upload_throttled, Retry-After = the seconds left, an integer >= 1), both inside the batch; a replay
//      or a guard change after step 2 is still answered by the batch's own replay prefix and guard row first.
// Probe order and batch order are the same (H-05b2 fixup 2, Kitguide Lead ruling 2026-12-04 10:33 AM CT #1): both run
// [deviceUploadMark, guard, ...] (uploadReplay, passed as ProbeOpts.replay). So a below-mark upload that passed the
// pre-read and met a guard change in flight (the guild frozen or closed, the member pending or suspended) is still 401
// auth_replayed with nothing written and no audit or tombstone; an above-mark upload frozen in flight is guild_frozen,
// audited once per window; a device revoked in flight is auth_invalid (its mark matches no row: revoked_at IS NULL).
// Tested: upload.test.ts "replay first inside the batch too".
//   7. 200 {"ok":true,"received_at","sections":[{"kind","result","expires_at"}]}: result "stored" | "kept_newer", and
//      expires_at the expiry the database holds for that section (read back in the batch).
// A refusal consumes nothing: no nonce, device mark, slot or section row (a freeze's bounded audit aside). Only the
// validator's parsed section, re-serialized, is stored, never the request bytes. Nothing here logs, and no error
// carries a body, stamp, hash or id.
//
// commitUpload runs ONE signedBatch("upload") and decides nothing from a pre-read:
//   [deviceUploadMark, guard, uploadClaim x N, sectionStore x N, memberUploadSlot, uploadClaimClear, sectionReceipt,
//    trim]
// (only the declared replay statement, the device mark, precedes the guard). Refusals, each an abort that writes
// nothing (nonce, device mark, slot and sections included), in this order of precedence inside the batch: replays (401
// auth_replayed: the device's upload high-water mark, then the guard row's keys), the guard's own codes (403
// guild_frozen, member_pending, ..., 401 auth_invalid), consent (403 consent_required: any one section uncovered refuses
// all), then the 15-minute slot (429 upload_throttled, thrown as UploadThrottled with the seconds left). The probe runs
// the same prefix in the same order (step 2 above). The receipt comes from the batch's own read-back of the stored rows,
// never from `changes`:
// "stored" when the row now holds this upload's stamp, "kept_newer" when a strictly newer row stayed (its body, hash,
// stamp and received_at unchanged, its expiry refreshed), and in both cases the expiry actually stored.
//
// commitHeartbeat (mounted by H-05c's POST /v1/heartbeat, src/routes/heartbeat.ts) runs [guard, memberHeartbeatSlot, trim]: in a free slot the slot's trigger
// refreshes the member's live, covered sections. In a used slot the throttle trigger aborts the whole batch, its replay
// row included, so it writes ZERO rows, and commitHeartbeat answers that one refusal (upload_throttled) as a no-op
// success, false: never an error or 429, no pre-read (Kitguide Lead rulings R4, F1, F2, 2026-12-04). The heartbeat has
// no replay prefix, so its guard is first: a replay is auth_replayed, and a frozen/closed guild, pending/suspended
// member or revoked device keep their codes. A no-op heartbeat is not consumed (F3): its replay row rolled back, so the same bytes get the same no-op
// while the slot lasts and may take the slot once it frees (within the route's clock window), then replay as
// auth_replayed; an accepted heartbeat replays as auth_replayed. Under a freeze, refused heartbeats and uploads are
// audited at most once per device per 15-minute window of the hub clock, the two sharing one marker (F4 and the
// Lead's 9:32 AM CT ruling; slotRefusalMarker), not once per request.
// A member who never uploaded or heartbeat (e.g. rows carried forward from before 0007) has slot end 0: a FREE slot.
// One clock: each call reads the injected clock exactly once and runs on that reading (pinned()): the guard row, the
// slot end, last_upload_at and the throttle comparison, received_at / refreshed_at / expires_at, the receipt and the
// seconds left all derive from it, so an upload at 15 min - 1 ms can never be admitted by a later second reading.
import { guardFirst, guardPrecheck, requireSigner, signedBatch, type ProbeOpts, type RefusalMarker, type Signer, type SignerDeps } from "../auth/device-key.ts";
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { sha256, utf8Bytes } from "../crypto/encoding.ts";
import { RETENTION_MS } from "../db/columns.ts";
import type { Call, MemberCall, QueryResult } from "../db/tenant.ts";
import { HttpError, json } from "../http.ts";
import { uploadsFrozen } from "../killswitch/freeze.ts";
import { fixedClock } from "../time.ts";
import { CATALOG } from "../validate/catalog.ts";
import { validateShare, type ReasonCode, type ShareDoc } from "../validate/envelope.ts";
import { MAX_SHARE_BYTES } from "../validate/size.ts";
import { compareStamps, parseStamp, stampRefusal, type Stamp, type StampRefusal } from "../validate/stamp.ts";
import type { HubDeps } from "./deps.ts";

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
 * The throttle refusal (kg_upload_throttle): 429 upload_throttled with `Retry-After` = retryAfterSeconds (an integer,
 * 1..900; H-05b2), from one primary-key read of the member's slot after the abort.
 */
export class UploadThrottled extends HttpError {
  readonly retryAfterSeconds: number;
  constructor(retryAfterSeconds: number) {
    super(429, "upload_throttled", { "Retry-After": String(retryAfterSeconds) });
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/**
 * The upload's replay prefix (ruling R2; H-05b2 fixup 2): the device's upload timestamp high-water mark, which member
 * migration 0007 aborts at or below the mark (auth_replayed). The probe and commitUpload's batch both run it before the
 * guard (signedBatch / guardFirst ProbeOpts.replay).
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

type Deps = Pick<SignerDeps, "tenant" | "clock" | "keys">;

/** ONE reading of the injected clock, and deps whose tenant and clock both answer that reading for the whole call. */
function pinned(deps: Deps): { now: number; deps: Deps } {
  const now = deps.clock.now();
  const clock = fixedClock(now);
  return { now, deps: { tenant: deps.tenant.withClock(clock), clock, keys: deps.keys } };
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
    results = await signedBatch(deps, signer, "upload", ctx, uploadCalls(parsed, now), { replay: uploadReplay(signer), marker: slotRefusalMarker(deps.keys, signer, now) });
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
 * Ruling F4, extended to uploads (Kitguide Lead, 2026-12-04 9:32 AM CT): the freeze-refusal audit marker of a
 * heartbeat or an upload, one marker shared by both. Its key is a keyed hash (domain "refused-slot") of the signing
 * device and the index of the 15-minute window of the hub clock that `now` falls in (floor(now / 15 min)); it lives
 * until that window ends. The first refused upload or heartbeat of a device in a window writes the marker and one
 * audit row; every later one that window fails the marker's insert and writes nothing. At most 96 audits per device
 * per day, uploads and heartbeats together.
 */
export function slotRefusalMarker(keys: HubKeys, signer: Signer, now: number): RefusalMarker {
  const slot = Math.floor(now / UPLOAD_SLOT_MS);
  return { key: () => lookupHash(keys, "refused-slot", `slot\0${signer.deviceId}\0${String(slot)}`), expiresAt: (slot + 1) * UPLOAD_SLOT_MS };
}

/**
 * Heartbeat (ruling R4; mounted by H-05c's POST /v1/heartbeat): take the member's slot if it is free (ended, or 0: never taken), which
 * refreshes their live, covered sections, and return true. In a used slot the batch is refused and rolled back (zero
 * rows written) and this returns false: a no-op success (rulings F1, F2). Throws HttpError for the guard's codes
 * (auth_replayed, auth_invalid, guild_frozen, ...); any other error propagates (500).
 */
export async function commitHeartbeat(callerDeps: Deps, signer: Signer): Promise<boolean> {
  const { now, deps } = pinned(callerDeps);
  let results: QueryResult[];
  try {
    results = await signedBatch(deps, signer, "heartbeat", { guildId: signer.guildId, memberId: signer.memberId }, [
      ["memberHeartbeatSlot", { upload_slot_end: now + UPLOAD_SLOT_MS }],
    ], { marker: slotRefusalMarker(callerDeps.keys, signer, now) });
  } catch (e) {
    if (e instanceof HttpError && e.code === "upload_throttled") return false;
    throw e;
  }
  if ((results[0]?.changes ?? 0) < 1) throw new Error("heartbeat: member slot not taken");
  return true;
}

// ---- POST /v1/upload (H-05b2) ----

/** A refusal's reason: a catalog reason code and a JSON Pointer of catalog names and indexes, never a value. */
export interface ShareReason {
  readonly code: ReasonCode;
  readonly path: string;
}

export type ShareCheck =
  | { readonly ok: true; readonly doc: ShareDoc }
  | { readonly ok: false; readonly error: "invalid_share"; readonly reasons: readonly ShareReason[] }
  | { readonly ok: false; readonly error: StampRefusal };

/**
 * Pure (no clock read, no I/O): the route's document and stamp checks, in order. validateShare on the verified bytes
 * (invalid_share with {code, path} reasons only), then generated_at and every sections[].observed_at through
 * stampRefusal against `now`, the request's one clock reading (implausible_stamp / future_stamp; the first refusal
 * found, generated_at first). Timed in test/unit/validate-perf.test.ts.
 */
export function checkShare(body: Uint8Array, now: number): ShareCheck {
  const v = validateShare(body);
  if (!v.ok) return { ok: false, error: "invalid_share", reasons: v.reasons.map((r) => ({ code: r.code, path: r.path })) };
  for (const s of [v.doc.generated_at, ...v.doc.sections.map((x) => x.observed_at)]) {
    const refusal = stampRefusal(s, now);
    if (refusal) return { ok: false, error: refusal };
  }
  return { ok: true, doc: v.doc };
}

/** The sections of a checked document as commitUpload takes them: the validator's section, re-serialized, and its hash. */
async function toSections(doc: ShareDoc): Promise<UploadSection[]> {
  return Promise.all(doc.sections.map(async (s) => {
    const body = JSON.stringify(s);
    return {
      kind: s.kind, consentGroup: s.consent_group, catalogVersion: CATALOG.catalog_version, sectionVersion: s.section_version,
      observedAt: s.observed_at, contentHash: await sha256(utf8Bytes(body)), body,
    };
  }));
}

/** POST /v1/upload: see the top of this file for the pinned check order and the response shapes. */
export async function uploadShare(request: Request, hub: HubDeps): Promise<Response> {
  // The one clock read of this request: everything below runs on `now`.
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at: Deps = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at, MAX_SHARE_BYTES);
  // H-08b: the hub-wide env-var freeze, after requireSigner (400 / 413 / 401 win) and before anything that reads the
  // guard, writes or audits: nothing is consumed, so the same bytes can be retried once the operator sets off.
  if (uploadsFrozen(hub.uploadFreeze)) throw new HttpError(503, "upload_frozen");
  // The probe answers replays first (the device mark, then the guard row's keys), then the guard's codes.
  const probe: ProbeOpts = { marker: slotRefusalMarker(hub.keys, signer, now), replay: uploadReplay(signer) };
  await guardPrecheck(at, signer, "upload", probe);
  const checked = checkShare(signer.body, now);
  if (!checked.ok) {
    await guardFirst(at, signer, "upload", probe);
    if (checked.error === "invalid_share") return json({ ok: false, error: "invalid_share", reasons: checked.reasons }, 422);
    throw new HttpError(422, checked.error);
  }
  const receipt = await commitUpload(at, signer, await toSections(checked.doc));
  return json({ ok: true, received_at: now, sections: receipt.map((r) => ({ kind: r.kind, result: r.result, expires_at: r.expiresAt })) });
}
