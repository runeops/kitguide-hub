// forget_log writer (H-03 append-only writer and types; H-07 uses it). The forget_log D1 is separate and
// never Time-Travel-restored (RULINGS #5). This module exposes one append (appendForgetEvent, the only write) and,
// since H-07a, SELECT-only lookups (latestGroupEvent; H-07b latestMemberEvent). Nothing here may UPDATE or DELETE: the database refuses
// both (migrations/forget-log triggers), and there is no trim. Events hold hashed keys, an action, a time and a
// receipt id: no member bodies, no hub ids, no Discord IDs. Errors never echo a value.
//
// H-07a (forget_log migration 0002; Kitguide Lead Q1): an event may name one consent group. consentGroup null (or
// left out) is a full-member forget; a catalog key means only that group was turned off (POST /v1/consent/revoke).
// The catalog key is the only plain value besides the hashed keys; it is checked here (CATALOG_KEY_RE, and never
// exactly 32 lowercase hex, so a hub id cannot pass as a one-segment key) and by 0002's column CHECK. 0002 is
// additive: no earlier row is rewritten, and the append-only triggers still hold.
// The two D1s share no transaction: signedBatch runs on the members D1 only. The revoke (Kitguide Lead option B,
// 2026-12-06) therefore appends `requested` before its members batch and `completed` after it commits, and uses
// latestGroupEvent to finish a cycle a failed request left open (a `requested` with no `completed`). The lookup
// binds only the two keyed hashes and the catalog key, and returns receipt_id, action and at only.
// H-07b: the full-member forget (POST /v1/me/forget, POST /v1/admin/members/remove) uses consentGroup null and
// appends both `requested` and `completed` before its members batch (that batch deletes a self-forget signer's device,
// so the signer could not retry after it; src/routes/forget.ts). latestGroupEvent's `consent_group = ?` can never match NULL, so latestMemberEvent is its
// full-member twin: `consent_group IS NULL`, binding only the two 32-byte keyed hashes. Still SELECT only.
import { FORGET_ACTIONS } from "../db/columns.ts";
import type { D1Database } from "../db/d1.ts";
import { CATALOG_KEY_RE, ID_RE } from "../db/tenant.ts";

export type ForgetLogAction = (typeof FORGET_ACTIONS)[number];

export interface ForgetEvent {
  /** Receipt id given to the member (32 lowercase hex). */
  readonly receiptId: string;
  /** 32-byte keyed hash of the guild id (lookupHash domain "forget-guild"). */
  readonly guildKeyHash: Uint8Array;
  /** 32-byte keyed hash of the member id (lookupHash domain "forget-member"). */
  readonly memberKeyHash: Uint8Array;
  readonly action: ForgetLogAction;
  /** Epoch milliseconds, from the injected clock. */
  readonly at: number;
  /** H-07a: the consent group turned off (a catalog key), or null / absent for a full-member forget. */
  readonly consentGroup?: string | null;
}

export interface AppendResult {
  readonly rowsRead: number;
  readonly rowsWritten: number;
}

export const APPEND_SQL = "INSERT INTO forget_event (receipt_id, guild_key_hash, member_key_hash, action, at, consent_group) VALUES (?, ?, ?, ?, ?, ?)";

const RECEIPT_RE = /^[0-9a-f]{32}$/;

/** Pure: null/undefined, or a catalog key that is not a 32-hex hub id (the TS side of migration 0002's CHECK). */
const consentGroupOk = (v: unknown): v is string | null | undefined => v === null || v === undefined || (typeof v === "string" && CATALOG_KEY_RE.test(v) && !ID_RE.test(v));

/**
 * The latest event of one signer's consent-group cycle: the newest row (highest event_id) whose keyed hashes and
 * consent_group match. SELECT only; binds exactly the two 32-byte hashes and the catalog key.
 */
export const LATEST_GROUP_EVENT_SQL = "SELECT receipt_id, action, at FROM forget_event WHERE member_key_hash = ? AND guild_key_hash = ? AND consent_group = ? ORDER BY event_id DESC LIMIT 1";

/** What latestGroupEvent returns: no hash, no id but the receipt id. */
export interface GroupEvent {
  readonly receiptId: string;
  readonly action: ForgetLogAction;
  readonly at: number;
}

/** The keys a group lookup takes: the two keyed hashes and a catalog key (never null: a full forget is not a group). */
export interface GroupKey {
  readonly guildKeyHash: Uint8Array;
  readonly memberKeyHash: Uint8Array;
  readonly consentGroup: string;
}

/**
 * H-07a (option B): the latest forget_log event for this guild hash, member hash and consent group, or null when there
 * is none. SELECT only (`.all()`, never `.run()` or `.batch()`); checks its inputs as appendForgetEvent does.
 */
export async function latestGroupEvent(db: D1Database, key: GroupKey): Promise<GroupEvent | null> {
  if (!(key.guildKeyHash instanceof Uint8Array) || key.guildKeyHash.byteLength !== 32) throw new TypeError("forget_log: guildKeyHash must be 32 bytes");
  if (!(key.memberKeyHash instanceof Uint8Array) || key.memberKeyHash.byteLength !== 32) throw new TypeError("forget_log: memberKeyHash must be 32 bytes");
  if (typeof key.consentGroup !== "string" || !consentGroupOk(key.consentGroup)) throw new TypeError("forget_log: consentGroup must be a catalog key");
  const r = await db.prepare(LATEST_GROUP_EVENT_SQL).bind(key.memberKeyHash, key.guildKeyHash, key.consentGroup).all<{ receipt_id: unknown; action: unknown; at: unknown }>();
  return eventRow(r.results[0]);
}

/** A looked-up row as a GroupEvent (receipt id, action, time only), or null; throws on any other shape. */
function eventRow(row: { receipt_id: unknown; action: unknown; at: unknown } | undefined): GroupEvent | null {
  if (!row) return null;
  const { receipt_id: receiptId, action, at } = row;
  if (typeof receiptId !== "string" || !RECEIPT_RE.test(receiptId) || !(FORGET_ACTIONS as readonly unknown[]).includes(action) || typeof at !== "number") throw new Error("forget_log: unexpected event row");
  return { receiptId, action: action as ForgetLogAction, at };
}

/**
 * H-07b: the latest full-member event (consent_group IS NULL) of one member of one guild: the newest row (highest
 * event_id) with these keyed hashes. SELECT only; binds exactly the two 32-byte hashes, never a raw id.
 */
export const LATEST_MEMBER_EVENT_SQL = "SELECT receipt_id, action, at FROM forget_event WHERE member_key_hash = ? AND guild_key_hash = ? AND consent_group IS NULL ORDER BY event_id DESC LIMIT 1";

/** The keys a full-member lookup takes: the two keyed hashes only. */
export interface MemberKey {
  readonly guildKeyHash: Uint8Array;
  readonly memberKeyHash: Uint8Array;
}

/**
 * H-07b (option B for the full-member forget): the latest full-member forget_log event for this guild hash and member
 * hash, or null when there is none. SELECT only (`.all()`); a group-off event of the same member is never returned.
 */
export async function latestMemberEvent(db: D1Database, key: MemberKey): Promise<GroupEvent | null> {
  if (!(key.guildKeyHash instanceof Uint8Array) || key.guildKeyHash.byteLength !== 32) throw new TypeError("forget_log: guildKeyHash must be 32 bytes");
  if (!(key.memberKeyHash instanceof Uint8Array) || key.memberKeyHash.byteLength !== 32) throw new TypeError("forget_log: memberKeyHash must be 32 bytes");
  const r = await db.prepare(LATEST_MEMBER_EVENT_SQL).bind(key.memberKeyHash, key.guildKeyHash).all<{ receipt_id: unknown; action: unknown; at: unknown }>();
  return eventRow(r.results[0]);
}

/** Append one forget event. The only write the hub makes to forget_log. */
export async function appendForgetEvent(db: D1Database, ev: ForgetEvent): Promise<AppendResult> {
  if (typeof ev.receiptId !== "string" || !RECEIPT_RE.test(ev.receiptId)) throw new TypeError("forget_log: receiptId must be 32 lowercase hex");
  if (!(ev.guildKeyHash instanceof Uint8Array) || ev.guildKeyHash.byteLength !== 32) throw new TypeError("forget_log: guildKeyHash must be 32 bytes");
  if (!(ev.memberKeyHash instanceof Uint8Array) || ev.memberKeyHash.byteLength !== 32) throw new TypeError("forget_log: memberKeyHash must be 32 bytes");
  if (!(FORGET_ACTIONS as readonly string[]).includes(ev.action)) throw new TypeError("forget_log: unknown action");
  if (!Number.isSafeInteger(ev.at) || ev.at < 0) throw new TypeError("forget_log: at must be epoch milliseconds");
  if (!consentGroupOk(ev.consentGroup)) throw new TypeError("forget_log: consentGroup must be null or a catalog key");
  const r = await db.prepare(APPEND_SQL).bind(ev.receiptId, ev.guildKeyHash, ev.memberKeyHash, ev.action, ev.at, ev.consentGroup ?? null).run();
  return { rowsRead: r.meta.rows_read ?? 0, rowsWritten: r.meta.rows_written ?? 0 };
}
