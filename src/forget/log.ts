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
// H-07b: the full-member forget (POST /v1/me/forget, POST /v1/admin/members/remove) uses consentGroup null and the
// same strict write-ahead order: `requested` before its members batch, `completed` only after it commits
// (src/routes/forget.ts). latestGroupEvent's `consent_group = ?` can never match NULL, so latestMemberEvent is its
// full-member twin: `consent_group IS NULL`, binding only the two 32-byte keyed hashes. Still SELECT only.
// H-07c: memberEventsPage is replay's read (src/forget/replay.ts): every event of up to MEMBER_EVENTS_MAX_MEMBERS members
// of one guild, by their keyed hashes, in event order, a page at a time. SELECT only; it binds the guild hash, the
// member hashes, an event-id cursor and a limit, and returns event ids, hashes, the consent group, action and time.
// forget_log holds keyed hashes, which cannot be inverted: replay starts from the members present in the member D1,
// hashes their ids and asks for their events. There is still no UPDATE, DELETE or trim, and replay's only write is the
// one `completed` that heals an orphan cycle (appendForgetEvent).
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

/** H-07c: at most this many member hashes per memberEventsPage read (binds stay well under D1's 100 per statement). */
export const MEMBER_EVENTS_MAX_MEMBERS = 50;
/** H-07c: at most this many events per memberEventsPage read; replay reads the next page after the last event id. */
export const MEMBER_EVENTS_PAGE = 500;

/** Pure: replay's read for `n` member hashes (1..MEMBER_EVENTS_MAX_MEMBERS). Binds: guild hash, n member hashes, cursor, limit. */
export function memberEventsSql(n: number): string {
  if (!Number.isSafeInteger(n) || n < 1 || n > MEMBER_EVENTS_MAX_MEMBERS) throw new TypeError("forget_log: 1 to MEMBER_EVENTS_MAX_MEMBERS member hashes");
  return `SELECT event_id, member_key_hash, consent_group, action, at FROM forget_event WHERE guild_key_hash = ? AND member_key_hash IN (${Array.from({ length: n }, () => "?").join(", ")}) AND event_id > ? ORDER BY event_id LIMIT ?`;
}

/** One event as replay reads it: no receipt id, no raw id. */
export interface MemberEvent {
  readonly eventId: number;
  readonly memberKeyHash: Uint8Array;
  /** null: a full-member forget; a catalog key: that group turned off. */
  readonly consentGroup: string | null;
  readonly action: ForgetLogAction;
  readonly at: number;
}

/**
 * H-07c: one page of the forget_log events of these members of this guild (keyed hashes), oldest first, after event id
 * `after` (0: from the first), at most `limit` (1..MEMBER_EVENTS_PAGE). SELECT only (`.all()`).
 */
export async function memberEventsPage(db: D1Database, guildKeyHash: Uint8Array, memberKeyHashes: readonly Uint8Array[], after: number, limit: number = MEMBER_EVENTS_PAGE): Promise<MemberEvent[]> {
  if (!(guildKeyHash instanceof Uint8Array) || guildKeyHash.byteLength !== 32) throw new TypeError("forget_log: guildKeyHash must be 32 bytes");
  if (memberKeyHashes.some((h) => !(h instanceof Uint8Array) || h.byteLength !== 32)) throw new TypeError("forget_log: every memberKeyHash must be 32 bytes");
  if (!Number.isSafeInteger(after) || after < 0) throw new TypeError("forget_log: the cursor must be an event id");
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MEMBER_EVENTS_PAGE) throw new TypeError("forget_log: limit must be 1..MEMBER_EVENTS_PAGE");
  const r = await db.prepare(memberEventsSql(memberKeyHashes.length)).bind(guildKeyHash, ...memberKeyHashes, after, limit).all<Record<string, unknown>>();
  return r.results.map((row) => {
    const { event_id: eventId, member_key_hash: raw, consent_group: group, action, at } = row;
    const memberKeyHash = Array.isArray(raw) ? Uint8Array.from(raw as number[]) : raw instanceof ArrayBuffer ? new Uint8Array(raw) : raw;
    const ok = Number.isSafeInteger(eventId) && memberKeyHash instanceof Uint8Array && memberKeyHash.byteLength === 32 && (group === null || (typeof group === "string" && consentGroupOk(group))) && (FORGET_ACTIONS as readonly unknown[]).includes(action) && Number.isSafeInteger(at);
    if (!ok) throw new Error("forget_log: unexpected event row");
    return { eventId: eventId as number, memberKeyHash: memberKeyHash as Uint8Array, consentGroup: group as string | null, action: action as ForgetLogAction, at: at as number };
  });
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
