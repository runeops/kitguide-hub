// forget_log writer (H-03 append-only writer and types; H-07 uses it). The forget_log D1 is separate and
// never Time-Travel-restored (RULINGS #5). This module exposes append only: the database refuses UPDATE and
// DELETE (migrations/forget-log triggers), and there is no trim. Events hold hashed keys, an action, a time
// and a receipt id: no member bodies, no hub ids, no Discord IDs. Errors never echo a value.
//
// H-07a (forget_log migration 0002; Kitguide Lead Q1): an event may name one consent group. consentGroup null (or
// left out) is a full-member forget; a catalog key means only that group was turned off (POST /v1/consent/revoke).
// The catalog key is the only plain value besides the hashed keys; it is checked here (CATALOG_KEY_RE, and never
// exactly 32 lowercase hex, so a hub id cannot pass as a one-segment key) and by 0002's column CHECK. 0002 is
// additive: no earlier row is rewritten, and the append-only triggers still hold.
// The two D1s share no transaction: signedBatch runs on the members D1 only, so a route appends here as a second
// write, only after its members batch has committed.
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
