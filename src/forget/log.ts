// forget_log writer (H-03 append-only writer and types; H-07 uses it). The forget_log D1 is separate and
// never Time-Travel-restored (RULINGS #5). This module exposes append only: the database refuses UPDATE and
// DELETE (migrations/forget-log triggers), and there is no trim. Events hold hashed keys, an action, a time
// and a receipt id: no member bodies, no hub ids, no Discord IDs. Errors never echo a value.
import { FORGET_ACTIONS } from "../db/columns.ts";
import type { D1Database } from "../db/d1.ts";

export type ForgetLogAction = (typeof FORGET_ACTIONS)[number];

export interface ForgetEvent {
  /** Receipt id given to the member (32 lowercase hex). */
  readonly receiptId: string;
  /** 32-byte keyed hash of the guild id (H-04 supplies the key). */
  readonly guildKeyHash: Uint8Array;
  /** 32-byte keyed hash of the member id. */
  readonly memberKeyHash: Uint8Array;
  readonly action: ForgetLogAction;
  /** Epoch milliseconds, from the injected clock. */
  readonly at: number;
}

export interface AppendResult {
  readonly rowsRead: number;
  readonly rowsWritten: number;
}

export const APPEND_SQL = "INSERT INTO forget_event (receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (?, ?, ?, ?, ?)";

const RECEIPT_RE = /^[0-9a-f]{32}$/;

/** Append one forget event. The only write the hub makes to forget_log. */
export async function appendForgetEvent(db: D1Database, ev: ForgetEvent): Promise<AppendResult> {
  if (typeof ev.receiptId !== "string" || !RECEIPT_RE.test(ev.receiptId)) throw new TypeError("forget_log: receiptId must be 32 lowercase hex");
  if (!(ev.guildKeyHash instanceof Uint8Array) || ev.guildKeyHash.byteLength !== 32) throw new TypeError("forget_log: guildKeyHash must be 32 bytes");
  if (!(ev.memberKeyHash instanceof Uint8Array) || ev.memberKeyHash.byteLength !== 32) throw new TypeError("forget_log: memberKeyHash must be 32 bytes");
  if (!(FORGET_ACTIONS as readonly string[]).includes(ev.action)) throw new TypeError("forget_log: unknown action");
  if (!Number.isSafeInteger(ev.at) || ev.at < 0) throw new TypeError("forget_log: at must be epoch milliseconds");
  const r = await db.prepare(APPEND_SQL).bind(ev.receiptId, ev.guildKeyHash, ev.memberKeyHash, ev.action, ev.at).run();
  return { rowsRead: r.meta.rows_read ?? 0, rowsWritten: r.meta.rows_written ?? 0 };
}
