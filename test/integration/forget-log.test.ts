// forget_log is insert-only (H-03 packet decision 7): the database refuses UPDATE, DELETE, REPLACE and
// upsert, and src/forget/log.ts exposes append only. There is no trim of forget_log.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as log from "../../src/forget/log.ts";
import { bytes, localD1s, newId, sqlError, type LocalD1s } from "../helpers-d1.ts";

let d1: LocalD1s;
const receiptId = newId();
const ev = () => ({ receiptId, guildKeyHash: bytes(32), memberKeyHash: bytes(32), action: "requested" as const, at: 1_800_000_000_000 });
const snapshot = async () => (await d1.forgetLog.prepare("SELECT event_id, receipt_id, action, at FROM forget_event ORDER BY event_id").all()).results;

beforeAll(async () => {
  d1 = await localD1s();
  await log.appendForgetEvent(d1.forgetLog, ev());
  await log.appendForgetEvent(d1.forgetLog, { ...ev(), action: "completed", at: 1_800_000_000_500 });
});
afterAll(() => d1?.dispose());

describe("forget_log", () => {
  it("appends events", async () => {
    expect((await snapshot()).map((r) => r.action)).toEqual(["requested", "completed"]);
  });

  it.each([
    ["UPDATE", "UPDATE forget_event SET action = 'verified'"],
    ["UPDATE one row", "UPDATE forget_event SET at = 0 WHERE event_id = 1"],
    ["DELETE", "DELETE FROM forget_event"],
    ["DELETE one row", "DELETE FROM forget_event WHERE event_id = 1"],
    ["INSERT OR REPLACE over an event", "INSERT OR REPLACE INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0)"],
    ["REPLACE over an event", "REPLACE INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0)"],
    ["upsert over an event", "INSERT INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0) ON CONFLICT (event_id) DO UPDATE SET at = 0"],
  ])("refuses %s and leaves the log unchanged", async (_name, sql) => {
    const before = await snapshot();
    const binds = sql.includes("?") ? [receiptId, bytes(32), bytes(32)] : [];
    expect(await sqlError(d1.forgetLog, sql, ...binds)).toMatch(/forget_log is append-only/);
    expect(await snapshot()).toEqual(before);
  });

  it("log.ts exposes append only", () => {
    const fns = Object.entries(log).filter(([, v]) => typeof v === "function").map(([k]) => k);
    expect(fns).toEqual(["appendForgetEvent"]);
    expect(log.APPEND_SQL).toMatch(/^INSERT INTO forget_event \(/);
    expect(log.APPEND_SQL).not.toMatch(/\b(UPDATE|DELETE|REPLACE|OR)\b/);
  });

  it("refuses malformed events before touching the database", async () => {
    const bad = [
      { ...ev(), receiptId: "123456789012345678" },
      { ...ev(), memberKeyHash: bytes(31) },
      { ...ev(), guildKeyHash: "a".repeat(32) as unknown as Uint8Array },
      { ...ev(), action: "deleted" as never },
      { ...ev(), at: -1 },
    ];
    for (const e of bad) await expect(log.appendForgetEvent(d1.forgetLog, e)).rejects.toThrow(TypeError);
    expect(await snapshot()).toHaveLength(2);
  });
});
