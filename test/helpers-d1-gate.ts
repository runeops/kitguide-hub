// hub-test-load-hardening-v1 (R1): under CPU load, 130+ calls in flight into a test hub's local miniflare D1 drop sockets
// (`fetch failed`; the hub fails closed, 500). At most `width` calls (run, all or batch) are in flight, the rest wait in
// arrival order. No retry, no timeout: results, errors, statements, binds and batches pass through. One queue per D1.
import type { D1Database, D1PreparedStatement } from "../src/db/d1.ts";

export const D1_GATE_WIDTH = 16; // a named constant, never read from the environment

export function gatedD1(db: D1Database, width = D1_GATE_WIDTH): D1Database {
  const waiting: (() => void)[] = [];
  let active = 0;
  const gate = async <R>(call: () => Promise<R>): Promise<R> => {
    if (active < width) active++;
    else await new Promise<void>((start) => waiting.push(start)); // a freed slot is handed over, never re-counted
    // Same value or error object out; a sync throw rejects too; the slot passes to the next waiter or is freed.
    return new Promise<R>((resolve) => resolve(call())).finally(() => (waiting.length > 0 ? waiting.shift()?.() : active--));
  };
  const real = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
  const wrap = (stmt: D1PreparedStatement): D1PreparedStatement => {
    const w: D1PreparedStatement = { bind: (...v) => wrap(stmt.bind(...v)), run: () => gate(() => stmt.run()), all: () => gate(() => stmt.all()) };
    return (real.set(w, stmt), w);
  };
  return { prepare: (sql) => wrap(db.prepare(sql)), batch: (stmts) => gate(() => db.batch(stmts.map((s) => real.get(s) ?? s))) };
}
