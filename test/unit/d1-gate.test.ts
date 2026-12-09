// hub-test-load-hardening-v1 (R1): the D1 gate on a fake D1 whose calls park on promises the test settles by hand.
import { expect, it } from "vitest";
import type { D1PreparedStatement, D1Value } from "../../src/db/d1.ts";
import { D1_GATE_WIDTH, gatedD1 } from "../helpers-d1-gate.ts";

type Stmt = D1PreparedStatement & { readonly sql: string; readonly binds: D1Value[] };
function fakeD1(width?: number) {
  const f = { calls: [] as { sql: string; binds: D1Value[]; stmts: Stmt[] | undefined; settle(ok: boolean, v: unknown): void }[], inFlight: 0, peak: 0 };
  const park = (sql: string, binds: D1Value[], stmts?: Stmt[]) => new Promise<never>((res, rej) => {
    f.peak = Math.max(f.peak, ++f.inFlight);
    f.calls.push({ sql, binds, stmts, settle: (ok, v) => (f.inFlight--, (ok ? res : rej)(v as never)) });
  });
  const stmt = (sql: string, binds: D1Value[]): Stmt => ({ sql, binds, bind: (...v) => stmt(sql, v), run: () => park(sql, binds), all: () => park(sql, binds) });
  return { f, g: gatedD1({ prepare: (sql) => stmt(sql, []), batch: (stmts) => park("batch", [], stmts as Stmt[]) }, width) };
}
const tick = async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); };

it("width 3, 10 simultaneous calls: no more than 3 in flight, started in arrival order, results unchanged", async () => {
  const [{ f, g }, results] = [fakeD1(3), Array.from({ length: 10 }, (_, i) => ({ i }))];
  const out = results.map((_, i) => g.prepare(`q${i}`)[i % 2 ? "all" : "run"]());
  for (let i = 0; i < 10; i++) {
    await tick();
    expect(f.peak, "no more than 3 in flight").toBeLessThanOrEqual(3);
    expect(f.calls.map((c) => c.sql)).toEqual(results.slice(0, Math.min(3 + i, 10)).map((_, j) => `q${j}`));
    f.calls[i]?.settle(true, results[i]);
  }
  for (const [i, p] of out.entries()) expect(await p).toBe(results[i]);
});

it("a rejecting call rejects with the identical error, is not retried and frees its slot; a batch through the gate is one call with the real statements in order, results unchanged", async () => {
  const [{ f, g }, err, rs] = [fakeD1(1), new Error("other side closed"), [{ results: [], success: true, meta: {} }]];
  const [a, batch] = [g.prepare("a").run(), g.batch([g.prepare("s1").bind(1, "x"), g.prepare("s2")]), g.prepare("after").all()];
  await tick();
  f.calls[0]?.settle(false, err);
  await expect(a).rejects.toBe(err);
  await tick();
  expect([f.calls.map((c) => c.sql), f.calls[1]?.stmts?.map((s) => [s.sql, s.binds])]).toEqual([["a", "batch"], [["s1", [1, "x"]], ["s2", []]]]);
  f.calls[1]?.settle(true, rs);
  expect(await batch).toBe(rs);
  await tick();
  expect([f.calls.map((c) => c.sql), f.peak]).toEqual([["a", "batch", "after"], 1]);
});

it("statements bound through the gate reach the real D1 with the same SQL and binds, in order; default width 16, one gate per D1 (another D1's call takes no slot here)", async () => {
  const [{ f, g }, other, bytes] = [fakeD1(), fakeD1(), new Uint8Array([0, 255])];
  void [other.g.prepare("busy").run(), g.prepare("A ?1 ?2 ?3").bind("x", 2, null).run(), g.prepare("B ?1").bind(bytes).all(), ...Array.from({ length: 20 }, () => g.prepare("C").run())];
  await tick();
  expect([D1_GATE_WIDTH, f.calls.length, f.calls.slice(0, 3).map((c) => [c.sql, c.binds])]).toEqual([16, 16, [["A ?1 ?2 ?3", ["x", 2, null]], ["B ?1", [bytes]], ["C", []]]]);
  expect(f.calls[1]?.binds[0]).toBe(bytes);
});
