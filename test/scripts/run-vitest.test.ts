// scripts/run-vitest.mjs (hub-h-forget-flake): vitest runs under a hard wall-clock limit, and anything it leaves
// behind (an orphaned workerd) is swept when it exits. A hung run must fail fast and loudly; a failing run must
// still fail. Waits are generous so the file stays green on a loaded box.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { DEFAULT_LIMIT_S, MAX_LIMIT_S, parseArgs, runLimited, STALL_MIN_MS, STALL_TICK_MS, TIMEOUT_EXIT } from "../../scripts/run-vitest.mjs";
import { ROOT, runScript, tempDir } from "../helpers.ts";

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function waitFor(check: () => boolean): Promise<void> {
  for (let i = 0; i < 100 && !check(); i++) await sleep(100);
}
const quiet = (): void => {};
const HANG = "setInterval(() => {}, 1000)";
/** A command that records its pid in argv[1], then hangs. */
const HANG_WITH_PID = `require("node:fs").writeFileSync(process.argv[1], String(process.pid)); ${HANG}`;

describe("parseArgs", () => {
  it("defaults to DEFAULT_LIMIT_S and passes every other argument through in order", () => {
    expect(DEFAULT_LIMIT_S).toBe(1200);
    expect(parseArgs(["--config", "x.ts", "a.test.ts"], {})).toEqual({ limitS: DEFAULT_LIMIT_S, rest: ["--config", "x.ts", "a.test.ts"] });
  });
  it("takes the limit from --limit-s anywhere in the arguments, and HUB_TEST_LIMIT_S wins over it", () => {
    expect(parseArgs(["a.test.ts", "--limit-s", "30", "-t", "x"], {})).toEqual({ limitS: 30, rest: ["a.test.ts", "-t", "x"] });
    expect(parseArgs(["--limit-s=45"], {})).toEqual({ limitS: 45, rest: [] });
    expect(parseArgs(["--limit-s", "30", "--limit-s", "60"], {})).toEqual({ limitS: 60, rest: [] });
    expect(parseArgs([], { HUB_TEST_LIMIT_S: "90" }).limitS).toBe(90);
    expect(parseArgs(["--limit-s", "900", "a.test.ts"], { HUB_TEST_LIMIT_S: "3" })).toEqual({ limitS: 3, rest: ["a.test.ts"] });
    expect(parseArgs(["--limit-s", "30"], { HUB_TEST_LIMIT_S: "" }).limitS).toBe(30);
    expect(parseArgs([], { HUB_TEST_LIMIT_S: String(MAX_LIMIT_S) }).limitS).toBe(MAX_LIMIT_S);
  });
  it.each(["0", "-5", "1.5", "abc", " 30", "1e3", "0x10", "", "３０", String(MAX_LIMIT_S + 1), "99999999999999999999"])(
    "refuses the limit %j, from either source, instead of running without one",
    (bad) => {
      expect(() => parseArgs(["--limit-s", bad], {})).toThrow(/whole number of seconds/);
      if (bad !== "") expect(() => parseArgs([], { HUB_TEST_LIMIT_S: bad })).toThrow(/whole number of seconds/);
    },
  );
  it("refuses --limit-s with no value", () => {
    expect(() => parseArgs(["--limit-s"], {})).toThrow(/whole number of seconds/);
  });
  it("the CLI exits 2 with a clear message on a bad limit and starts nothing", () => {
    const r = runScript("run-vitest.mjs", ["--limit-s", "0"]);
    expect(r.code).toBe(2);
    expect(r.output).toMatch(/run-vitest: the limit must be a whole number of seconds/);
  });
});

describe("runLimited", () => {
  it("returns the command's own exit code and prints nothing of its own", async () => {
    const lines: string[] = [];
    const log = (l: string) => lines.push(l);
    expect(await runLimited({ command: process.execPath, args: ["-e", "process.exit(3)"], limitMs: 30_000, log })).toEqual({ code: 3, timedOut: false, strays: [] });
    expect(await runLimited({ command: process.execPath, args: ["-e", ""], limitMs: 30_000, log })).toEqual({ code: 0, timedOut: false, strays: [] });
    expect(lines).toEqual([]);
  });

  it("never turns a command killed by a signal into success", async () => {
    const r = await runLimited({ command: process.execPath, args: ["-e", "process.kill(process.pid, 'SIGKILL')"], limitMs: 30_000, log: quiet });
    expect(r.code).toBe(137);
  });

  it("kills a hung run at the limit and exits 124", async () => {
    const lines: string[] = [];
    const t0 = Date.now();
    const r = await runLimited({ command: process.execPath, args: ["-e", HANG], limitMs: 700, termGraceMs: 500, log: (l) => lines.push(l) });
    expect(r.code).toBe(TIMEOUT_EXIT);
    expect(r.timedOut).toBe(true);
    expect(Date.now() - t0).toBeLessThan(10_000);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/wall-clock limit of 0.7s passed/);
  });

  it("escalates to SIGKILL when the run ignores SIGTERM, and leaves it dead", async () => {
    const pidFile = join(tempDir(), "pid");
    const stubborn = `process.on("SIGTERM", () => {}); ${HANG_WITH_PID}`;
    const r = await runLimited({ command: process.execPath, args: ["-e", stubborn, pidFile], limitMs: 1500, termGraceMs: 500, log: quiet });
    expect(r.code).toBe(TIMEOUT_EXIT);
    expect(alive(Number(readFileSync(pidFile, "utf8")))).toBe(false);
  });

  it.each([0, 5])("sweeps a process left behind by a command that exits %i, names it, and keeps the exit code", async (exitCode) => {
    // The command starts a grandchild that outlives it, as an orphaned workerd does, and records its pid.
    const script = `
      const { spawn } = require("node:child_process");
      const g = spawn(process.execPath, ["-e", ${JSON.stringify(HANG)}], { stdio: "ignore" });
      require("node:fs").writeFileSync(process.argv[1], String(g.pid));
      process.exit(${exitCode});
    `;
    const pidFile = join(tempDir(), "pid");
    const lines: string[] = [];
    const r = await runLimited({ command: process.execPath, args: ["-e", script, pidFile], limitMs: 30_000, strayGraceMs: 300, log: (l) => lines.push(l) });
    const pid = Number(readFileSync(pidFile, "utf8"));
    expect(r.code).toBe(exitCode);
    expect(r.timedOut).toBe(false);
    expect(r.strays).toEqual([expect.stringMatching(new RegExp(`^pid ${pid} \\(.+\\)$`))]);
    expect(lines.join("\n")).toContain(`left behind by the test run: ${r.strays[0] ?? "?"}`);
    await waitFor(() => !alive(pid)); // a killed orphan can be an unreaped zombie for a moment
    expect(alive(pid)).toBe(false);
  });

  it.each([
    ["SIGTERM", 143],
    ["SIGINT", 130],
  ] as const)("forwards %s to the run, sweeps it and exits %i", async (sig, want) => {
    const dir = tempDir();
    const pidFile = join(dir, "pid");
    const mod = pathToFileURL(join(ROOT, "scripts/run-vitest.mjs")).href;
    const driver = `import { runLimited } from ${JSON.stringify(mod)};
      const r = await runLimited({ command: process.execPath, args: ["-e", ${JSON.stringify(HANG_WITH_PID)}, ${JSON.stringify(pidFile)}], limitMs: 60000 });
      process.exit(r.code);`;
    const wrapper = spawn(process.execPath, ["--input-type=module", "-e", driver], { stdio: "ignore" });
    const exited = new Promise<number | null>((res) => wrapper.once("exit", (code) => res(code)));
    await waitFor(() => existsSync(pidFile) && readFileSync(pidFile, "utf8") !== "");
    const pid = Number(readFileSync(pidFile, "utf8"));
    wrapper.kill(sig);
    expect(await exited).toBe(want);
    await waitFor(() => !alive(pid));
    expect(alive(pid)).toBe(false);
  });
});

// hub-test-suite-clocks-v1: the stall monitor only observes. Clocks, the CPU-pressure reader and the ticker are injected;
// every tick fires synchronously while the child still runs, so no case depends on real time or a real pause.
type Pressure = { cpuUs?: number; steal?: number };
type Opts = { pressure?: () => Pressure; now?: () => number; args?: string[]; limitMs?: number; stallLog?: false; throwIn?: "setInterval" | "unref" };
const EXIT3 = ["-e", "process.exit(3)"];
/** The next value on each call, then the last one again; adds its reads to `reads`. */
function seq<T>(xs: T[], reads = { n: 0 }): () => T {
  let i = 0;
  return () => (reads.n++, xs[Math.min(i++, xs.length - 1)] as T);
}
/** runLimited over `args` with wall readings [start, tick 1..n, end] and mono readings [start, tick 1..n]. */
async function monitored(wall: number[], mono: number[], o: Opts = {}) {
  const lines: string[] = [];
  const logged: string[] = [];
  const reads = { n: 0 };
  const boom = (where: Opts["throwIn"]): void => {
    if (o.throwIn === where) throw new EvalError("must not be printed");
  };
  const t = { ms: 0, unrefs: 0, cleared: [] as unknown[], handle: { unref: () => (t.unrefs++, boom("unref")) }, tick: undefined as (() => void) | undefined };
  const timers = { setInterval: (fn: () => void, ms: number) => (boom("setInterval"), (t.tick = fn), (t.ms = ms), t.handle), clearInterval: (h: unknown) => void t.cleared.push(h) };
  const run = runLimited({
    command: process.execPath,
    args: o.args ?? EXIT3,
    limitMs: o.limitMs ?? 30_000,
    termGraceMs: 500,
    log: (l) => logged.push(l),
    ...(o.stallLog === false ? {} : { stallLog: (l: string) => lines.push(l) }),
    now: o.now ?? seq(wall, reads),
    mono: seq(mono, reads),
    pressure: o.pressure ?? (() => ({})),
    timers,
  });
  for (let i = 1; i < mono.length; i++) t.tick?.();
  return { r: await run, lines, logged, t, reads: reads.n };
}
const QUIET = { wall: [0, 200, 400, 600, 800], mono: [0, 200, 400, 600] };
const ONE = { wall: [0, 200, 12_500, 12_700, 20_000], mono: [0, 200, 600, 800] };
const EXITED3 = { code: 3, timedOut: false, strays: [] };

describe("runLimited stall monitor", () => {
  it("exports the tick and the threshold as constants and ticks every STALL_TICK_MS", async () => {
    expect([STALL_TICK_MS, STALL_MIN_MS]).toEqual([200, 5000]);
    expect((await monitored(QUIET.wall, QUIET.mono)).t.ms).toBe(STALL_TICK_MS);
  });

  it("(a) ticks 200 ms apart raise no event and print nothing", async () => {
    const m = await monitored(QUIET.wall, QUIET.mono);
    expect(m.r).toEqual(EXITED3);
    expect([m.lines, m.logged]).toEqual([[], []]);
  });

  it("(b) a wall gap with a small monotonic gap is one event naming both gaps, then the summary", async () => {
    expect((await monitored(ONE.wall, ONE.mono)).lines).toEqual([
      "run-vitest: stall: wall +12.3s mono +0.4s",
      "run-vitest: stall summary: 1 event(s), 12.3s over a 20.0s run",
    ]);
  });

  it("(b) adds the CPU-pressure and steal deltas since the previous tick only when both readings have them", async () => {
    const both = [{ cpuUs: 0, steal: 0 }, { cpuUs: 100_000, steal: 7 }, { cpuUs: 2_100_000, steal: 57 }];
    expect((await monitored(ONE.wall, ONE.mono, { pressure: seq<Pressure>(both) })).lines[0]).toBe(
      "run-vitest: stall: wall +12.3s mono +0.4s cpu-pressure +2.0s steal +0.5s",
    );
    const noSteal = [{ cpuUs: 0, steal: 0 }, { cpuUs: 100_000, steal: 7 }, { cpuUs: 2_100_000 }];
    expect((await monitored(ONE.wall, ONE.mono, { pressure: seq<Pressure>(noSteal) })).lines[0]).toBe(
      "run-vitest: stall: wall +12.3s mono +0.4s cpu-pressure +2.0s",
    );
  });

  it("(c) a monotonic gap of exactly STALL_MIN_MS is one event", async () => {
    expect((await monitored([0, 200, 400, 900], [0, 200, 200 + STALL_MIN_MS])).lines).toEqual([
      "run-vitest: stall: wall +0.2s mono +5.0s",
      "run-vitest: stall summary: 1 event(s), 0.2s over a 0.9s run",
    ]);
  });

  it("(d) two separate gaps are two events and the summary counts 2", async () => {
    const m = await monitored([0, 6_000, 6_200, 15_200, 15_400, 16_000], [0, 300, 500, 800, 1_000]);
    expect(m.lines).toEqual([
      "run-vitest: stall: wall +6.0s mono +0.3s",
      "run-vitest: stall: wall +9.0s mono +0.3s",
      "run-vitest: stall summary: 2 event(s), 15.0s over a 16.0s run",
    ]);
  });

  it("(e) a gap just under STALL_MIN_MS on either clock raises none", async () => {
    const under = STALL_MIN_MS - 1;
    expect((await monitored([0, under, 2 * under, 2 * under], [0, under, 2 * under])).lines).toEqual([]);
  });

  it("(f) a throwing pressure reader or clock prints one diagnostic line (name only) and never fails the run", async () => {
    const pressure = () => {
      throw new RangeError("must not be printed");
    };
    const m = await monitored(ONE.wall, ONE.mono, { pressure });
    expect(m.r).toEqual(EXITED3);
    expect(m.lines).toEqual([
      "run-vitest: stall monitor: RangeError",
      "run-vitest: stall: wall +12.3s mono +0.4s",
      "run-vitest: stall summary: 1 event(s), 12.3s over a 20.0s run",
    ]);
    const now = () => {
      throw new TypeError("must not be printed");
    };
    const c = await monitored(ONE.wall, ONE.mono, { now });
    expect([c.r, c.lines]).toEqual([EXITED3, ["run-vitest: stall monitor: TypeError"]]);
  });

  it("(f) a throwing ticker or unref prints one diagnostic line and the run still ends through its finally", async () => {
    const s = await monitored(ONE.wall, ONE.mono, { throwIn: "setInterval" });
    expect([s.r, s.lines, s.logged, s.t.tick, s.t.cleared]).toEqual([EXITED3, ["run-vitest: stall monitor: EvalError"], [], undefined, []]);
    const u = await monitored(ONE.wall, ONE.mono, { throwIn: "unref" });
    expect([u.r, u.logged, u.t.unrefs, u.t.cleared]).toEqual([EXITED3, [], 1, [u.t.handle]]);
    expect(u.lines).toEqual([
      "run-vitest: stall monitor: EvalError",
      "run-vitest: stall: wall +12.3s mono +0.4s",
      "run-vitest: stall summary: 1 event(s), 12.3s over a 20.0s run",
    ]);
  });

  it("(g) the monitor's timer is unref'd and cleared once when the run ends", async () => {
    for (const { wall, mono } of [QUIET, ONE]) {
      const { t } = await monitored(wall, mono);
      expect([t.unrefs, t.cleared]).toEqual([1, [t.handle]]);
    }
  });

  it.each([
    ["exits 3", EXIT3, 30_000, EXITED3, 0],
    ["hangs past the limit", ["-e", HANG], 700, { code: TIMEOUT_EXIT, timedOut: true, strays: [] }, 1],
  ] as const)("(h) a run that %s returns the same result with events, without and with no stallLog", async (_, args, limitMs, want, limitLines) => {
    const o = { args: [...args], limitMs };
    const results = [await monitored(ONE.wall, ONE.mono, o), await monitored(QUIET.wall, QUIET.mono, o)];
    const off = await monitored(ONE.wall, ONE.mono, { ...o, stallLog: false });
    expect([off.t.tick, off.t.cleared, off.reads, off.lines]).toEqual([undefined, [], 0, []]);
    for (const m of [...results, off]) {
      expect(m.r).toEqual(want);
      expect(m.logged).toHaveLength(limitLines);
    }
  });
});
