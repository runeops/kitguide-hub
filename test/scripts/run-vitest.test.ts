// scripts/run-vitest.mjs (hub-h-forget-flake): vitest runs under a hard wall-clock limit, and anything it leaves
// behind (an orphaned workerd) is swept when it exits. A hung run must fail fast and loudly; a failing run must
// still fail. Waits are generous so the file stays green on a loaded box.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { DEFAULT_LIMIT_S, MAX_LIMIT_S, parseArgs, runLimited, TIMEOUT_EXIT } from "../../scripts/run-vitest.mjs";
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
