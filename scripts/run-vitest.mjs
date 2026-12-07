#!/usr/bin/env node
// Runs `vitest run` under a hard wall-clock limit and sweeps what it leaves behind (hub-h-forget-flake). Vitest
// has no global wall-clock option and a killed worker leaves its workerd running, so a loaded box could sit for
// most of an hour after the summary. Vitest gets its own process group (miniflare starts workerd inside it):
//   * past the limit the group gets SIGTERM, then SIGKILL, and this exits 124, so a hang fails loudly;
//   * when vitest exits, anything alive in its group is killed and named; the exit code stays vitest's own;
//   * SIGINT/SIGTERM are forwarded (the group is not in the terminal's foreground group); exit 130/143.
//   node scripts/run-vitest.mjs [--limit-s N] [vitest run arguments...]
// Limit: HUB_TEST_LIMIT_S, else --limit-s (the package.json scripts' default), else DEFAULT_LIMIT_S. POSIX only.
import { spawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { constants } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_LIMIT_S = 1200;
/** One day; also far below setTimeout's 2^31-1 ms overflow, which would fire at once. */
export const MAX_LIMIT_S = 86400;
export const STRAY_GRACE_MS = 3000;
export const TERM_GRACE_MS = 5000;
export const TIMEOUT_EXIT = 124;

/** @param {string | undefined} raw @param {string} source */
function parseLimit(raw, source) {
  if (raw !== undefined && /^[1-9][0-9]*$/.test(raw) && Number(raw) <= MAX_LIMIT_S) return Number(raw);
  throw new Error(`run-vitest: the limit must be a whole number of seconds from 1 to ${MAX_LIMIT_S}, got ${JSON.stringify(raw ?? null)} from ${source}`);
}

/**
 * Every `--limit-s N` / `--limit-s=N` is consumed (the last counts); everything else is for vitest.
 * @param {string[]} argv @param {Record<string, string | undefined>} env @returns {{ limitS: number, rest: string[] }}
 */
export function parseArgs(argv, env) {
  const rest = [];
  let limitS = DEFAULT_LIMIT_S;
  for (let i = 0; i < argv.length; i++) {
    const a = /** @type {string} */ (argv[i]);
    if (a === "--limit-s") limitS = parseLimit(argv[++i], "--limit-s");
    else if (a.startsWith("--limit-s=")) limitS = parseLimit(a.slice(10), "--limit-s");
    else rest.push(a);
  }
  const fromEnv = env["HUB_TEST_LIMIT_S"];
  if (fromEnv !== undefined && fromEnv !== "") limitS = parseLimit(fromEnv, "HUB_TEST_LIMIT_S");
  return { limitS, rest };
}

/** Live (non-zombie) members of a group as "pid N (comm)"; without /proc, whether the group exists. @param {number} pgid */
function liveMembers(pgid) {
  let pids;
  try {
    pids = readdirSync("/proc").filter((d) => /^[0-9]+$/.test(d));
  } catch {
    return signalGroup(pgid, 0) ? [`process group ${pgid}`] : [];
  }
  const found = [];
  for (const pid of pids) {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const [state, , pgrp] = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(pgrp) === pgid && state !== "Z") found.push(`pid ${pid} (${stat.slice(stat.indexOf("(") + 1, stat.lastIndexOf(")"))})`);
    } catch {
      // the process ended while we looked
    }
  }
  return found;
}

/** @param {number} pgid @param {NodeJS.Signals | 0} sig @returns {boolean} whether the group was there */
function signalGroup(pgid, sig) {
  try {
    process.kill(-pgid, sig);
    return true;
  } catch {
    return false;
  }
}

/** @param {number} pgid @param {number} ms @returns {Promise<string[]>} who is still alive after up to ms */
async function waitEmpty(pgid, ms) {
  const deadline = Date.now() + ms;
  let left = liveMembers(pgid);
  for (; left.length && Date.now() < deadline; left = liveMembers(pgid)) await new Promise((r) => setTimeout(r, 100));
  return left;
}

/**
 * Run a command in its own process group under a wall-clock limit, then sweep the group.
 * @param {{ command: string, args: string[], limitMs: number, strayGraceMs?: number, termGraceMs?: number, log?: (line: string) => void }} o
 * @returns {Promise<{ code: number, timedOut: boolean, strays: string[] }>}
 */
export async function runLimited(o) {
  const log = o.log ?? ((line) => process.stderr.write(`${line}\n`));
  const termGraceMs = o.termGraceMs ?? TERM_GRACE_MS;
  const child = spawn(o.command, o.args, { stdio: "inherit", detached: true });
  const pgid = child.pid;
  if (pgid === undefined) throw new Error(`run-vitest: could not start ${o.command}`);
  /** @type {Promise<{ code: number | null, signal: NodeJS.Signals | null }>} */
  const exited = new Promise((resolve) => {
    child.once("error", () => resolve({ code: 127, signal: null }));
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  let timedOut = false;
  /** @type {NodeJS.Signals | null} */
  let forwarded = null;
  /** @type {NodeJS.Timeout | undefined} */
  let killTimer;
  /** @param {NodeJS.Signals} sig */
  const stop = (sig) => {
    signalGroup(pgid, sig);
    killTimer ??= setTimeout(() => signalGroup(pgid, "SIGKILL"), termGraceMs);
  };
  const limitTimer = setTimeout(() => {
    timedOut = true;
    log(`run-vitest: the wall-clock limit of ${o.limitMs / 1000}s passed; killing the test run`);
    stop("SIGTERM");
  }, o.limitMs);
  /** @param {NodeJS.Signals} sig */
  const forward = (sig) => stop((forwarded = sig));
  process.on("SIGINT", forward);
  process.on("SIGTERM", forward);
  try {
    const { code, signal } = await exited;
    clearTimeout(limitTimer);
    const strays = await waitEmpty(pgid, o.strayGraceMs ?? STRAY_GRACE_MS);
    if (strays.length) {
      log(`run-vitest: killing ${strays.length} process(es) left behind by the test run: ${strays.join(", ")}`);
      signalGroup(pgid, "SIGKILL");
      const stuck = await waitEmpty(pgid, termGraceMs);
      if (stuck.length) log(`run-vitest: still alive after SIGKILL: ${stuck.join(", ")}`);
    }
    const sigExit = (/** @type {NodeJS.Signals} */ s) => 128 + constants.signals[s];
    const exitCode = timedOut ? TIMEOUT_EXIT : forwarded ? sigExit(forwarded) : (code ?? (signal ? sigExit(signal) : 1));
    return { code: exitCode, timedOut, strays };
  } finally {
    clearTimeout(limitTimer);
    clearTimeout(killTimer);
    process.off("SIGINT", forward);
    process.off("SIGTERM", forward);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const { limitS, rest } = parseArgs(process.argv.slice(2), process.env);
    const vitestBin = join(dirname(createRequire(import.meta.url).resolve("vitest/package.json")), "vitest.mjs");
    const { code } = await runLimited({ command: process.execPath, args: [vitestBin, "run", ...rest], limitMs: limitS * 1000 });
    process.exitCode = code;
  } catch (e) {
    process.stderr.write(`${e instanceof Error ? e.message : "run-vitest: unexpected error"}\n`);
    process.exitCode = 2;
  }
}
