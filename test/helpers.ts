import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { onTestFinished } from "vitest";

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** Runs scripts/<name> with node; returns the exit code and combined output. */
export function runScript(name: string, args: string[] = [], cwd = ROOT): { code: number | null; output: string } {
  const r = spawnSync(process.execPath, [join(ROOT, "scripts", name), ...args], { cwd, encoding: "utf8" });
  return { code: r.status, output: r.stdout + r.stderr };
}

/** A temp dir removed when the current test finishes. Call inside a test. */
export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "kg-hub-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Random [A-Za-z0-9] string, so planted fake secrets never exist as literals in the repo. */
export function randomAlnum(length: number, alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"): string {
  return Array.from(randomBytes(length), (b) => alphabet[b % alphabet.length]).join("");
}
