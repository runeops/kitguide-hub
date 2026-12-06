#!/usr/bin/env node
// Secret scan (H-01). Scans git-tracked files, or every file under a given dir.
// Reports file:line and rule name only; never prints the matched value. Exits 1 on any finding or error.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

/** @type {Array<[string, RegExp]>} */
export const RULES = [
  ["private-key", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----/],
  ["github-token", /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/],
  ["aws-access-key", /\b(AKIA|ASIA)[A-Z0-9]{16}\b/],
  ["discord-bot-token", /\b[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}/],
  ["slack-token", /\bxox[abposr]-[A-Za-z0-9-]{10,}/],
  ["cloudflare-api-token", /\b(CLOUDFLARE|CF)_[A-Z_]*(TOKEN|KEY)["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}/i],
  ["generic-secret", /(secret|token|password|passwd|api[_-]?key)[A-Za-z0-9_-]*["']?\s*[:=]\s*["'][^"'\s]{16,}["']/i],
];

/**
 * Pure: scan one file's text. Findings carry no matched value.
 * @param {string} text
 * @param {string} file
 * @returns {Array<{file: string, line: number, rule: string}>}
 */
export function scanText(text, file) {
  const findings = [];
  for (const [i, line] of text.split("\n").entries()) {
    for (const [rule, re] of RULES) {
      if (re.test(line)) findings.push({ file, line: i + 1, rule });
    }
  }
  return findings;
}

/** @param {string} dir @returns {string[]} paths relative to dir */
function walk(dir) {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => relative(dir, join(e.parentPath, e.name)))
    .filter((p) => !p.split(/[\\/]/).some((part) => part === ".git" || part === "node_modules"));
}

/** @param {string} root @param {string[]} files */
export function scanFiles(root, files) {
  return files.flatMap((f) => {
    const buf = readFileSync(join(root, f));
    return buf.includes(0) ? [] : scanText(buf.toString("utf8"), f);
  });
}

function main() {
  const dir = process.argv[2];
  const root = dir ?? process.cwd();
  const files = dir
    ? walk(dir)
    : execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
  const findings = scanFiles(root, files);
  for (const f of findings) console.error(`${f.file}:${f.line}: ${f.rule}`);
  if (findings.length) {
    console.error(`secret-scan: ${findings.length} finding(s); values not shown`);
    process.exit(1);
  }
  console.log(`secret-scan: ${files.length} files clean`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (e) {
    console.error(`secret-scan: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
