#!/usr/bin/env node
// guildhub v1 tree digests (H-02). formats/guildhub/v1/DIGESTS.txt holds one sha256sum-format line,
// "<64 lowercase hex>  <path relative to formats/guildhub/v1>", for every file in the tree except itself,
// sorted by path. Any added, removed or changed file without a DIGESTS.txt update fails the check.
//   node scripts/fixtures-digest.mjs [root]          rewrite DIGESTS.txt
//   node scripts/fixtures-digest.mjs --check [root]  exit 1 on any difference
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const TREE = "formats/guildhub/v1";
export const DIGESTS = "DIGESTS.txt";
const LINE = /^([0-9a-f]{64}) {2}([A-Za-z0-9._/-]{1,200})$/;

/**
 * Lists every entry under the tree (relative, "/"-separated, sorted), failing on anything not a regular file
 * or directory (a symlink could point outside the tree).
 * @param {string} dir
 * @returns {string[]}
 */
export function listTree(dir) {
  const files = [];
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const rel = relative(dir, join(e.parentPath, e.name)).split(sep).join("/");
    if (e.isDirectory()) continue;
    if (!e.isFile()) throw new Error(`${TREE}/${rel}: not a regular file`);
    if (rel !== DIGESTS) files.push(rel);
  }
  return files.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Pure: DIGESTS.txt text for the given files.
 * @param {Array<[string, Uint8Array]>} entries [path, bytes], any order
 */
export function renderDigests(entries) {
  /** @type {Array<[string, string]>} */
  const rows = entries.map(([p, bytes]) => [p, createHash("sha256").update(bytes).digest("hex")]);
  return rows
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([p, h]) => `${h}  ${p}\n`)
    .join("");
}

/**
 * Pure: compare DIGESTS.txt text with the files present. Returns findings; empty means pass.
 * @param {string} digestText
 * @param {Array<[string, Uint8Array]>} entries
 * @returns {string[]}
 */
export function checkDigests(digestText, entries) {
  const findings = [];
  /** @type {Map<string, string>} */
  const listed = new Map();
  const lines = digestText.split("\n");
  if (lines.pop() !== "") findings.push(`${DIGESTS}: must end with a newline`);
  let prev = "";
  for (const [i, line] of lines.entries()) {
    const m = LINE.exec(line);
    if (!m) { findings.push(`${DIGESTS}:${i + 1}: malformed (want "<64 lowercase hex>  <path>")`); continue; }
    const hex = /** @type {string} */ (m[1]);
    const p = /** @type {string} */ (m[2]);
    if (listed.has(p)) findings.push(`${DIGESTS}:${i + 1}: duplicate path ${p}`);
    if (p <= prev) findings.push(`${DIGESTS}:${i + 1}: not in sorted path order`);
    prev = p;
    listed.set(p, hex);
  }
  const present = new Map(entries.map(([p, bytes]) => [p, createHash("sha256").update(bytes).digest("hex")]));
  for (const [p, hex] of present) {
    if (!listed.has(p)) findings.push(`${p}: added without a ${DIGESTS} line`);
    else if (listed.get(p) !== hex) findings.push(`${p}: changed (sha256 differs from ${DIGESTS})`);
  }
  for (const p of listed.keys()) if (!present.has(p)) findings.push(`${p}: listed in ${DIGESTS} but missing`);
  if (!findings.length && digestText !== renderDigests(entries)) findings.push(`${DIGESTS}: not in canonical form; run npm run gen-digests`);
  return findings;
}

/** @param {string} root @returns {Array<[string, Uint8Array]>} */
function readTree(root) {
  const dir = join(root, TREE);
  return listTree(dir).map((p) => [p, readFileSync(join(dir, p))]);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const check = args.includes("--check");
  const root = args.find((a) => a !== "--check") ?? ".";
  const name = check ? "check-digests" : "gen-digests";
  try {
    const entries = readTree(root);
    const target = join(root, TREE, DIGESTS);
    if (check) {
      let text = null;
      try { text = readFileSync(target, "utf8"); } catch { /* missing */ }
      const findings = text === null ? [`${TREE}/${DIGESTS}: missing`] : checkDigests(text, entries);
      for (const f of findings) console.error(`${name}: ${f}`);
      if (findings.length) process.exit(1);
      console.log(`${name}: ${entries.length} files match ${TREE}/${DIGESTS}`);
    } else {
      writeFileSync(target, renderDigests(entries));
      console.log(`${name}: wrote ${TREE}/${DIGESTS} (${entries.length} files)`);
    }
  } catch (e) {
    console.error(`${name}: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
