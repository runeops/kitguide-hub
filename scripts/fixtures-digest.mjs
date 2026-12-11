#!/usr/bin/env node
// Published formats tree digests (H-02; H-08-docs adds the second tree). Each tree in TREES
// (formats/guildhub/v1, formats/guildhub-config/v1 and formats/guildhub-verify/v1) has its own DIGESTS.txt holding one sha256sum-format line,
// "<64 lowercase hex>  <path relative to that tree>", for every file in the tree except itself, sorted by path.
// Any added, removed or changed file in any tree without its DIGESTS.txt update fails the check.
//   node scripts/fixtures-digest.mjs [root]          rewrite every tree's DIGESTS.txt
//   node scripts/fixtures-digest.mjs --check [root]  exit 1 on any difference in any tree
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/** The guildhub-share tree (kept as the default tree for existing callers). */
export const TREE = "formats/guildhub/v1";
/** The signed narrowing-config tree (guildhub-config v1, H-08-docs). */
export const CONFIG_TREE = "formats/guildhub-config/v1";
/** The character-verify tree (guildhub-verify v1, hub-v-format-verify). */
export const VERIFY_TREE = "formats/guildhub-verify/v1";
/** Every published formats tree, in the order the CLI checks and writes them. */
export const TREES = Object.freeze([TREE, CONFIG_TREE, VERIFY_TREE]);
export const DIGESTS = "DIGESTS.txt";
const LINE = /^([0-9a-f]{64}) {2}([A-Za-z0-9._/-]{1,200})$/;

/**
 * Lists every entry under the tree (relative, "/"-separated, sorted), failing on anything not a regular file
 * or directory (a symlink could point outside the tree).
 * @param {string} dir
 * @param {string} [label] the tree name used in errors (default TREE)
 * @returns {string[]}
 */
export function listTree(dir, label = TREE) {
  const files = [];
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const rel = relative(dir, join(e.parentPath, e.name)).split(sep).join("/");
    if (e.isDirectory()) continue;
    if (!e.isFile()) throw new Error(`${label}/${rel}: not a regular file`);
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

/** @param {string} root @param {string} tree @returns {Array<[string, Uint8Array]>} */
function readTree(root, tree) {
  const dir = join(root, tree);
  return listTree(dir, tree).map((p) => [p, readFileSync(join(dir, p))]);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const check = args.includes("--check");
  const root = args.find((a) => a !== "--check") ?? ".";
  const name = check ? "check-digests" : "gen-digests";
  // Every tree is checked (or written) even after another fails, so one stale tree never hides another.
  let failed = false;
  for (const tree of TREES) {
    try {
      const entries = readTree(root, tree);
      const target = join(root, tree, DIGESTS);
      if (check) {
        let text = null;
        try { text = readFileSync(target, "utf8"); } catch { /* missing */ }
        const findings = text === null ? [`${DIGESTS}: missing`] : checkDigests(text, entries);
        for (const f of findings) console.error(`${name}: ${tree}: ${f}`);
        if (findings.length) failed = true;
        else console.log(`${name}: ${entries.length} files match ${tree}/${DIGESTS}`);
      } else {
        writeFileSync(target, renderDigests(entries));
        console.log(`${name}: wrote ${tree}/${DIGESTS} (${entries.length} files)`);
      }
    } catch (e) {
      console.error(`${name}: ${tree}: error: ${e instanceof Error ? e.message : "unknown"}`);
      failed = true;
    }
  }
  if (failed) process.exit(1);
}
