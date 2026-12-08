#!/usr/bin/env node
// tokens.css digest check (H-01 addon, Amendment 1 #14). web/TOKENS.sha256 holds exactly one line,
// "<64 lowercase hex>  web/tokens.css" (sha256sum format), the sha256 of web/tokens.css.
// Fails if the digest file is missing or malformed, or the copy does not match it.
// Re-vendoring the front-door design tokens (runeops/kitguide design/dist-tokens/tokens.css @ 7d47f4d) updates both files together.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const TOKENS_PATH = "web/tokens.css";
export const DIGEST_PATH = "web/TOKENS.sha256";
const DIGEST_LINE = /^([0-9a-f]{64}) {2}web\/tokens\.css\n?$/;

/**
 * Pure: parse the digest file. Returns the hex digest, or null when malformed.
 * @param {string} text
 * @returns {string | null}
 */
export function parseDigest(text) {
  return DIGEST_LINE.exec(text)?.[1] ?? null;
}

/**
 * Pure: check the tokens.css bytes against the digest file text. Returns findings; empty means pass.
 * @param {Uint8Array} css
 * @param {string} digestText
 * @returns {string[]}
 */
export function checkTokens(css, digestText) {
  const expected = parseDigest(digestText);
  if (!expected) return [`${DIGEST_PATH}: malformed (want one line "<64 lowercase hex>  ${TOKENS_PATH}")`];
  const actual = createHash("sha256").update(css).digest("hex");
  if (actual !== expected) return [`${TOKENS_PATH}: sha256 differs from ${DIGEST_PATH} (edited without updating the digest)`];
  return [];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = process.argv[2] ?? ".";
  try {
    const findings = checkTokens(
      readFileSync(join(root, TOKENS_PATH)),
      readFileSync(join(root, DIGEST_PATH), "utf8"),
    );
    for (const f of findings) console.error(`check-tokens: ${f}`);
    if (findings.length) process.exit(1);
    console.log(`check-tokens: ${TOKENS_PATH} matches ${DIGEST_PATH}`);
  } catch (e) {
    console.error(`check-tokens: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
