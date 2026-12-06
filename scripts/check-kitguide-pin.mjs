#!/usr/bin/env node
// KITGUIDE pin check (H-01). docs/KITGUIDE.md = one header line + the source body, byte for byte.
// Fails if the header is missing, header repo/path/sha differ from docs/KITGUIDE.pin (an older copy),
// the body sha256 differs from the pin (an edit without re-pin), or the pin is malformed.
// Re-pinning (new header, body and pin together) is a rails slice.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const HEADER = /^<!-- vendored from (\S+):(\S+) @ ([0-9a-f]{40}); do not edit; re-pin via a rails slice -->$/;
const PIN_FIELDS = {
  repo: /^[\w.-]+\/[\w.-]+$/,
  path: /^[\w./-]+$/,
  sha: /^[0-9a-f]{40}$/,
  sha256: /^[0-9a-f]{64}$/,
};

/**
 * Pure: parse the pin file. Comment lines start with "#".
 * @param {string} text
 * @returns {{pin: Record<string, string>, errors: string[]}}
 */
export function parsePin(text) {
  /** @type {Record<string, string>} */
  const pin = {};
  const errors = [];
  const seen = new Set();
  for (const line of text.split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const m = /^([a-z0-9]+)=(.*)$/.exec(line);
    if (!m) { errors.push("pin: malformed line"); continue; }
    const [, key = "", value = ""] = m;
    if (!(key in PIN_FIELDS)) { errors.push(`pin: unknown key ${key}`); continue; }
    if (seen.has(key)) errors.push(`pin: duplicate key ${key}`);
    seen.add(key);
    if (PIN_FIELDS[/** @type {keyof typeof PIN_FIELDS} */ (key)].test(value)) pin[key] = value;
    else errors.push(`pin: bad ${key}`);
  }
  for (const key of Object.keys(PIN_FIELDS)) {
    if (!seen.has(key)) errors.push(`pin: missing ${key}`);
  }
  return { pin, errors };
}

/**
 * Pure: check the vendored doc bytes against the pin text. Returns findings; empty means pass.
 * @param {Uint8Array} doc
 * @param {string} pinText
 * @returns {string[]}
 */
export function checkPin(doc, pinText) {
  const { pin, errors } = parsePin(pinText);
  if (errors.length) return errors;
  const bytes = Buffer.from(doc);
  const nl = bytes.indexOf(0x0a);
  const header = HEADER.exec(nl < 0 ? "" : bytes.subarray(0, nl).toString("utf8"));
  if (!header) return ["doc: header line missing or malformed"];
  const out = [];
  const [, repo, path, sha] = header;
  if (repo !== pin.repo || path !== pin.path) out.push("doc: header repo/path differ from pin");
  if (sha !== pin.sha) out.push("doc: header sha differs from pin (copy older or newer than the pin)");
  const digest = createHash("sha256").update(bytes.subarray(nl + 1)).digest("hex");
  if (digest !== pin.sha256) out.push("doc: body sha256 differs from pin (edited without a re-pin)");
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = process.argv[2] ?? ".";
  try {
    const findings = checkPin(
      readFileSync(join(root, "docs/KITGUIDE.md")),
      readFileSync(join(root, "docs/KITGUIDE.pin"), "utf8"),
    );
    for (const f of findings) console.error(`check-kitguide-pin: ${f}`);
    if (findings.length) process.exit(1);
    console.log("check-kitguide-pin: docs/KITGUIDE.md matches docs/KITGUIDE.pin");
  } catch (e) {
    console.error(`check-kitguide-pin: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
