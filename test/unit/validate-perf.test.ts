// Perf smoke for validateShare (H-02 acceptance 10). Reports wall-clock timings on this machine's Node; makes
// no CPU claim. Real Worker CPU (10 ms budget) can only be confirmed on the Workers runtime (H-05 / H-11).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { validateShare } from "../../src/validate/envelope.ts";
import { MAX_SHARE_BYTES } from "../../src/validate/size.ts";
import { ROOT } from "../helpers.ts";

const VALID = readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"));

function timeIt(name: string, input: string | Uint8Array, runs: number): number[] {
  for (let i = 0; i < 5; i++) validateShare(input);
  const ms: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    validateShare(input);
    ms.push(performance.now() - t0);
  }
  ms.sort((a, b) => a - b);
  const pick = (q: number) => (ms[Math.min(ms.length - 1, Math.floor(q * ms.length))] ?? 0).toFixed(3);
  const bytes = typeof input === "string" ? Buffer.byteLength(input) : input.byteLength;
  console.log(`perf-smoke ${name}: ${bytes} bytes, ${runs} runs, median ${pick(0.5)} ms, p95 ${pick(0.95)} ms, max ${pick(1)} ms`);
  return ms;
}

/**
 * A valid document with 500 entries (the maximum), every string at its maximum length, padded to the byte cap.
 * Versions are 10-digit runs, one short of the long_number canary, so it reads the most it can and still passes.
 */
function maxDoc(): string {
  const entries = Array.from({ length: 500 }, (_, i) =>
    i % 2
      ? { family: `f${i}-`.padEnd(80, "x"), version: `${i}.`.padEnd(32, "9999999999."), managed: true, forever_compatible: true }
      : { family: `f${i}-`.padEnd(80, "y"), version: null, version_unknown_reason: "not_a_version_token", managed: false, forever_compatible: null, unknown_reason: "interface_not_recognized" },
  );
  const doc = JSON.parse(VALID.toString("utf8"));
  doc.sections[0].entries = entries;
  const text = JSON.stringify(doc, null, 1);
  return text + " ".repeat(MAX_SHARE_BYTES - Buffer.byteLength(text));
}

describe("perf smoke", () => {
  it("valid fixture", () => {
    expect(validateShare(VALID).ok).toBe(true);
    timeIt("valid fixture (bytes)", VALID, 2000);
  });

  it("max-size valid document (500 entries, 262,144 bytes)", () => {
    const text = maxDoc();
    const bytes = new TextEncoder().encode(text);
    expect(bytes.byteLength).toBe(MAX_SHARE_BYTES);
    expect(validateShare(bytes).ok).toBe(true);
    timeIt("max-size valid (bytes)", bytes, 200);
  });

  it("max-size hostile documents (refused)", () => {
    const head = '{"format":"guildhub-share","schema_version":1,"generated_by":"addonwell","generated_at":"2026-12-15T23:10:00Z","sections":[{"kind":"addons.inventory","section_version":1,"consent_group":"addons.inventory","observed_at":"2026-12-15T23:09:30Z","source":"addon_files","confidence":"verified","entries":[{"family":"a","managed":true,"forever_compatible":true,"version":"';
    const tail = '"}]}]}';
    const fill = (unit: string) => {
      const n = MAX_SHARE_BYTES - head.length - tail.length;
      return head + unit.repeat(Math.ceil(n / unit.length)).slice(0, n) + tail;
    };
    const longString = fill("a@a#1:");
    expect(Buffer.byteLength(longString)).toBe(MAX_SHARE_BYTES);
    expect(validateShare(longString).ok).toBe(false);
    timeIt("max-size one 256 KiB string", longString, 100);

    // H-02 fixup 3: one 256 KiB string of 10-digit runs (each one short of long_number), ending in an 11-digit run.
    const digitRuns = fill("1234567890.").slice(0, -tail.length - 11) + "12345678901" + tail;
    expect(Buffer.byteLength(digitRuns)).toBe(MAX_SHARE_BYTES);
    expect(validateShare(digitRuns)).toEqual({ ok: false, reasons: [{ code: "canary", path: "/sections/0/entries/0/version" }] });
    timeIt("max-size one 256 KiB string of 10-digit runs", digitRuns, 100);

    const bad = JSON.parse(VALID.toString("utf8"));
    bad.sections[0].entries = Array.from({ length: 500 }, (_, i) => ({ family: `F${i}`, version: "?", managed: "no", forever_compatible: "x", extra: 1 }));
    const badText = JSON.stringify(bad);
    expect(validateShare(badText).ok).toBe(false);
    timeIt("500 invalid entries (reason cap)", badText, 200);

    const keys = `{"format":"guildhub-share","schema_version":1,"x":{${Array.from({ length: 20_000 }, (_, i) => `"k${i}":0`).join(",")}}}`;
    expect(validateShare(keys).ok).toBe(false);
    timeIt("20,000 unknown keys", keys, 100);
  });
});
