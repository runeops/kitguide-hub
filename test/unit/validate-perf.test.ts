// Perf smoke for validateShare (H-02 acceptance 10). Reports wall-clock timings on this machine's Node; makes
// no CPU claim. Real Worker CPU (10 ms budget) can only be confirmed on the Workers runtime (H-05 / H-11).
// H-05b2 acceptance 6: also times the upload route's whole pure check, checkShare (validateShare, then generated_at and
// every observed_at through stampRefusal), and the route's other per-request CPU (SHA-256 of the body for the
// signature, Ed25519 verify, re-serializing and hashing the stored section), on the maximum valid document and hostile
// inputs (max size, max entries, canary-heavy). Results: docs/adr/0002-signed-writes.md "H-05b2", CPU. Every case
// prints FLAG when its local p95 is over FLAG_MS (half the Workers Free 10 ms CPU limit, as headroom for slower
// hardware); live CPU is confirmed at H-11.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkShare } from "../../src/routes/upload.ts";
import { validateShare } from "../../src/validate/envelope.ts";
import { MAX_SHARE_BYTES } from "../../src/validate/size.ts";
import { ROOT } from "../helpers.ts";

const VALID = readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"));

/** Half the Workers Free 10 ms CPU limit: a local p95 over this is flagged (FLAG) as one that could exceed 10 ms live. */
const FLAG_MS = 5;
type Key = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
/** The stamps checkShare is given: the valid fixture's stamps are 2026-12-15, so a later hub clock accepts them. */
const NOW = Date.UTC(2027, 0, 15, 8);

const report = (name: string, bytes: number, ms: number[]): number[] => {
  ms.sort((a, b) => a - b);
  const at = (q: number) => ms[Math.min(ms.length - 1, Math.floor(q * ms.length))] ?? 0;
  const flag = at(0.95) > FLAG_MS ? ` FLAG: p95 over ${String(FLAG_MS)} ms, could exceed the 10 ms Workers CPU limit` : "";
  console.log(`perf-smoke ${name}: ${bytes} bytes, ${ms.length} runs, median ${at(0.5).toFixed(3)} ms, p95 ${at(0.95).toFixed(3)} ms, max ${at(1).toFixed(3)} ms${flag}`);
  return ms;
};

function timeIt(name: string, input: string | Uint8Array, runs: number, fn: (x: string | Uint8Array) => unknown = validateShare): number[] {
  for (let i = 0; i < 5; i++) fn(input);
  const ms: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn(input);
    ms.push(performance.now() - t0);
  }
  return report(name, typeof input === "string" ? Buffer.byteLength(input) : input.byteLength, ms);
}

async function timeAsync(name: string, bytes: number, runs: number, fn: () => Promise<unknown>): Promise<number[]> {
  for (let i = 0; i < 5; i++) await fn();
  const ms: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    await fn();
    ms.push(performance.now() - t0);
  }
  return report(name, bytes, ms);
}

const enc = (x: string | Uint8Array): Uint8Array => (typeof x === "string" ? new TextEncoder().encode(x) : x);
/** The route's pure check, as uploadShare runs it on the verified bytes at the request's one clock reading. */
const check = (x: string | Uint8Array) => checkShare(enc(x), NOW);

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

describe("H-05b2: the upload route's checks (checkShare = validateShare + stampRefusal on both stamp fields)", () => {
  it("valid fixture and the max-size valid document pass; their stamps are checked", () => {
    expect(checkShare(VALID, NOW)).toMatchObject({ ok: true });
    expect(checkShare(VALID, Date.UTC(2026, 11, 15, 22, 59))).toEqual({ ok: false, error: "future_stamp" });
    timeIt("checkShare valid fixture", VALID, 2000, check);
    const max = enc(maxDoc());
    expect(checkShare(max, NOW)).toMatchObject({ ok: true });
    timeIt("checkShare max-size valid (500 entries, 262,144 bytes)", max, 200, check);
  });

  it("8 sections' worth of stamps: a refused future stamp is found after a full validation", () => {
    const doc = JSON.parse(maxDoc());
    doc.sections[0].observed_at = "2027-01-15T08:10:00.000000001Z";
    const text = JSON.stringify(doc);
    expect(checkShare(enc(text), NOW)).toEqual({ ok: false, error: "future_stamp" });
    timeIt("checkShare max entries, future observed_at (+1 ns)", text, 200, check);
  });

  it("hostile inputs: canary-heavy (500 entries, a canary in every one), max-size one string, 20,000 keys", () => {
    // The email-shaped canary is read from the committed canary fixture, so this file adds no email-shaped literal.
    const emailDoc = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/canary/email.json"), "utf8")) as { sections?: { entries?: { family?: unknown }[] }[] };
    const email = (emailDoc.sections ?? []).flatMap((s) => s.entries ?? []).map((e) => e.family).find((f): f is string => typeof f === "string" && f.includes("@"));
    if (email === undefined) throw new Error("canary/email.json: no entry whose family contains '@'; the canary-heavy case needs an email-shaped value");
    const canaries = [email, "Player-1234-0ABCDEF0", "C:\\Games\\x", "12345678901", "Name#1234"];
    const doc = JSON.parse(VALID.toString("utf8"));
    doc.sections[0].entries = Array.from({ length: 500 }, (_, i) => ({ family: `f${String(i)}-${canaries[i % canaries.length] ?? ""}`, version: canaries[(i + 1) % canaries.length], managed: true, forever_compatible: true }));
    const text = JSON.stringify(doc);
    const r = checkShare(enc(text), NOW);
    expect(r.ok).toBe(false);
    timeIt("checkShare canary-heavy (500 entries, 1,000 canary strings)", text, 200, check);
    const padded = text + " ".repeat(MAX_SHARE_BYTES - Buffer.byteLength(text));
    timeIt("checkShare canary-heavy padded to 262,144 bytes", padded, 200, check);
    const keys = `{"format":"guildhub-share","schema_version":1,"x":{${Array.from({ length: 20_000 }, (_, i) => `"k${String(i)}":0`).join(",")}}}`;
    timeIt("checkShare 20,000 unknown keys", keys, 100, check);
  });

  it("the route's other per-request CPU at the byte cap: SHA-256 of the body, Ed25519 verify, the stored section's re-serialization and hash", async () => {
    const max = enc(maxDoc());
    await timeAsync("SHA-256 of a 262,144-byte body (the signature's body hash)", max.byteLength, 200, () => crypto.subtle.digest("SHA-256", max));
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as { privateKey: Key; publicKey: Key };
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const msg = new TextEncoder().encode(`KG-SIG-V1\nPOST\n/v1/upload\n1800000000000\n${"a".repeat(32)}\n${"b".repeat(32)}\n${"c".repeat(64)}`);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, msg));
    await timeAsync("Ed25519 import + verify", msg.byteLength, 500, async () => {
      const key = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
    });
    const checked = checkShare(max, NOW);
    if (!checked.ok) throw new Error("max doc is valid");
    const section = checked.doc.sections[0];
    await timeAsync("re-serialize + SHA-256 the stored section (max size)", max.byteLength, 200, () => crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(section))));
  });
});
