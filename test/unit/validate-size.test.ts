import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { validateShare } from "../../src/validate/envelope.ts";
import { MAX_SHARE_BYTES, isTooLarge, utf8ByteLength } from "../../src/validate/size.ts";
import { ROOT } from "../helpers.ts";

const VALID = readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8");
const pad = (text: string, bytes: number): string => text + " ".repeat(bytes - Buffer.byteLength(text));

describe("size", () => {
  it("the cap is 256 KiB, from the catalog", () => {
    expect(MAX_SHARE_BYTES).toBe(262_144);
  });

  it.each(["", "ascii", "é", "€", "😀", "a😀b€é", "\ud800", "x\udc00y", "\ud83d"])("utf8ByteLength(%j) equals TextEncoder's length", (s) => {
    expect(utf8ByteLength(s)).toBe(new TextEncoder().encode(s).byteLength);
  });

  it("utf8ByteLength stops early once past the limit", () => {
    expect(utf8ByteLength("a".repeat(1000), 10)).toBe(11);
  });

  it.each([
    ["ASCII at the cap", "a".repeat(262_144), false],
    ["ASCII one over", "a".repeat(262_145), true],
    ["3-byte chars at the cap minus 2", "€".repeat(87_381), false],
    ["3-byte chars one char over", "€".repeat(87_382), true],
    ["4-byte chars at the cap", "😀".repeat(65_536), false],
    ["4-byte chars one over", "😀".repeat(65_536) + "a", true],
  ] as const)("isTooLarge: %s", (_name, s, want) => {
    expect(isTooLarge(s)).toBe(want);
    expect(isTooLarge(new TextEncoder().encode(s))).toBe(want);
  });

  it("a valid document padded to exactly 262,144 bytes passes; one more byte is too_large", () => {
    const atCap = pad(VALID, 262_144);
    expect(validateShare(atCap).ok).toBe(true);
    expect(validateShare(new TextEncoder().encode(atCap)).ok).toBe(true);
    expect(validateShare(atCap + " ")).toEqual({ ok: false, reasons: [{ code: "too_large", path: "" }] });
  });

  it("too_large is decided before decoding or parsing (oversize garbage is too_large, not bad_json)", () => {
    const garbage = new Uint8Array(262_145).fill(0xff);
    expect(validateShare(garbage)).toEqual({ ok: false, reasons: [{ code: "too_large", path: "" }] });
    expect(validateShare(garbage.buffer)).toEqual({ ok: false, reasons: [{ code: "too_large", path: "" }] });
    expect(validateShare("{".repeat(300_000))).toEqual({ ok: false, reasons: [{ code: "too_large", path: "" }] });
  });

  it("a multibyte document over the cap in bytes (but not in UTF-16 units) is too_large", () => {
    const s = `{"format":"${"é".repeat(131_100)}"}`;
    expect(s.length).toBeLessThan(262_144);
    expect(validateShare(s)).toEqual({ ok: false, reasons: [{ code: "too_large", path: "" }] });
  });
});
