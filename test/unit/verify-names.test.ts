// hub-v-format-verify: canonicalKey, the one character-key normaliser (acceptance E). The key is the whole character
// folder name, opaque: NFC, lower case, two parts of 2 to 24 Latin letters joined by one hyphen. All keys are invented.
import { describe, expect, it } from "vitest";
import { KEY_PART_MAX, KEY_PART_MIN, canonicalKey, latinKeyShape } from "../../src/verify/names.ts";

const ok: Array<[string, string, string]> = [
  ["already canonical", "zorvik-plenth", "zorvik-plenth"], ["upper case folds", "Zorvik-PLENTH", "zorvik-plenth"],
  ["NFD composes (NFC)", "zorvi\u0301k-plenth", "zorv\u00edk-plenth"], ["NFC accent kept", "zorv\u00edk-plenth", "zorv\u00edk-plenth"],
  ["sharp s kept", "qua\u00dfel-dromby", "qua\u00dfel-dromby"], ["Latin Extended-A upper folds", "\u0141orvel-ashpok", "\u0142orvel-ashpok"],
  ["exactly 2 letters per part", "qa-zo", "qa-zo"], ["exactly 24 letters per part", `${"Q".repeat(24)}-${"z".repeat(24)}`, `${"q".repeat(24)}-${"z".repeat(24)}`],
  ["U+024F, the last letter of the canonical range", "\u024f\u024f-ashpok", "\u024f\u024f-ashpok"],
];

const refused: Array<[string, string]> = [
  ["empty", ""], ["no hyphen", "zorvikplenth"], ["space for the hyphen", "zorvik plenth"], ["two hyphens (a third part)", "zorvik-plenth-dromby"],
  ["double hyphen", "zorvik--plenth"], ["leading hyphen", "-zorvik-plenth"], ["trailing hyphen", "zorvik-plenth-"], ["space", "zorvik-plen th"],
  ["apostrophe", "zor'vik-plenth"], ["underscore", "zorvik_x-plenth"], ["slash", "zorvik/x-plenth"], ["backslash", "zorvik\\x-plenth"],
  ["dot-dot", "../zorvik-plenth"], ["digit", "zorvik-plenth2"], ["account-like digits-hash suffix", "zorvik-plenth12345#1"], ["one-letter part", "z-plenth"],
  ["25-letter part", `zorvik-${"p".repeat(25)}`], ["Cyrillic lookalike", "z\u043ervik-plenth"], ["Greek lookalike", "z\u03bfrvik-plenth"],
  ["fullwidth letters", "\uff5a\uff4f\uff52\uff56\uff49\uff4b-plenth"], ["fullwidth upper case", "\uff3a\uff2f-plenth"], ["fullwidth hyphen", "zorvik\uff0dplenth"],
  ["combining mark alone", "\u0301\u0301-plenth"], ["combining mark with no base letter to compose", "zorvik-\u0301plenth"], ["modifier letter", "zor\u02b0ik-plenth"],
  ["NUL", "zorvik-plen\u0000th"], ["control", "zorvik-plen\u0007th"], ["GUID-like", "Player-1234-0A1B2C3D"], ["hex", "a1b2c3d4e5f60718-293a4b5c6d7e8f90"],
  ["200 characters", `${"z".repeat(100)}-${"p".repeat(99)}`], ["dotted capital I lower-cases to i plus a combining dot", "\u0130rvel-ashpok"],
  ["Latin beyond U+024F (U+1E01)", "\u1e01\u1e01-ashpok"], ["Latin beyond U+024F (U+0250)", "\u0250\u0250-ashpok"], ["Latin below the range (U+00AA)", "\u00aa\u00aa-ashpok"],
  ["astral Latin letter", `zo-${"\u{1DF00}".repeat(24)}`],
];

describe("canonicalKey", () => {
  it.each(ok)("accepts %s, idempotently", (_n, raw, want) => {
    expect([canonicalKey(raw), canonicalKey(want)]).toEqual([want, want]);
  });
  it.each(refused)("refuses %s", (_n, raw) => {
    expect(canonicalKey(raw)).toBeNull();
  });
  it("pins the part bounds, never treats the hyphen as a space, never splits the key, and refuses a non-string without throwing", () => {
    expect([KEY_PART_MIN, KEY_PART_MAX]).toEqual([2, 24]);
    expect([canonicalKey("zorvik plenth"), canonicalKey("Zorvik-Plenth"), canonicalKey("plenth-zorvik")]).toEqual([null, "zorvik-plenth", "plenth-zorvik"]);
    for (const v of [null, undefined, 7, {}, ["zorvik-plenth"]]) expect([canonicalKey(v as unknown as string), latinKeyShape(v as unknown as string)]).toEqual([null, false]);
  });
  it("latinKeyShape: Latin letters of any case or range (counted in code points), so readers can tell not canonical from invalid", () => {
    const astral = (n: number) => `zo-${"\u{1DF00}".repeat(n)}`;
    expect([astral(24), astral(25), "\u1e01\u1e01-aa", "Zorvi\u0301k-plenth", "z\u043ervik-plenth", "\uff5a\uff4f-plenth", "zor\u02b0ik-plenth"].map(latinKeyShape)).toEqual([true, false, true, true, false, false, false]);
  });
});
