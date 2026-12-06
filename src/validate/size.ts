// H-02: size cap. A share document may be at most 256 KiB of UTF-8 (catalog max_bytes; same cap as the
// exchange files). Checked before decoding or parsing, so an oversize body costs almost nothing.
import { CATALOG } from "./catalog.ts";

export const MAX_SHARE_BYTES: number = CATALOG.max_bytes;

/**
 * UTF-8 byte length of `s` (lone surrogates count as U+FFFD, 3 bytes, as TextEncoder writes them).
 * Stops counting once the total passes `stopAfter`, so a huge string costs at most stopAfter steps.
 */
export function utf8ByteLength(s: string, stopAfter = Infinity): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) { n += 4; i++; } else n += 3;
    } else n += 3;
    if (n > stopAfter) return n;
  }
  return n;
}

/** True when the input is over the cap. Strings: at least 1 byte per UTF-16 unit, at most 3. */
export function isTooLarge(input: string | Uint8Array, max = MAX_SHARE_BYTES): boolean {
  if (typeof input !== "string") return input.byteLength > max;
  if (input.length > max) return true;
  if (input.length * 3 <= max) return false;
  return utf8ByteLength(input, max) > max;
}
