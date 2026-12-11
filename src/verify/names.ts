// hub-v-format-verify: the one character-key normaliser (formats/guildhub-verify/v1/README.md). A key is the whole character
// folder name, opaque: the format defines its shape only; nothing splits it or reads the hyphen as a space. Pure.
export const KEY_PART_MIN = 2;
export const KEY_PART_MAX = 24;
// A letter: Latin script and category L, not a modifier (Lm) nor Halfwidth and Fullwidth Forms; u counts code points.
const PART = String.raw`(?:(?=\p{L})(?!\p{Lm})(?![＀-￯])\p{Script=Latin}){${KEY_PART_MIN},${KEY_PART_MAX}}`;
const KEY = new RegExp(`^${PART}-${PART}$`, "u");

/** The canonical key (NFC, then lower case) when `raw` has the key's shape, else null. */
export function canonicalKey(raw: string): string | null {
  const key = typeof raw === "string" ? raw.normalize("NFC").toLowerCase() : "";
  return KEY.test(key) ? key : null;
}
