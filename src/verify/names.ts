// hub-v-format-verify: the one character-key normaliser (formats/guildhub-verify/v1/README.md). A key is the whole character
// folder name, opaque: the format defines its shape only; nothing splits it or reads the hyphen as a space. Pure.
export const KEY_PART_MIN = 2;
export const KEY_PART_MAX = 24;
const RANGE = String.raw`[a-z\u00df-\u00f6\u00f8-\u024f]`; // the canonical alphabet; widening it is a new format version
export const KEY_PATTERN /* defined once: the key "pattern" of the claim, decide, characters and queue schemas */ = `^${RANGE}{${KEY_PART_MIN},${KEY_PART_MAX}}-${RANGE}{${KEY_PART_MIN},${KEY_PART_MAX}}$`;
// A letter: Latin script and category L, not a modifier (Lm) nor Halfwidth and Fullwidth Forms; u counts code points.
const PART = String.raw`(?:(?=\p{L})(?!\p{Lm})(?![＀-￯])\p{Script=Latin}){${KEY_PART_MIN},${KEY_PART_MAX}}`;
const LATIN = new RegExp(`^${PART}-${PART}$`, "u"), CANONICAL = new RegExp(KEY_PATTERN, "u");

/** The canonical key (NFC, then lower case) when `raw` has the key's shape within KEY_PATTERN's range, else null. */
export function canonicalKey(raw: string): string | null {
  const key = typeof raw === "string" ? raw.normalize("NFC").toLowerCase() : "";
  return LATIN.test(key) && CANONICAL.test(key) ? key : null;
}
/** hub-v-bnet-callback (Q4): a Battle.net { name, surname } as one key: canonicalKey of name, one hyphen, surname; else null. */
export const bnetCharacterKey = (name: string, surname: string): string | null => (typeof name === "string" && typeof surname === "string" ? canonicalKey(`${name}-${surname}`) : null);
export const latinKeyShape /* NFC, then two Latin parts of any case or range: not canonical rather than invalid */ = (raw: string): boolean => typeof raw === "string" && LATIN.test(raw.normalize("NFC"));
