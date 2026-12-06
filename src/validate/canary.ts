// H-02: canary refusal (hub MODULE rule 4; KITGUIDE section 6). Every string the validator reads (values,
// and keys it refuses) is tested against these shapes. A hit refuses the document with code "canary"; the
// matched text is never returned, logged or echoed.
//
// Each pattern is unanchored but linear: every alternative starts at a literal (a fixed set of literal words
// for game_guid) or a single-character class (long_number is one fixed-length class run)
// (or a one-character lookbehind), and every quantified class excludes the literal that follows it, so a
// failed attempt backtracks at most over its own run and a 256 KiB string costs a small constant per
// character. No quantifier has an upper bound that is followed by more pattern: a longer real-world shape
// (11-digit server id, 64-character label, tripled slash) must still hit. Shapes are deliberately broad: a
// false hit refuses an upload (safe); a miss would leak.

/** Domain-label separators that IDNA treats as a full stop (UTS 46): . 。 ． ｡ */
const DOT = "[.\\u3002\\uff0e\\uff61]";
const NOT_DOT = "[^\\s@.\\u3002\\uff0e\\uff61]";

export const CANARIES: ReadonlyArray<readonly [name: string, re: RegExp]> = [
  // WoW character GUID: Player-<server digits, any count>-<hex>. One hex digit is enough to refuse.
  ["player_guid", /player-[0-9]+-[0-9a-f]/i],
  // Other WoW GUIDs, any case: <Type>-<digits>-<hex>... (Creature-0-3061-0-11486-155831-00001A2B3C,
  // Item-3061-0-4000000123ABCDEF, Cast-3-..., BattlePet-0-000005F2D8A4). Two hyphen groups after the type,
  // the first all digits and the second starting with a hex digit, so addon family keys built from the same
  // words (item-rack, pet-tracker, creature-codex, cast-bar, vehicle-ui) stay out. The type alternatives are
  // literals; the digit run excludes the "-" that ends it, as in player_guid. A one-group shape ("Uniq-3",
  // "item-3") is not refused: that is the price of keeping family keys like "item-3" or "pet-2" valid.
  [
    "game_guid",
    /(?:creature|pet|gameobject|vehicle|item|vignette|cast|battlepet|corpse|areatrigger|scenario|instance|follower|transport|uniq)-[0-9]+-[0-9a-f]/i,
  ],
  // Windows path, any of:
  //   drive + backslash (C:\), anywhere, even glued to a word (no URL uses ":\");
  //   drive + slash (C:/) not inside a word, so URL schemes (https:/) stay out;
  //   two separators in a row, either slash, not right after ":" (UNC \\server, //server, \/server; extended
  //   \\?\ and device \\.\ paths), so "https://" stays out;
  //   the NT object prefix \??\ (\??\UNC\server has no drive and no doubled separator).
  ["windows_path", /[A-Za-z]:\\|(?<![A-Za-z0-9])[A-Za-z]:\/|(?<!:)[\\/]{2}|\\\?\?\\/],
  // WTF<sep>Account, any number of either slash between; the account folder after it need not be present.
  ["wtf_account", /wtf[\\/]+account/i],
  // BattleTag: Name#1234 (a letter, combining mark or digit of any script, then #, then 4 or more digits).
  // The mark class covers names ending in a combining character (Devanagari, Thai, NFD-decomposed Latin).
  ["battletag", /[\p{L}\p{M}\p{N}]#[0-9]{4}/u],
  // Email: <one non-space local character>@<label of any length and script><dot><letter>. IDN dots count.
  ["email", new RegExp(`[^\\s@]@${NOT_DOT}+${DOT}\\p{L}`, "u")],
  // Long number: 11 or more consecutive ASCII digits, anywhere (hub MODULE rules 4 and 5: no account ids, and no
  // raw Discord ID in a share document). Discord snowflakes are 17-20 digits and account ids are long numbers;
  // real addon version tokens (11.0.5, 1.2.3-beta4, v110005), interface/build numbers (110005, 58238) and dates
  // (20241202) are far shorter, and a 10-digit Unix timestamp in seconds (1733130000) stays allowed. 11 leaves
  // that margin and refuses everything longer, so a 13-digit millisecond timestamp is refused too (safe). Last in
  // CANARIES so a GUID with a long digit group keeps reporting player_guid or game_guid. Linear: a fixed-length
  // run of one class, so each start position reads at most 11 characters.
  ["long_number", /[0-9]{11}/],
];

/** The name of the first canary `s` matches, or null. For tests and the validator; never log the input. */
export function canaryHit(s: string): string | null {
  for (const [name, re] of CANARIES) if (re.test(s)) return name;
  return null;
}
