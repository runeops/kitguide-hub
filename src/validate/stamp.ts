// H-05a (re-split): exact catalog timestamp semantics. Catalog v1 date-times (`generated_at`,
// `sections[].observed_at`) are RFC 3339 UTC ending in `Z` with 0-9 fractional digits, and v1 keeps that
// precision (Kitguide Lead ruling 1, 2026-12-03 11:57 PM CT). So a stamp is held exactly: epoch milliseconds plus
// 0..999,999 sub-millisecond nanoseconds, never truncated. Newest-wins (H-05b1) and the future/implausible
// bounds (H-05b2) must use this module. Receipt times stay epoch ms (src/time.ts); only document stamps are here.
//
// Pure: no clock read, no I/O, no logging. parseStamp never throws. See docs/adr/0002-signed-writes.md, "H-05a".
import { MIN_NOW_MS } from "../time.ts";

/** A stamp may be at most this far after hub time `now`; strictly later (by even 1 ns) is `future_stamp`. */
export const FUTURE_SKEW_MS = 10 * 60 * 1000;

/** Longest accepted stamp: `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`. Longer input is refused before matching. */
export const STAMP_MAX_LENGTH = 30;

/** The catalog pattern (formats/guildhub/v1/catalog.json, both date-time fields), with capture groups. */
const STAMP_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$/;

const MS_PER_DAY = 86_400_000;

/** An exact catalog instant. Two stamps are equal exactly when their keys are equal. */
export interface Stamp {
  /** Epoch milliseconds UTC (floor), a safe integer; negative before 1970. */
  readonly ms: number;
  /** Nanoseconds past `ms`, an integer in 0..999,999. */
  readonly subMsNs: number;
  /**
   * Canonical fixed-width key `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` (nine digits, right-padded). Plain string order
   * of keys equals time order, so it can be stored and compared as text (H-05b1).
   */
  readonly key: string;
}

export type StampRefusal = "implausible_stamp" | "future_stamp";

const isLeap = (y: number): boolean => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;

function daysInMonth(y: number, m: number): number {
  return m === 2 ? (isLeap(y) ? 29 : 28) : m === 4 || m === 6 || m === 9 || m === 11 ? 30 : 31;
}

/** Days from 1970-01-01 to y-m-d, proleptic Gregorian (H. Hinnant's days_from_civil); no Date year quirks. */
function daysFromCivil(y: number, m: number, d: number): number {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146_097 + doe - 719_468;
}

/**
 * Parses one catalog date-time exactly: the catalog pattern, a real calendar date (leap years included),
 * hour <= 23, minute <= 59, second <= 59 (no leap second), and none or 1-9 fractional digits. Anything else,
 * including a non-string, is null. Never throws.
 */
export function parseStamp(s: unknown): Stamp | null {
  if (typeof s !== "string" || s.length > STAMP_MAX_LENGTH) return null;
  const m = STAMP_RE.exec(s);
  if (!m) return null;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  if (mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || se > 59) return null;
  const frac = (m[7] ?? "").padEnd(9, "0");
  const ms = daysFromCivil(y, mo, d) * MS_PER_DAY + ((h * 60 + mi) * 60 + se) * 1000 + Number(frac.slice(0, 3));
  return { ms, subMsNs: Number(frac.slice(3)), key: `${s.slice(0, 19)}.${frac}Z` };
}

/** The canonical key of a catalog date-time (see Stamp.key), or null when it does not parse. */
export function stampKey(s: unknown): string | null {
  return parseStamp(s)?.key ?? null;
}

/** Exact order of two parsed stamps: -1 when a is earlier, 1 when later, 0 when the same instant. */
export function compareStamps(a: Stamp, b: Stamp): -1 | 0 | 1 {
  if (a.ms !== b.ms) return a.ms < b.ms ? -1 : 1;
  if (a.subMsNs !== b.subMsNs) return a.subMsNs < b.subMsNs ? -1 : 1;
  return 0;
}

/**
 * The refusal for one document stamp at hub time `now` (epoch ms), or null when it is acceptable:
 * `implausible_stamp` when it does not parse or is before MIN_NOW_MS (2026-01-01T00:00:00Z); `future_stamp`
 * when it is strictly after now + FUTURE_SKEW_MS at full precision (exactly the limit is accepted, 1 ns past it
 * is not). A `now` that is not a safe integer is a caller bug: RangeError, never a silent accept.
 */
export function stampRefusal(s: unknown, now: number): StampRefusal | null {
  if (!Number.isSafeInteger(now)) throw new RangeError("stampRefusal: now must be a safe-integer epoch ms");
  const t = parseStamp(s);
  if (t === null || t.ms < MIN_NOW_MS) return "implausible_stamp";
  const limit = now + FUTURE_SKEW_MS;
  return t.ms > limit || (t.ms === limit && t.subMsNs > 0) ? "future_stamp" : null;
}
