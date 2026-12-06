// H-05a (re-split): exact catalog timestamp semantics. Catalog v1 date-times keep up to nine fractional digits
// (Lead ruling 1, 2026-12-03 11:57 PM CT), so parse, key, compare and the refusal bounds are exact to the
// nanosecond. The first attempt truncated to milliseconds; the reviewed pair and the +1 ns cutoff are pinned here.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isRealDateTime } from "../../src/validate/envelope.ts";
import { FUTURE_SKEW_MS, STAMP_MAX_LENGTH, compareStamps, parseStamp, stampKey, stampRefusal, type Stamp } from "../../src/validate/stamp.ts";
import { MIN_NOW_MS } from "../../src/time.ts";
import { ROOT } from "../helpers.ts";

const P = (s: string): Stamp => {
  const v = parseStamp(s);
  if (v === null) throw new Error(`test stamp did not parse: ${s}`);
  return v;
};
const cmp = (a: string, b: string): number => compareStamps(P(a), P(b));
const iso = (ms: number): string => new Date(ms).toISOString(); // YYYY-MM-DDTHH:MM:SS.mmmZ
/** `ms` plus `ns` sub-millisecond nanoseconds, written with nine fractional digits. */
const at = (ms: number, ns: number): string => `${iso(ms).slice(0, 23)}${String(ns).padStart(6, "0")}Z`;
const NOW = Date.UTC(2026, 11, 3, 23, 57, 0, 0);
const LIMIT = NOW + FUTURE_SKEW_MS;

describe("parseStamp: shape", () => {
  it("absent fraction is the whole second", () => {
    expect(P("2026-12-15T23:10:00Z")).toEqual({ ms: Date.UTC(2026, 11, 15, 23, 10, 0), subMsNs: 0, key: "2026-12-15T23:10:00.000000000Z" });
  });

  it.each([
    [".1", 100, 0],
    [".12", 120, 0],
    [".123", 123, 0],
    [".1234", 123, 400_000],
    [".12345", 123, 450_000],
    [".123456", 123, 456_000],
    [".1234567", 123, 456_700],
    [".12345678", 123, 456_780],
    [".123456789", 123, 456_789],
  ])("fraction %s (every length 1-9) -> ms %d + %d ns", (frac, ms, ns) => {
    const s = P(`2026-12-15T23:10:00${frac}Z`);
    expect(s.ms).toBe(Date.UTC(2026, 11, 15, 23, 10, 0) + ms);
    expect(s.subMsNs).toBe(ns);
    expect(s.key).toBe(`2026-12-15T23:10:00${frac.padEnd(10, "0")}Z`);
    expect(s.key).toHaveLength(STAMP_MAX_LENGTH);
  });

  it("agrees with Date.parse to the millisecond over a generated set", () => {
    let x = 0x2545f491;
    const next = (): number => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0), x);
    for (let i = 0; i < 2000; i++) {
      // About years 269 to 3671 (both sides of 1970, four-digit years in toISOString).
      const ms = (next() - 2 ** 31) * 25_000 + (next() % 1000);
      expect(P(iso(ms)).ms).toBe(ms);
    }
  });

  it.each([
    ["leap day 2028", "2028-02-29T00:00:00Z", true],
    ["leap day 2000 (divisible by 400)", "2000-02-29T12:00:00Z", true],
    ["leap day 2400", "2400-02-29T12:00:00Z", true],
    ["Feb 29 in 2026", "2026-02-29T00:00:00Z", false],
    ["Feb 29 in 2100 (divisible by 100)", "2100-02-29T00:00:00Z", false],
    ["Feb 29 in 1900", "1900-02-29T00:00:00Z", false],
    ["Feb 30 in a leap year", "2028-02-30T00:00:00Z", false],
    ["Apr 31", "2026-04-31T00:00:00Z", false],
    ["Dec 31", "2026-12-31T23:59:59.999999999Z", true],
    ["day 00", "2026-12-00T00:00:00Z", false],
    ["day 32", "2026-01-32T00:00:00Z", false],
    ["month 00", "2026-00-10T00:00:00Z", false],
    ["month 13", "2026-13-10T00:00:00Z", false],
    ["hour 23", "2026-12-15T23:00:00Z", true],
    ["hour 24", "2026-12-15T24:00:00Z", false],
    ["minute 60", "2026-12-15T23:60:00Z", false],
    ["second 59", "2026-12-15T23:59:59Z", true],
    ["second 60 (leap second)", "2026-12-31T23:59:60Z", false],
    ["second 60 with a fraction", "2026-12-31T23:59:60.5Z", false],
  ])("calendar: %s", (_name, s, ok) => {
    expect(parseStamp(s) !== null).toBe(ok);
  });

  it("agrees with the envelope validator's isRealDateTime on every day of 2024-2101 and its month edges", () => {
    for (let y = 2024; y <= 2101; y++)
      for (let mo = 1; mo <= 12; mo++)
        for (let d = 28; d <= 31; d++) {
          const s = `${y}-${String(mo).padStart(2, "0")}-${d}T00:00:00Z`;
          expect(parseStamp(s) !== null, s).toBe(isRealDateTime(s));
        }
  });

  const longest = "2026-12-15T23:10:00.123456789Z";
  it.each([
    ["ten fractional digits", "2026-12-15T23:10:00.1234567890Z"],
    ["empty fraction", "2026-12-15T23:10:00.Z"],
    ["lower-case z", "2026-12-15T23:10:00z"],
    ["offset instead of Z", "2026-12-15T23:10:00+00:00"],
    ["no zone", "2026-12-15T23:10:00"],
    ["space separator", "2026-12-15 23:10:00Z"],
    ["lower-case t", "2026-12-15t23:10:00Z"],
    ["comma fraction", "2026-12-15T23:10:00,5Z"],
    ["no seconds", "2026-12-15T23:10Z"],
    ["five-digit year", "+02026-12-15T23:10:00Z"],
    ["two-digit year", "26-12-15T23:10:00Z"],
    ["leading space", " 2026-12-15T23:10:00Z"],
    ["trailing newline", "2026-12-15T23:10:00Z\n"],
    ["trailing junk", "2026-12-15T23:10:00Zx"],
    ["non-ASCII digit", "2026-12-15T23:10:0٠Z"],
    ["date only", "2026-12-15"],
    ["empty", ""],
    ["garbage", "not a time"],
    ["too long (padding)", longest + " ".repeat(100)],
    ["far too long", "9".repeat(1_000_000)],
  ])("refuses %s -> null", (_name, s) => {
    expect(parseStamp(s)).toBeNull();
    expect(stampKey(s)).toBeNull();
  });

  it.each([null, undefined, 0, 1_800_000_000_000, true, {}, [], ["2026-12-15T23:10:00Z"], new Date(0), Symbol("t"), 10n])(
    "non-string %s -> null without throwing",
    (v) => {
      expect(parseStamp(v)).toBeNull();
      expect(stampKey(v)).toBeNull();
      expect(stampRefusal(v, NOW)).toBe("implausible_stamp");
    },
  );

  it("the longest accepted stamp is STAMP_MAX_LENGTH characters", () => {
    expect(longest).toHaveLength(STAMP_MAX_LENGTH);
    expect(parseStamp(longest)).not.toBeNull();
  });
});

describe("compareStamps: exact order", () => {
  it.each([
    ["2026-12-15T23:10:00.1Z", "2026-12-15T23:10:00.100000000Z"],
    ["2026-12-15T23:10:00.1Z", "2026-12-15T23:10:00.10Z"],
    ["2026-12-15T23:10:00.10Z", "2026-12-15T23:10:00.100Z"],
    ["2026-12-15T23:10:00Z", "2026-12-15T23:10:00.000000000Z"],
    ["2026-12-15T23:10:00Z", "2026-12-15T23:10:00.0Z"],
    ["2026-12-15T23:10:00.123456789Z", "2026-12-15T23:10:00.123456789Z"],
  ])("ties: %s == %s (both ways, same key)", (a, b) => {
    expect(cmp(a, b)).toBe(0);
    expect(cmp(b, a)).toBe(0);
    expect(stampKey(a)).toBe(stampKey(b));
  });

  it("the reviewed pair: .123000001Z < .123999999Z, in both orders", () => {
    const a = "2026-12-15T23:10:00.123000001Z";
    const b = "2026-12-15T23:10:00.123999999Z";
    expect(cmp(a, b)).toBe(-1);
    expect(cmp(b, a)).toBe(1);
    expect(P(a).key < P(b).key).toBe(true);
  });

  it.each([
    ["1 ns", "2026-12-15T23:10:00.000000000Z", "2026-12-15T23:10:00.000000001Z"],
    ["0.9 s vs 0.900000001 s", "2026-12-15T23:10:00.9Z", "2026-12-15T23:10:00.900000001Z"],
    ["second carry", "2026-12-15T23:10:00.999999999Z", "2026-12-15T23:10:01Z"],
    ["minute carry", "2026-12-15T23:10:59.999999999Z", "2026-12-15T23:11:00Z"],
    ["hour carry", "2026-12-15T22:59:59.999999999Z", "2026-12-15T23:00:00.000000000Z"],
    ["day carry", "2026-12-15T23:59:59.999999999Z", "2026-12-16T00:00:00Z"],
    ["leap-day carry", "2028-02-28T23:59:59.999999999Z", "2028-02-29T00:00:00Z"],
    ["month carry", "2028-02-29T23:59:59.999999999Z", "2028-03-01T00:00:00Z"],
    ["year carry", "2026-12-31T23:59:59.999999999Z", "2027-01-01T00:00:00Z"],
    ["shorter fraction later", "2026-12-15T23:10:00.123456789Z", "2026-12-15T23:10:00.2Z"],
    ["pre-1970", "1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:00Z"],
  ])("%s: earlier < later, both orders", (_name, a, b) => {
    expect(cmp(a, b)).toBe(-1);
    expect(cmp(b, a)).toBe(1);
  });

  it("key order equals compare() order over a generated set", () => {
    let x = 0x9e3779b9;
    const next = (n: number): number => ((x = (Math.imul(x, 1664525) + 1013904223) >>> 0), x % n);
    const pad = (v: number, w: number): string => String(v).padStart(w, "0");
    const set: string[] = [];
    for (let i = 0; i < 600; i++) {
      // Few distinct seconds, so many stamps share a second and differ only in the fraction (or tie).
      const year = [1999, 2026, 2027, 2100][next(4)] ?? 2026;
      const sec = `${year}-${pad(1 + next(12), 2)}-${pad(1 + next(28), 2)}T${pad(next(2) * 23, 2)}:${pad(next(2) * 59, 2)}:${pad(next(2) * 59, 2)}`;
      const len = next(10);
      const digits = Array.from({ length: len }, () => ["0", "1", "9"][next(3)]).join("");
      set.push(len === 0 ? `${sec}Z` : `${sec}.${digits}Z`);
    }
    const stamps = set.map(P);
    const byCompare = [...stamps].sort(compareStamps).map((s) => s.key);
    const byKey = stamps.map((s) => s.key).sort();
    expect(byCompare).toEqual(byKey);
    for (let i = 0; i < 4000; i++) {
      const a = P(set[next(set.length)] ?? "");
      const b = P(set[next(set.length)] ?? "");
      const keyOrder = a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
      expect(compareStamps(a, b)).toBe(keyOrder);
      expect(compareStamps(b, a)).toBe(-keyOrder || 0);
    }
  });
});

describe("stampRefusal: bounds at hub time now", () => {
  it("FUTURE_SKEW_MS is 10 minutes", () => {
    expect(FUTURE_SKEW_MS).toBe(600_000);
  });

  it("the 2026 floor: -1 ns is implausible, exact is accepted", () => {
    expect(iso(MIN_NOW_MS)).toBe("2026-01-01T00:00:00.000Z");
    expect(stampRefusal("2025-12-31T23:59:59.999999999Z", NOW)).toBe("implausible_stamp");
    expect(stampRefusal("2026-01-01T00:00:00Z", NOW)).toBeNull();
    expect(stampRefusal("2026-01-01T00:00:00.000000000Z", NOW)).toBeNull();
    expect(stampRefusal("2026-01-01T00:00:00.000000001Z", NOW)).toBeNull();
    expect(stampRefusal("1970-01-01T00:00:00Z", NOW)).toBe("implausible_stamp");
  });

  it("the future cutoff: -1 ns and exact are accepted, +1 ns is future_stamp", () => {
    expect(stampRefusal(at(LIMIT - 1, 999_999), NOW)).toBeNull();
    expect(stampRefusal(iso(LIMIT), NOW)).toBeNull();
    expect(stampRefusal(at(LIMIT, 0), NOW)).toBeNull();
    expect(stampRefusal(iso(LIMIT).replace(".000Z", "Z"), NOW)).toBeNull();
    expect(stampRefusal(at(LIMIT, 1), NOW)).toBe("future_stamp");
    // The truncating attempt accepted this one: under 1 ms past the limit.
    expect(stampRefusal(at(LIMIT, 999_999), NOW)).toBe("future_stamp");
    expect(stampRefusal(iso(LIMIT + 1), NOW)).toBe("future_stamp");
    expect(stampRefusal("2099-12-31T23:59:59Z", NOW)).toBe("future_stamp");
  });

  it("now, the recent past and the receipt-time edge are accepted", () => {
    expect(stampRefusal(iso(NOW), NOW)).toBeNull();
    expect(stampRefusal(at(NOW - 86_400_000, 123_456), NOW)).toBeNull();
  });

  it.each(["", "garbage", "2026-02-29T00:00:00Z", "2026-12-15T24:00:00Z", "2026-12-31T23:59:60Z", "2026-12-15T23:10:00.1234567890Z"])(
    "unparseable %j is implausible_stamp",
    (s) => {
      expect(stampRefusal(s, NOW)).toBe("implausible_stamp");
    },
  );

  it.each([NaN, Infinity, 1.5, "1800000000000", null, 2 ** 53])("a now that is not a safe integer (%s) throws, never accepts", (now) => {
    expect(() => stampRefusal("2026-12-15T23:10:00Z", now as number)).toThrow(RangeError);
  });
});

describe("catalog fixtures", () => {
  const dir = join(ROOT, "formats/guildhub/v1/fixtures");
  const stamps: string[] = [];
  for (const sub of ["valid", "canary"]) {
    for (const name of readdirSync(join(dir, sub)).filter((n) => n.endsWith(".json"))) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const d: any = JSON.parse(readFileSync(join(dir, sub, name), "utf8"));
      stamps.push(d.generated_at);
      for (const s of d.sections) stamps.push(s.observed_at);
    }
  }

  it("every valid and canary fixture stamp parses", () => {
    expect(stamps.length).toBeGreaterThanOrEqual(2 * 28);
    for (const s of stamps) expect(parseStamp(s), s).not.toBeNull();
  });
});
