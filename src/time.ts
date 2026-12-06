// Injected clock. Nothing in src/ calls Date.now (lint bans it); the Worker entry injects a Clock and tests
// inject a fixed one. H-03 fixup 1 adds the interface and the plausibility bounds; H-04 adds the Worker's
// clock and the throttle uses it in H-05.

export interface Clock {
  /** Current time, epoch milliseconds UTC. */
  now(): number;
}

/**
 * A clock stopped at `t`: one reading of the injected clock, reused for a whole call (H-05b1 fixup: commitUpload and
 * commitHeartbeat bind every time, and answer every time, from that one reading).
 */
export function fixedClock(t: number): Clock {
  return { now: () => t };
}

/** Earliest plausible "now" (2026-01-01T00:00:00Z): anything before it is a broken or zeroed clock. */
export const MIN_NOW_MS = Date.UTC(2026, 0, 1);
/** Latest plausible "now" (2100-01-01T00:00:00Z), well inside the schema's time range. */
export const MAX_NOW_MS = Date.UTC(2100, 0, 1);

/** Pure: true when `t` is a safe-integer epoch-ms time inside [MIN_NOW_MS, MAX_NOW_MS]. */
export function isPlausibleNow(t: unknown): t is number {
  return Number.isSafeInteger(t) && (t as number) >= MIN_NOW_MS && (t as number) <= MAX_NOW_MS;
}
