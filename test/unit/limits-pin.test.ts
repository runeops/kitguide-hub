// H-04e1: the production limiter limits, pinned exactly, and proof that the Worker uses them. The flood tests run
// on scaled-down limits (test/helpers-limits.ts) injected through a test-only seam (hubDeps' last argument,
// HubDeps.limits); this file checks that the seam cannot reach the deployed Worker: workerHubDeps passes the LIMITS
// constant itself, hubDeps defaults to it, and no src file reads limits from an env var, binding, header or body.
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { CLEANUP_CAP, DAY_MS, EXPECTED_PEAK, LIMITS, windowEnd } from "../../src/auth/rate-limit.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { hubDeps, workerHubDeps } from "../../src/index.ts";
import { FakeDiscordIdP } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";
import { limitRelations, SCALED, SCALED_PEAK } from "../helpers-limits.ts";

const b64Key = (): string => randomBytes(32).toString("base64");
/** A D1 that is never queried here (the factories only build the tenant layer). */
const unusedD1: D1Database = {
  prepare: () => {
    throw new Error("not used here");
  },
  batch: () => Promise.reject(new Error("not used here")),
};
const env = () => ({ members: unusedD1, HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });

const srcFiles = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? srcFiles(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("production limiter limits (pinned)", () => {
  it("are exactly the rulings' numbers: 10 / 500 oauth, 5 / 250 invite and 5 / 250 pair per 15-minute window, 20 / 1,000 oauth and 20 / 75 pair per UTC day (pair: Lead rulings 2026-12-03 9:35 and 9:59 PM CT), cleanup cap 1 counter and 2 states", () => {
    expect(LIMITS).toEqual({
      invite: { perClient: 5, perGuild: 250, windowMs: 15 * 60 * 1000 },
      oauth: { perClient: 10, perGuild: 500, windowMs: 15 * 60 * 1000, day: { bucket: "oauth_day", perClient: 20, perGuild: 1000, lockoutAudit: "start_budget_exhausted" } },
      pair: { perClient: 5, perGuild: 250, windowMs: 15 * 60 * 1000, day: { bucket: "pair_day", perClient: 20, perGuild: 75, lockoutAudit: "pair_budget_exhausted" } },
    });
    expect(CLEANUP_CAP).toEqual({ counterRows: 1, states: 2 });
    expect(EXPECTED_PEAK).toEqual({ invite: 25, oauth: 50, pair: 25 });
    expect(DAY_MS).toBe(86_400_000);
    expect(windowEnd(1_800_000_000_000 + 1, LIMITS.oauth.windowMs) - 1_800_000_000_000).toBe(900_000);
    expect(Object.keys(LIMITS).sort()).toEqual(["invite", "oauth", "pair"]);
  });

  it("the Worker's factory uses the LIMITS constant itself, and hubDeps defaults to it", async () => {
    expect((await workerHubDeps(env())).limits).toBe(LIMITS);
    expect((await hubDeps(env(), { now: () => 1_800_000_000_000 }, new FakeDiscordIdP().factory)).limits).toBe(LIMITS);
    // Only an explicit argument (the test harness) gives other limits.
    expect((await hubDeps(env(), { now: () => 1_800_000_000_000 }, new FakeDiscordIdP().factory, SCALED)).limits).toBe(SCALED);
  });

  it("src/index.ts passes LIMITS to the Worker's hub, and no src file reads limits from anything else", () => {
    const index = readFileSync(join(ROOT, "src/index.ts"), "utf8");
    expect(index).toContain("hubDeps(env, systemClock, httpIdp, LIMITS)");
    // The Worker's fetch builds its hub only through workerHubDeps.
    expect(index).toMatch(/fetch: \(request: Request, env\?: Env\): Promise<Response> =>\s+handle\(request, \{ hub: \(\) => workerHubDeps\(env\), interactionVerifier: \(\) => discordVerifier\(env\?\.DISCORD_PUBLIC_KEY, systemClock\) \}\)/);
    const offenders: string[] = [];
    for (const file of srcFiles(join(ROOT, "src"))) {
      const text = readFileSync(file, "utf8");
      const rel = relative(ROOT, file);
      // Only rate-limit.ts defines limits; only index.ts constructs HubDeps.limits; routes read hub.limits.
      if (/helpers-limits|SCALED/.test(text)) offenders.push(`${rel}: test limits`);
      if (/\blimits\s*:/.test(text) && !["src/auth/rate-limit.ts", "src/index.ts", "src/routes/deps.ts"].includes(rel)) offenders.push(`${rel}: limits declared`);
      if (/env\??\.[A-Za-z_]*LIMIT|headers\.get\([^)]*limit/i.test(text)) offenders.push(`${rel}: limits from env or header`);
    }
    expect(offenders).toEqual([]);
  });

  it("the flood tests' scaled limits keep every relation the production limits have", () => {
    const prod = limitRelations(LIMITS, EXPECTED_PEAK);
    expect(Object.values(prod).every(Boolean), JSON.stringify(prod)).toBe(true);
    expect(limitRelations(SCALED, SCALED_PEAK)).toEqual(prod);
    // And they are smaller, which is the point.
    expect(SCALED.oauth.perGuild).toBeLessThan(LIMITS.oauth.perGuild);
    expect(SCALED.oauth.day?.perGuild ?? Infinity).toBeLessThan(LIMITS.oauth.day?.perGuild ?? 0);
  });
});

// H-04e fixup 2 (Kitguide Lead rulings 2026-12-03 9:59 PM CT): every reservation a route makes counts in a day budget,
// so the attack-day bound (every day cap at its worst path; test/integration/budget-rows.test.ts) covers every
// limiter-admitted write. A new reserving route without a day-budgeted bucket fails here.
const RESERVE = /\b(reserveAttempts|reservationCalls)\s*\(/g;
/** Every reservation call in `text` → its bucket names, or null when the bucket list is not a literal. */
function reservationBuckets(text: string): (string[] | null)[] {
  return [...text.matchAll(RESERVE)].map((m) => {
    const args = text.slice((m.index ?? 0) + m[0].length);
    const list = /^[^;[\]]*?\[([^\]]*)\]/.exec(args)?.[1];
    if (list === undefined) return null;
    const names = list.split(",").map((x) => x.trim()).filter((x) => x !== "");
    return names.every((x) => /^"[a-z_]+"$/.test(x)) ? names.map((x) => x.slice(1, -1)) : null;
  });
}
const dayBudgeted = (buckets: string[] | null): boolean => buckets !== null && buckets.some((b) => Object.hasOwn(LIMITS, b) && LIMITS[b as keyof typeof LIMITS].day !== undefined);

describe("every route reservation names a day-budgeted bucket", () => {
  it("each reserveAttempts( call under src/routes includes a bucket with a UTC-day budget (pair.ts, both enroll.ts starts)", () => {
    const found: string[] = [];
    const offenders: string[] = [];
    for (const file of srcFiles(join(ROOT, "src/routes"))) {
      const rel = relative(ROOT, file);
      for (const buckets of reservationBuckets(readFileSync(file, "utf8"))) {
        found.push(`${rel}: ${JSON.stringify(buckets)}`);
        if (!dayBudgeted(buckets)) offenders.push(`${rel}: ${JSON.stringify(buckets)}`);
      }
    }
    expect(offenders).toEqual([]);
    expect(found.sort()).toEqual(['src/routes/enroll.ts: ["oauth","invite"]', 'src/routes/enroll.ts: ["oauth"]', 'src/routes/pair.ts: ["pair"]', 'src/routes/verify-bnet.ts: ["oauth"]']);
  });

  it("the check refuses a reservation without a day budget, or with a bucket list it cannot read", () => {
    expect(reservationBuckets('await reserveAttempts(t, c, g, ["invite"], k, l);').map(dayBudgeted)).toEqual([false]);
    expect(reservationBuckets("await reserveAttempts(t, c, g, buckets, k, l);").map(dayBudgeted)).toEqual([false]);
    expect(reservationBuckets('reservationCalls(g, ["pair"], k, now, l)').map(dayBudgeted)).toEqual([true]);
    expect(reservationBuckets('reserveAttempts(t, c, g, ["oauth", "invite"], k, l)')).toEqual([["oauth", "invite"]]);
  });
});
