// H-10a budget guard (G1-SLICES "H-10"; Kitguide Lead 2026-12-08 Q1 a, Q5 a, Q6 b): a test that fails closed, not a
// runtime switch. Pure arithmetic over docs/budget-rows.json (measured by test/integration/budget-rows.test.ts) and the
// named constants below; no D1, no network. It stands on its own: H-10b writes docs/budget.md from these constants.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { purgeCalls, PURGE_STATEMENTS } from "../../src/forget/purge.ts";
import { BEGIN_ROUTES, CALLBACK_ROUTES, PAIR_ROUTES, SIGNED_READ_ROUTES, SIGNED_ROUTES, START_ROUTES } from "../../src/index.ts";
import { STATIC_ASSETS } from "../../src/web.ts";
import { ROOT } from "../helpers.ts";

// Free limits (acceptance.txt "Trunk facts", fetched 2026-12-08). D1 Free, https://developers.cloudflare.com/d1/platform/pricing/:
// 5 million rows read and 100,000 rows written per day, reset at 00:00 UTC. Workers Free,
// https://developers.cloudflare.com/workers/platform/limits/: 100,000 requests per day.
const D1_FREE_ROWS_READ = 5_000_000;
const D1_FREE_ROWS_WRITTEN = 100_000;
const WORKERS_FREE_REQUESTS = 100_000;
// Thresholds: G1-SLICES "H-10" (reads, requests); WRITES_MAX_PCT is Kitguide Lead Q1 a (2026-12-08); combined worst day.
const READS_MAX_PCT = 5;
const WRITES_MAX_PCT = 25;
const REQUESTS_MAX_PCT = 20;
const COMBINED_MAX_PCT = 80;
// Simulation (G1-SLICES "H-10"; acceptance.txt "Design 2"): one guild of 24 members, one UTC day.
const MEMBERS = 24;
const SLOTS = 96; // one upload and one used-slot heartbeat per 15-minute slot (MODULE rule 7, ruling R4)
const OPENS = 24; // app opens: GET /v1/me and GET /v1/guild/addons each
const LOGINS = 2; // login start + linked-roles callback
const PAIRINGS = 1; // one new-PC pairing
const CONSENT_GRANTS = 2;
const KIT_CALLS = 10; // /kit per member
const FORGET_EVENTS = 2; // forget_log appends a day (hub-wide)
const CRON_TICKS = 96; // the 15-minute cron (src/forget/purge.ts SCHEDULED_CRON)
const LOGIN_CAP = 6; // callback logins per member per UTC day (Lead Q5 a; member migration 0010)
/** The /kit path's statements (discord/kit/kit.ts header): SELECTs only. */
const KIT_STATEMENTS = ["guildGet", "memberFindByLogin", "sectionListMember"];

interface Rows { rows_read: number; rows_written: number }
const JSON_ROWS = JSON.parse(readFileSync(join(ROOT, "docs/budget-rows.json"), "utf8")) as unknown;
/** The value at a "/"-separated path of docs/budget-rows.json (statement keys contain dots), or undefined. */
const at = (path: string): unknown => path.split("/").reduce<unknown>((o, k) => (o !== null && typeof o === "object" && Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined), JSON_ROWS);
function rows(path: string): Rows {
  const v = at(path) as Partial<Rows> | undefined;
  if (typeof v?.rows_read !== "number" || typeof v.rows_written !== "number") throw new Error(`docs/budget-rows.json: no rows at ${path}`);
  return { rows_read: v.rows_read, rows_written: v.rows_written };
}
const plus = (...r: Rows[]): Rows => ({ rows_read: r.reduce((s, x) => s + x.rows_read, 0), rows_written: r.reduce((s, x) => s + x.rows_written, 0) });
/** Percent of a Free limit, unrounded (asserted as is; logged to 2 decimals). */
const pct = (n: number, of: number) => (n / of) * 100;
/** The guild addon matrix priced for 24 sharers: none_sharing + 24 x (five_sharers - none_sharing) / 5, rounded up. */
const addons = (none = rows("guild_addons/none_sharing"), five = rows("guild_addons/five_sharers")): Rows =>
  ({ rows_read: Math.ceil(none.rows_read + (MEMBERS * (five.rows_read - none.rows_read)) / 5), rows_written: Math.ceil(none.rows_written + (MEMBERS * (five.rows_written - none.rows_written)) / 5) });
const UPLOAD = "uploads/route/paths/stored/request"; // the worst success path
const LOGIN_CALLBACK = "oauth_callbacks/login_linked_roles/request";

function normalDay() {
  // [rows per event, events per member per day, requests per event]
  const perMember: [Rows, number, number][] = [
    [rows(UPLOAD), SLOTS, 1],
    [rows("consent_and_heartbeat/heartbeat/paths/used_slot/request"), SLOTS, 1],
    [plus(rows("me/one_section"), addons()), OPENS, 2],
    [plus(rows("oauth_starts/login_start/request"), rows(LOGIN_CALLBACK)), LOGINS, 2],
    [rows("device_pairs/replace_device/request"), PAIRINGS, 1],
    [rows("consent_and_heartbeat/consent_grant/paths/first_grant/request"), CONSENT_GRANTS, 1],
    [plus(...KIT_STATEMENTS.map((s) => rows(`statements/members.${s}`))), KIT_CALLS, 1],
  ];
  // The cron: every tick runs the purge batch (src/forget/purge.ts purgeCalls), each statement at the most any of them reads.
  const cronRead = CRON_TICKS * PURGE_STATEMENTS * Math.max(...purgeCalls().map(([s]) => rows(`statements/members.${s}`).rows_read));
  const forget = rows("statements/forget_log.appendForgetEvent");
  return {
    read: MEMBERS * perMember.reduce((s, [r, n]) => s + r.rows_read * n, 0) + FORGET_EVENTS * forget.rows_read + cronRead,
    written: MEMBERS * perMember.reduce((s, [r, n]) => s + r.rows_written * n, 0) + FORGET_EVENTS * forget.rows_written,
    requests: MEMBERS * perMember.reduce((s, [, n, q]) => s + n * q, 0) + FORGET_EVENTS + CRON_TICKS,
  };
}

const [UNTHROTTLED, ADMITTED, ATTACK] = ["unthrottled: priced per request", "limiter-admitted (attack_day)", "attack_day/every_day_cap_at_worst_path"];
/** Every mounted route: how it is priced, then the docs/budget-rows.json paths that price it. */
const PRICE: Readonly<Record<string, readonly string[]>> = {
  "POST /v1/admin/invites": [UNTHROTTLED, "signed_writes/invite/request"],
  "POST /v1/admin/approve": [UNTHROTTLED, "signed_writes/approve/request"],
  "POST /v1/upload": ["throttled: upload slot", UPLOAD],
  "POST /v1/consent/grant": [UNTHROTTLED, "consent_and_heartbeat/consent_grant/paths/first_grant/request"],
  "POST /v1/heartbeat": ["throttled: upload slot", "consent_and_heartbeat/heartbeat/paths/used_slot/request"],
  "POST /v1/consent/revoke": [UNTHROTTLED, "consent_revoke/paths/first_revoke/request"],
  "POST /v1/me/forget": [UNTHROTTLED, "statements/members.memberForget", "statements/forget_log.appendForgetEvent"],
  "POST /v1/admin/members/remove": [UNTHROTTLED, "statements/members.memberForget", "statements/forget_log.appendForgetEvent"],
  "POST /v1/admin/freeze": [UNTHROTTLED, "signed_writes/freeze/request"],
  "POST /v1/admin/unfreeze": [UNTHROTTLED, "signed_writes/unfreeze/request"],
  "POST /v1/verify/bnet/claim": [UNTHROTTLED, "signed_writes/approve/request", "statements/members.characterClaimPut", "statements/members.characterClaimDrop"],
  "POST /v1/verify/bnet/unlink": [UNTHROTTLED, "signed_writes/approve/request", "statements/members.characterClaimForget"],
  "POST /v1/admin/characters/decide": [UNTHROTTLED, "signed_writes/approve/request", "statements/members.characterClaimList", "statements/members.characterClaimKey", "statements/members.characterClaimDecide"],
  "POST /v1/verify/bnet/start": [UNTHROTTLED, "signed_writes/approve/request"],
  "POST /v1/enroll/start": [ADMITTED, "oauth_starts/enroll_start/request", ATTACK],
  "POST /v1/login/start": [ADMITTED, "oauth_starts/login_start/request", ATTACK],
  "GET /v1/enroll/begin": [ADMITTED, "oauth_starts/enroll_start/request", ATTACK],
  "GET /v1/login/begin": [ADMITTED, "oauth_starts/login_start/request", ATTACK],
  "GET /v1/verify/bnet/begin": [ADMITTED, "oauth_starts/login_start/request", ATTACK],
  "GET /v1/verify/bnet/callback": [UNTHROTTLED, "statements/members.tombstoneAdd", "statements/members.guildGet", "statements/members.memberGet", "statements/members.characterClaimList", "statements/members.characterClaimKey", "statements/members.characterClaimVerify", "statements/members.characterClaimVerifyRejected", "statements/members.auditInsert"],
  "GET /v1/oauth/callback": ["throttled: login day", LOGIN_CALLBACK, "oauth_callbacks/enroll_linked_roles/request"],
  "POST /v1/devices/pair": [ADMITTED, "device_pairs/replace_device/request", ATTACK],
  "GET /v1/devices/me": ["reads only", "device_me/active"],
  "GET /v1/me": ["reads only", "me/one_section"],
  "GET /v1/guild/addons": ["reads only", "guild_addons/five_sharers"],
  "GET /v1/me/characters": ["reads only", "statements/members.guildGet", "statements/members.memberGet", "statements/members.characterClaimList"],
  "GET /v1/admin/characters": ["reads only", "statements/members.deviceFind", "statements/members.guildGet", "statements/members.memberGet", "statements/members.characterClaimGuild"],
  "POST /discord/interactions": ["reads only", ...KIT_STATEMENTS.map((s) => `statements/members.${s}`)],
  "GET /health": ["no-d1"], "GET /consent/": ["no-d1"], "GET /oauth-callback/": ["no-d1"], "GET /tokens.css": ["no-d1"],
};

describe("budget guard (Free tier: D1 Free and Workers Free only)", () => {
  it("a normal 24-member day stays under 5% of rows read, 25% of rows written and 20% of requests", () => {
    const d = normalDay();
    console.log(`budget: normal day: rows read ${d.read} (${pct(d.read, D1_FREE_ROWS_READ).toFixed(2)}%), rows written ${d.written} (${pct(d.written, D1_FREE_ROWS_WRITTEN).toFixed(2)}%), requests ${d.requests} (${pct(d.requests, WORKERS_FREE_REQUESTS).toFixed(2)}%)`);
    expect(pct(d.read, D1_FREE_ROWS_READ)).toBeLessThan(READS_MAX_PCT);
    expect(pct(d.written, D1_FREE_ROWS_WRITTEN)).toBeLessThan(WRITES_MAX_PCT);
    expect(pct(d.requests, WORKERS_FREE_REQUESTS)).toBeLessThan(REQUESTS_MAX_PCT);
  });

  it("the member-activity ceiling (every throttle at its cap) stays under 25%, and with the 3-guild attack day at most 80%", () => {
    const ceiling = MEMBERS * (SLOTS * rows(UPLOAD).rows_written + LOGIN_CAP * rows(LOGIN_CALLBACK).rows_written);
    const attack = at(`${ATTACK}/rows_written`);
    expect([at(`${ATTACK}/guilds`), typeof attack]).toEqual([3, "number"]);
    const combined = ceiling + Number(attack);
    console.log(`budget: ceiling ${ceiling} rows written (${pct(ceiling, D1_FREE_ROWS_WRITTEN).toFixed(2)}%); with attack day ${String(attack)}: ${combined} (${pct(combined, D1_FREE_ROWS_WRITTEN).toFixed(2)}%)`);
    expect(pct(ceiling, D1_FREE_ROWS_WRITTEN)).toBeLessThan(WRITES_MAX_PCT);
    expect(pct(combined, D1_FREE_ROWS_WRITTEN)).toBeLessThanOrEqual(COMBINED_MAX_PCT);
  });

  it("the 20.7% fact: the worst upload is still 9 rows, so 24 members x 96 slots write 20,736 rows", () => {
    expect(at("uploads/rows_written_ceiling/measured_worst")).toEqual({ path: "stored", rows_written: 9 });
    expect(rows(UPLOAD).rows_written).toBe(9);
    expect(MEMBERS * SLOTS * rows(UPLOAD).rows_written).toBe(20_736);
    expect(pct(20_736, D1_FREE_ROWS_WRITTEN)).toBeCloseTo(20.74, 2);
  });

  it("no mounted route without a price: the PRICE map is exactly the mounted routes, and every cited path resolves", () => {
    const tables = [SIGNED_ROUTES, START_ROUTES, BEGIN_ROUTES, CALLBACK_ROUTES, PAIR_ROUTES, SIGNED_READ_ROUTES];
    const mounted = [...tables.flatMap((t) => Object.entries(t).map(([p, [m]]) => `${m} ${p}`)), "GET /health", "POST /discord/interactions", ...Object.keys(STATIC_ASSETS).map((p) => `GET ${p}`)];
    expect(Object.keys(PRICE).sort()).toEqual(mounted.sort());
    for (const [route, [how, ...paths]] of Object.entries(PRICE)) {
      expect([route, how]).toEqual([route, expect.stringMatching(/^(no-d1|reads only|limiter-admitted \(attack_day\)|throttled: (upload slot|login day)|unthrottled: priced per request)$/)]);
      expect([route, paths.length > 0]).toEqual([route, how !== "no-d1"]);
      for (const p of paths) expect([route, p, typeof at(p)]).toEqual([route, p, "object"]);
      if (how === "reads only") for (const p of paths) expect([route, p, rows(p).rows_written]).toEqual([route, p, 0]);
    }
  });
});

// H-10b case e (doc parity), appended: cases a to d stay as they are. Case a's numbers come from normalDay(); case b logs its inline ceiling, which this wrapper (installed at collection, before any case runs) keeps, so e reads b's own result, not a second copy.
const [LOGGED, consoleLog]: [string[], typeof console.log] = [[], console.log];
console.log = (...args: unknown[]) => { LOGGED.push(args.map(String).join(" ")); consoleLog(...args); };
const n = (x: number) => x.toLocaleString("en-US");
const [PRICING, D1_LIMITS, WORKERS_LIMITS] = ["https://developers.cloudflare.com/d1/platform/pricing/", "https://developers.cloudflare.com/d1/platform/limits/", "https://developers.cloudflare.com/workers/platform/limits/"];
/** [limit, Free plan, source]: each a row of the doc's limits table. */
const FREE_LIMITS = [["D1 rows read", `${n(D1_FREE_ROWS_READ)} (5 million) per day`, PRICING], ["D1 rows written", `${n(D1_FREE_ROWS_WRITTEN)} per day`, PRICING], ["D1 total storage", "5 GB", PRICING],
  ["D1 databases", "10 databases", PRICING], ["D1 database size", "500 MB per database", D1_LIMITS], ["D1 Time Travel", "7 days", D1_LIMITS], ["D1 queries", "50 queries per Worker invocation (a batch counts as one)", D1_LIMITS],
  ["Workers requests", `${n(WORKERS_FREE_REQUESTS)} per day`, WORKERS_LIMITS], ["Workers CPU time", "10 ms per HTTP request and per cron trigger", WORKERS_LIMITS], ["Workers memory", "128 MB", WORKERS_LIMITS], ["Workers subrequests", "50 subrequests per request", WORKERS_LIMITS], ["Workers cron triggers", "5 cron triggers per account", WORKERS_LIMITS]];
/** [assumption, count, row-cost cell, cost]: each a row of the doc's assumptions table; a count-only row has no cost. A cron tick is case a's: the purge batch, each statement at the most any reads, no rows written. */
const PURGE_MAX = purgeCalls().map(([s]) => `statements/members.${s}`).reduce((a, b) => (rows(b).rows_read > rows(a).rows_read ? b : a));
const ASSUMED: [string, number, string?, Rows?][] = [["Members (one guild, one UTC day)", MEMBERS], ["Callback logins per member at the throttle cap (ceiling only)", LOGIN_CAP],
  ...([["Upload slots per member", SLOTS, UPLOAD], ["Used-slot heartbeats per member", SLOTS, "consent_and_heartbeat/heartbeat/paths/used_slot/request"], ["App opens per member: my sharing", OPENS, "me/one_section"],
    ["Logins per member: start", LOGINS, "oauth_starts/login_start/request"], ["Logins per member: linked-role callback", LOGINS, LOGIN_CALLBACK], ["New-PC pairings per member", PAIRINGS, "device_pairs/replace_device/request"],
    ["Consent grants per member", CONSENT_GRANTS, "consent_and_heartbeat/consent_grant/paths/first_grant/request"], ["Forget events per day (hub-wide)", FORGET_EVENTS, "statements/forget_log.appendForgetEvent"],
    ...KIT_STATEMENTS.map((s) => [`/kit calls per member: ${s}`, KIT_CALLS, `statements/members.${s}`])] as [string, number, string][]).map(([a, c, p]): [string, number, string, Rows] => [a, c, `\`${p}\``, rows(p)]),
  ["App opens per member: guild matrix", OPENS, "`guild_addons/none_sharing` and `guild_addons/five_sharers`, priced for 24 sharers", addons()],
  ["Cron ticks per day (every 15 minutes)", CRON_TICKS, `${PURGE_STATEMENTS} purge statements (\`src/forget/purge.ts\` purgeCalls), each at the most any reads: \`${PURGE_MAX}\``, { rows_read: PURGE_STATEMENTS * rows(PURGE_MAX).rows_read, rows_written: 0 }]];

describe("docs/budget.md (H-10b)", () => {
  it("e: carries the Free limits, sources, fetch date, thresholds, assumptions and the results cases a to c computed", () => {
    try {
      const doc = readFileSync(join(ROOT, "docs/budget.md"), "utf8").replace(/\r\n/g, "\n");
      const row = (...cells: (string | number)[]) => expect(doc).toContain(`| ${cells.join(" | ")} |`);
      for (const s of ["(fetched 2026-12-08)", "The daily limits reset at 00:00 UTC."]) expect(doc).toContain(s);
      for (const limit of FREE_LIMITS) row(...limit);
      for (const [a, c, cell, cost] of ASSUMED) row(a, c, ...(cost ? [cell ?? "", cost.rows_read, cost.rows_written] : []));
      const b = /^budget: ceiling (\d+) rows written .*; with attack day (\d+): (\d+) /.exec(LOGGED.find((l) => l.startsWith("budget: ceiling")) ?? "");
      expect(b, "case e reads case b's logged ceiling: run the whole file").not.toBeNull();
      const [ceiling = NaN, attack = NaN, combined = NaN] = (b ?? []).slice(1).map(Number);
      const [d, fact] = [normalDay(), MEMBERS * SLOTS * rows(UPLOAD).rows_written]; // case c pins this product at 20,736
      expect(ASSUMED.reduce((t, [a, c, , cost]) => { const k = cost && !a.includes("(ceiling only)") ? c * (a.includes("per member") ? MEMBERS : 1) : 0; return { read: t.read + k * (cost?.rows_read ?? 0), written: t.written + k * (cost?.rows_written ?? 0) }; }, { read: 0, written: 0 }), "the assumptions table reproduces case a's day totals").toEqual({ read: d.read, written: d.written });
      for (const [label, x, of, threshold] of [["Rows read, normal day", d.read, D1_FREE_ROWS_READ, `< ${READS_MAX_PCT}%`], ["Rows written, normal day", d.written, D1_FREE_ROWS_WRITTEN, `< ${WRITES_MAX_PCT}%`],
        ["Requests, normal day", d.requests, WORKERS_FREE_REQUESTS, `< ${REQUESTS_MAX_PCT}%`], ["Rows written, member-activity ceiling", ceiling, D1_FREE_ROWS_WRITTEN, `< ${WRITES_MAX_PCT}%`],
        ["Rows written, 3-guild attack day (H-04 bound)", attack, D1_FREE_ROWS_WRITTEN, "<= 50%"], ["Rows written, ceiling plus attack day", combined, D1_FREE_ROWS_WRITTEN, `<= ${COMBINED_MAX_PCT}%`],
        [`Rows written, uploads alone (${MEMBERS} x ${SLOTS} x ${rows(UPLOAD).rows_written} rows)`, fact, D1_FREE_ROWS_WRITTEN, "none"]] as const) row(label, n(x), `${pct(x, of).toFixed(1)}%`, threshold);
      for (const [route, [how, ...paths]] of Object.entries(PRICE)) if (how === UNTHROTTLED) row(`\`${route}\``, paths.map((x) => `\`${x}\``).join(", "));
    } finally {
      console.log = consoleLog;
    }
  });
});
