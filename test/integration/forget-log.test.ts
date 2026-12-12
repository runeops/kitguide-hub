// forget_log is insert-only (H-03 packet decision 7): the database refuses UPDATE, DELETE, REPLACE and
// upsert, and src/forget/log.ts exposes one append and (H-07a, option B) one SELECT-only lookup. There is no trim.
// H-07a (forget_log migration 0002; Kitguide Lead Q1 conditions (a) and (b)): a nullable consent_group column, NULL
// for a full-member forget or a catalog key for one group turned off. Additive only: 0001's rows survive with NULL,
// an INSERT that does not name the column still works, and the append-only triggers still hold. The column CHECK and
// appendForgetEvent both refuse a hub member or guild id (32 lowercase hex), a Discord ID (digits) and a JSON body.
import { cpSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { applyMigrations, MIGRATION_DIRS } from "../../scripts/apply-migrations.mjs";
import * as log from "../../src/forget/log.ts";
import { assertCompletedNotBeforeRequest, healAt, ORPHAN_GRACE_MS, planCycles, RESTORE_GRACE_MS, summaryEvents, type PlanEvent } from "../../src/forget/replay.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { bytes, localD1s, newId, sqlError, type LocalD1s } from "../helpers-d1.ts";
import { tempDir } from "../helpers.ts";
import { migrationsAfter } from "../helpers-migrations.ts";

let d1: LocalD1s;
const receiptId = newId();
const ev = () => ({ receiptId, guildKeyHash: bytes(32), memberKeyHash: bytes(32), action: "requested" as const, at: 1_800_000_000_000 });
const snapshot = async () => (await d1.forgetLog.prepare("SELECT event_id, receipt_id, action, at, consent_group FROM forget_event ORDER BY event_id").all()).results;

beforeAll(async () => {
  d1 = await localD1s();
  await log.appendForgetEvent(d1.forgetLog, ev());
  await log.appendForgetEvent(d1.forgetLog, { ...ev(), action: "completed", at: 1_800_000_000_500 });
});
afterAll(() => d1?.dispose());

/** Values that are not a catalog key: a hub member or guild id, a Discord ID, JSON bodies, and other off-shape text. */
const NOT_A_KEY: readonly (readonly [string, string])[] = [
  ["a hub member id (32 lowercase hex, letters first)", `${"abcdef".repeat(5)}ab`],
  ["a hub member id (32 lowercase hex, digit first)", newId()],
  ["a Discord ID (digits)", fakeSnowflake()],
  ["a JSON object body", JSON.stringify({ kind: "addons.inventory", entries: [] })],
  ["a JSON string body", JSON.stringify("addons.inventory")],
  ["an empty string", ""],
  ["upper case", "Addons.inventory"],
  ["a trailing dot", "addons."],
  ["an empty segment", "addons..inventory"],
  ["a segment starting with a digit", "addons.1nventory"],
  ["a space", "addons inventory"],
  ["too long (132 chars)", `a${".b".repeat(65)}x`],
];

describe("forget_log", () => {
  it("appends events", async () => {
    expect((await snapshot()).map((r) => r.action)).toEqual(["requested", "completed"]);
  });

  it.each([
    ["UPDATE", "UPDATE forget_event SET action = 'verified'"],
    ["UPDATE one row", "UPDATE forget_event SET at = 0 WHERE event_id = 1"],
    ["UPDATE of the H-07a consent_group", "UPDATE forget_event SET consent_group = 'addons.inventory' WHERE event_id = 1"],
    ["DELETE", "DELETE FROM forget_event"],
    ["DELETE one row", "DELETE FROM forget_event WHERE event_id = 1"],
    ["INSERT OR REPLACE over an event", "INSERT OR REPLACE INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0)"],
    ["REPLACE over an event", "REPLACE INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0)"],
    ["REPLACE over an event, naming consent_group", "REPLACE INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at, consent_group) VALUES (1, ?, ?, ?, 'verified', 0, 'addons.inventory')"],
    ["upsert over an event", "INSERT INTO forget_event (event_id, receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (1, ?, ?, ?, 'verified', 0) ON CONFLICT (event_id) DO UPDATE SET at = 0"],
  ])("refuses %s and leaves the log unchanged (after migration 0002 too)", async (_name, sql) => {
    const before = await snapshot();
    const binds = sql.includes("?") ? [receiptId, bytes(32), bytes(32)] : [];
    expect(await sqlError(d1.forgetLog, sql, ...binds)).toMatch(/forget_log is append-only/);
    expect(await snapshot()).toEqual(before);
  });

  it("log.ts exposes one append and (H-07a, option B; H-07b; H-07c) three SELECT-only lookups and replay's SQL builder; none can UPDATE or DELETE", () => {
    const fns = Object.entries(log).filter(([, v]) => typeof v === "function").map(([k]) => k).sort();
    expect(fns).toEqual(["appendForgetEvent", "latestGroupEvent", "latestMemberEvent", "memberCycleSummary", "memberCycleSummarySql"]);
    // H-07c: replay's read, for 1..MEMBER_EVENTS_MAX_MEMBERS member hashes: one SELECT per chunk (the cycle summary).
    for (const n of [1, log.MEMBER_EVENTS_MAX_MEMBERS]) {
      expect(log.memberCycleSummarySql(n)).toMatch(/^SELECT /);
      expect(log.memberCycleSummarySql(n)).not.toMatch(/\b(INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|PRAGMA|ATTACH)\b|;/i);
    }
    expect(log.LATEST_MEMBER_EVENT_SQL).toMatch(/^SELECT receipt_id, action, at FROM forget_event WHERE member_key_hash = \? AND guild_key_hash = \? AND consent_group IS NULL ORDER BY event_id DESC LIMIT 1$/);
    expect(log.LATEST_MEMBER_EVENT_SQL).not.toMatch(/\b(INSERT|UPDATE|DELETE|REPLACE)\b|;/);
    expect(log.APPEND_SQL).toMatch(/^INSERT INTO forget_event \(/);
    expect(log.APPEND_SQL).not.toMatch(/\b(UPDATE|DELETE|REPLACE|OR)\b/);
    expect(log.LATEST_GROUP_EVENT_SQL).toMatch(/^SELECT receipt_id, action, at FROM forget_event WHERE member_key_hash = \? AND guild_key_hash = \? AND consent_group = \? ORDER BY event_id DESC LIMIT 1$/);
    expect(log.LATEST_GROUP_EVENT_SQL).not.toMatch(/\b(INSERT|UPDATE|DELETE|REPLACE)\b|;/);
  });

  it("latestMemberEvent (H-07b): the newest full-member event (consent_group NULL) of one guild hash and member hash, or null; group-offs, other members and other guilds do not count; it writes nothing", async () => {
    const gh = bytes(32);
    const mh = bytes(32);
    const key = { guildKeyHash: gh, memberKeyHash: mh };
    expect(await log.latestMemberEvent(d1.forgetLog, key)).toBeNull();
    const ids = [newId(), newId()];
    await log.appendForgetEvent(d1.forgetLog, { receiptId: ids[0] ?? "", guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: 1_800_000_000_000, consentGroup: null });
    expect(await log.latestMemberEvent(d1.forgetLog, key)).toEqual({ receiptId: ids[0], action: "requested", at: 1_800_000_000_000 });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: ids[1] ?? "", guildKeyHash: gh, memberKeyHash: mh, action: "completed", at: 1_800_000_000_002 });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: 1_800_000_000_003, consentGroup: "addons.inventory" });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: bytes(32), action: "requested", at: 1_800_000_000_003 });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: bytes(32), memberKeyHash: mh, action: "requested", at: 1_800_000_000_003 });
    const before = await snapshot();
    expect(await log.latestMemberEvent(d1.forgetLog, key)).toEqual({ receiptId: ids[1], action: "completed", at: 1_800_000_000_002 });
    expect(await snapshot()).toEqual(before);
    await expect(log.latestMemberEvent(d1.forgetLog, { guildKeyHash: gh, memberKeyHash: new Uint8Array(31) })).rejects.toThrow(TypeError);
  });

  it("latestGroupEvent: the newest event of one guild hash, member hash and group, or null; other groups, members and full forgets do not count; it writes nothing", async () => {
    const gh = bytes(32);
    const mh = bytes(32);
    const key = { guildKeyHash: gh, memberKeyHash: mh, consentGroup: "addons.inventory" };
    expect(await log.latestGroupEvent(d1.forgetLog, key)).toBeNull();
    const ids = [newId(), newId()];
    await log.appendForgetEvent(d1.forgetLog, { receiptId: ids[0] ?? "", guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: 1_800_000_000_000, consentGroup: "addons.inventory" });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: ids[1] ?? "", guildKeyHash: gh, memberKeyHash: mh, action: "completed", at: 1_800_000_000_000, consentGroup: "addons.inventory" });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: 1_800_000_000_001, consentGroup: "addons.other" });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: 1_800_000_000_001 });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: bytes(32), action: "requested", at: 1_800_000_000_001, consentGroup: "addons.inventory" });
    await log.appendForgetEvent(d1.forgetLog, { receiptId: newId(), guildKeyHash: bytes(32), memberKeyHash: mh, action: "requested", at: 1_800_000_000_001, consentGroup: "addons.inventory" });
    const before = await snapshot();
    expect(await log.latestGroupEvent(d1.forgetLog, key)).toEqual({ receiptId: ids[1], action: "completed", at: 1_800_000_000_000 });
    expect(await snapshot()).toEqual(before);
  });

  it("latestGroupEvent refuses a malformed key (a raw id as the group, a short hash, a full-forget null) before touching the database", async () => {
    const calls: string[] = [];
    const spy = { prepare: (sql: string) => (calls.push(sql), d1.forgetLog.prepare(sql)), batch: d1.forgetLog.batch.bind(d1.forgetLog) };
    const key = { guildKeyHash: bytes(32), memberKeyHash: bytes(32), consentGroup: "addons.inventory" };
    for (const bad of [{ ...key, consentGroup: newId() }, { ...key, consentGroup: null as unknown as string }, { ...key, guildKeyHash: bytes(31) }, { ...key, memberKeyHash: newId() as unknown as Uint8Array }]) {
      await expect(log.latestGroupEvent(spy, bad)).rejects.toThrow(TypeError);
    }
    expect(calls).toEqual([]);
  });

  it("refuses malformed events before touching the database", async () => {
    const before = await snapshot();
    const bad = [
      { ...ev(), receiptId: "123456789012345678" },
      { ...ev(), memberKeyHash: bytes(31) },
      { ...ev(), guildKeyHash: "a".repeat(32) as unknown as Uint8Array },
      { ...ev(), action: "deleted" as never },
      { ...ev(), at: -1 },
      { ...ev(), consentGroup: 7 as unknown as string },
    ];
    for (const e of bad) await expect(log.appendForgetEvent(d1.forgetLog, e)).rejects.toThrow(TypeError);
    expect(await snapshot()).toEqual(before);
  });
});

describe("forget_log migration 0002: consent_group (H-07a)", () => {
  const insertSql = "INSERT INTO forget_event (receipt_id, guild_key_hash, member_key_hash, action, at, consent_group) VALUES (?, ?, ?, 'completed', 1800000000000, ?)";

  it("events appended without a consent group (the earlier call sites) hold NULL: a full-member forget", async () => {
    expect((await snapshot()).slice(0, 2).map((r) => r.consent_group)).toEqual([null, null]);
  });

  it("an INSERT that does not name consent_group still succeeds and stores NULL", async () => {
    const id = newId();
    expect(await sqlError(d1.forgetLog, "INSERT INTO forget_event (receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (?, ?, ?, 'requested', 0)", id, bytes(32), bytes(32))).toBeNull();
    expect((await d1.forgetLog.prepare("SELECT consent_group FROM forget_event WHERE receipt_id = ?").bind(id).all()).results).toEqual([{ consent_group: null }]);
  });

  it("the CHECK takes NULL and a catalog key (addons.inventory, a one-segment key, a 4-segment key)", async () => {
    for (const v of [null, "addons.inventory", "addons", "a.b_c.d1.e"]) expect([v, await sqlError(d1.forgetLog, insertSql, newId(), bytes(32), bytes(32), v)]).toEqual([v, null]);
  });

  it.each(NOT_A_KEY)("the CHECK refuses %s and nothing is written", async (_what, v) => {
    const before = await snapshot();
    expect(await sqlError(d1.forgetLog, insertSql, newId(), bytes(32), bytes(32), v)).toMatch(/CHECK constraint failed/);
    expect(await snapshot()).toEqual(before);
  });

  it("appendForgetEvent takes null, undefined (left out) and a catalog key, and stores them", async () => {
    const ids = [newId(), newId(), newId()];
    await log.appendForgetEvent(d1.forgetLog, { ...ev(), receiptId: ids[0] ?? "", action: "completed", consentGroup: "addons.inventory" });
    await log.appendForgetEvent(d1.forgetLog, { ...ev(), receiptId: ids[1] ?? "", consentGroup: null });
    await log.appendForgetEvent(d1.forgetLog, { ...ev(), receiptId: ids[2] ?? "" });
    const got = [];
    for (const id of ids) got.push((await d1.forgetLog.prepare("SELECT action, consent_group FROM forget_event WHERE receipt_id = ?").bind(id).all()).results);
    expect(got).toEqual([[{ action: "completed", consent_group: "addons.inventory" }], [{ action: "requested", consent_group: null }], [{ action: "requested", consent_group: null }]]);
  });

  it.each(NOT_A_KEY)("appendForgetEvent refuses %s before touching the database (TypeError, no value echoed)", async (_what, v) => {
    const before = await snapshot();
    const e = await log.appendForgetEvent(d1.forgetLog, { ...ev(), receiptId: newId(), consentGroup: v }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(TypeError);
    if (v.length >= 6) expect((e as Error).message).not.toContain(v);
    expect(await snapshot()).toEqual(before);
  });

  it("is additive: a forget_log at 0001 with events takes 0002; every earlier event survives unchanged with consent_group NULL, and the append-only triggers still hold", async () => {
    const only0001 = tempDir();
    cpSync(MIGRATION_DIRS.forget_log, only0001, { recursive: true });
    for (const name of migrationsAfter(MIGRATION_DIRS.forget_log, 1)) rmSync(join(only0001, name));
    const fresh = await localD1s(false);
    try {
      expect(await applyMigrations(fresh.forgetLog as never, only0001)).toEqual(["0001_init.sql"]);
      const old = "INSERT INTO forget_event (receipt_id, guild_key_hash, member_key_hash, action, at) VALUES (?, ?, ?, ?, ?)";
      for (const [action, at] of [["requested", 1], ["completed", 2], ["verified", 3]] as const) await fresh.forgetLog.prepare(old).bind(newId(), bytes(32), bytes(32), action, at).run();
      const cols = "event_id, receipt_id, hex(guild_key_hash) AS g, hex(member_key_hash) AS m, action, at";
      const before = (await fresh.forgetLog.prepare(`SELECT ${cols} FROM forget_event ORDER BY event_id`).all()).results;
      expect(await applyMigrations(fresh.forgetLog as never, MIGRATION_DIRS.forget_log)).toEqual(migrationsAfter(MIGRATION_DIRS.forget_log, 1));
      const after = (await fresh.forgetLog.prepare(`SELECT ${cols}, consent_group FROM forget_event ORDER BY event_id`).all()).results;
      expect(after).toEqual(before.map((r) => ({ ...r, consent_group: null })));
      expect(await sqlError(fresh.forgetLog, "UPDATE forget_event SET consent_group = 'addons.inventory'")).toMatch(/forget_log is append-only/);
      expect(await sqlError(fresh.forgetLog, "DELETE FROM forget_event")).toMatch(/forget_log is append-only/);
      expect(await applyMigrations(fresh.forgetLog as never, MIGRATION_DIRS.forget_log)).toEqual([]);
    } finally {
      await fresh.dispose();
    }
  });
});

describe("memberCycleSummary (H-07c, Fable round 3 re-plan Medium (ii)): one SELECT per chunk", () => {
  it("SQL shape pinned: SELECT only, one guild hash, n member hashes and a limit as its only binds, LIMIT MEMBER_SUMMARY_CAP", async () => {
    expect(log.memberCycleSummarySql(2)).toBe(
      "SELECT s.member_key_hash, s.consent_group, s.first_id, s.completed_at, e.action AS latest_action, e.at AS latest_at FROM (" +
        "SELECT member_key_hash, consent_group, MIN(event_id) AS first_id, MAX(event_id) AS last_id, MAX(CASE WHEN action = 'completed' THEN at END) AS completed_at " +
        "FROM forget_event WHERE guild_key_hash = ? AND member_key_hash IN (?, ?) AND action IN ('requested', 'completed') GROUP BY member_key_hash, consent_group" +
        ") AS s JOIN forget_event AS e ON e.event_id = s.last_id ORDER BY s.first_id LIMIT ?",
    );
    for (const n of [1, 7, log.MEMBER_EVENTS_MAX_MEMBERS]) expect(log.memberCycleSummarySql(n).split("?").length - 1).toBe(n + 2);
    for (const n of [0, log.MEMBER_EVENTS_MAX_MEMBERS + 1, 1.5]) expect(() => log.memberCycleSummarySql(n)).toThrow(TypeError);
    expect(log.MEMBER_SUMMARY_CAP).toBeLessThanOrEqual(1000);
    // The binds, recorded: the guild hash, the member hashes (32 bytes each), then the cap. `.all()` only.
    const seen: { sql: string; binds: unknown[]; via: string }[] = [];
    const wrap = (sql: string, binds: unknown[]): ReturnType<typeof d1.forgetLog.prepare> => ({
      bind: (...v) => wrap(sql, v),
      run: () => Promise.reject(new Error("no run")),
      all: () => (seen.push({ sql, binds, via: "all" }), d1.forgetLog.prepare(sql).bind(...(binds as never[])).all()) as never,
    });
    const spy = { prepare: (sql: string) => wrap(sql, []), batch: () => Promise.reject(new Error("no batch")) };
    const before = await snapshot();
    expect(await log.memberCycleSummary(spy, bytes(32), [bytes(32), bytes(32), bytes(32)])).toEqual([]);
    expect(await snapshot()).toEqual(before);
    expect(seen.map((x) => [x.via, x.sql])).toEqual([["all", log.memberCycleSummarySql(3)]]);
    const binds = seen[0]?.binds ?? [];
    expect(binds.slice(0, 4).every((b) => b instanceof Uint8Array && b.byteLength === 32)).toBe(true);
    expect(binds.slice(4)).toEqual([log.MEMBER_SUMMARY_CAP]);
    // Malformed keys are refused before any statement.
    await expect(log.memberCycleSummary(spy, bytes(31), [bytes(32)])).rejects.toThrow(TypeError);
    await expect(log.memberCycleSummary(spy, bytes(32), [bytes(32), newId() as unknown as Uint8Array])).rejects.toThrow(TypeError);
    expect(seen.length).toBe(1);
  });

  it("fails closed: a result that reaches MEMBER_SUMMARY_CAP rows throws (never a partial plan), as does an unexpected row", async () => {
    const row = { member_key_hash: bytes(32), consent_group: null, first_id: 1, completed_at: 5, latest_action: "completed", latest_at: 5 };
    const fake = (rows: unknown[]) => ({ prepare: () => ({ bind: () => ({ all: () => Promise.resolve({ results: rows, success: true, meta: {} }), run: () => Promise.reject(new Error("no run")) }) }), batch: () => Promise.reject(new Error("no batch")) }) as never;
    expect(await log.memberCycleSummary(fake(Array.from({ length: log.MEMBER_SUMMARY_CAP - 1 }, () => row)), bytes(32), [bytes(32)])).toHaveLength(log.MEMBER_SUMMARY_CAP - 1);
    await expect(log.memberCycleSummary(fake(Array.from({ length: log.MEMBER_SUMMARY_CAP }, () => row)), bytes(32), [bytes(32)])).rejects.toThrow(/reached its cap/);
    for (const bad of [{ ...row, latest_action: "verified" }, { ...row, consent_group: newId() }, { ...row, member_key_hash: bytes(31) }, { ...row, completed_at: null }, { ...row, latest_at: "5" }]) {
      await expect(log.memberCycleSummary(fake([bad]), bytes(32), [bytes(32)])).rejects.toThrow(/unexpected summary row/);
    }
  });

  it("property: planCycles on the summary equals planCycles on the full history, over random histories (NULL and keyed groups, out-of-order times, interleaved replayed/verified, other guilds), at the cron's grace and at restore-replay's zero grace; at both, no orphan is due before its own time and a heal's completed is never older than its requested", { timeout: 60_000 }, async () => {
    // A seeded generator, so a failure names a reproducible history.
    let seed = 0x5eed_07c;
    const rand = (n: number) => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (((t ^ (t >>> 14)) >>> 0) % n);
    };
    const GROUPS = [null, "addons.inventory", "addons.other"] as const;
    const ACTIONS = ["requested", "completed", "requested", "completed", "replayed", "verified"] as const;
    const base = 1_800_000_000_000;
    const MIN = 60_000;
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    for (let round = 0; round < 60; round++) {
      const gh = bytes(32);
      const members = Array.from({ length: 1 + rand(3) }, () => bytes(32));
      const quiet = bytes(32);
      const stmts = [];
      const n = rand(24);
      for (let i = 0; i < n; i++) {
        const member = members[rand(members.length)] ?? quiet;
        const other = rand(8) === 0;
        stmts.push(d1.forgetLog.prepare(log.APPEND_SQL).bind(newId(), other ? bytes(32) : gh, member, ACTIONS[rand(ACTIONS.length)] ?? "requested", base + (rand(41) - 20) * MIN, GROUPS[rand(GROUPS.length)] ?? null));
      }
      if (stmts.length) await d1.forgetLog.batch(stmts);
      const full = (await d1.forgetLog.prepare("SELECT lower(hex(member_key_hash)) AS m, consent_group, action, at FROM forget_event WHERE guild_key_hash = ? ORDER BY event_id").bind(gh).all<{ m: string; consent_group: string | null; action: PlanEvent["action"]; at: number }>()).results;
      const summary = await log.memberCycleSummary(d1.forgetLog, gh, [...members, quiet]);
      expect(summary.length).toBeLessThanOrEqual(members.length * GROUPS.length);
      for (const m of [...members, quiet]) {
        const history: PlanEvent[] = full.filter((e) => e.m === hex(m)).map((e) => ({ consentGroup: e.consent_group, action: e.action, at: e.at }));
        const mine = summary.filter((c) => hex(c.memberKeyHash) === hex(m));
        const synthetic = summaryEvents(mine);
        // At most two synthetic events per cycle.
        expect(synthetic.length).toBeLessThanOrEqual(2 * mine.length);
        // Both graces: the cron's 15 minutes and restore-replay's zero (H-07d, only while the hub is closed).
        for (const now of [base - 30 * MIN, base, base + 5 * MIN, base + 21 * MIN, base + 60 * MIN]) {
          for (const grace of [ORPHAN_GRACE_MS, RESTORE_GRACE_MS]) {
            const plans = planCycles(history, now, grace);
            expect(planCycles(synthetic, now, grace), `round ${String(round)}, grace ${String(grace)}`).toEqual(plans);
            // H-07d review 1 High (Lead ruling 2026-12-06 3:30 PM CT): zero grace never pulls a future-stamped request
            // forward, and the heal's completed is never older than the request it finishes.
            for (const p of plans) {
              expect(p.youngOrphan, `round ${String(round)}`).toBe(p.requestedAt !== null && !p.healOrphan);
              if (!p.healOrphan || p.requestedAt === null) continue;
              expect(p.requestedAt, `round ${String(round)}, grace ${String(grace)}`).toBeLessThanOrEqual(now);
              expect(healAt(now, p.requestedAt)).toBeGreaterThanOrEqual(p.requestedAt);
              expect(() => { assertCompletedNotBeforeRequest(healAt(now, p.requestedAt ?? 0), p.requestedAt ?? 0); }).not.toThrow();
            }
          }
        }
      }
    }
  });
});
