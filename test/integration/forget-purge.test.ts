// H-07c acceptance: the expiry purge (src/forget/purge.ts), the system scope's runtime (Tenant.guildPage), and the
// scheduled handler (src/index.ts runScheduled / default.scheduled), on local D1 with an injected clock, never the
// wall clock. Mandatory: a section row is purged 30 days after the last successful upload or heartbeat (deleted, not
// only hidden by expires_at > now on a read), and a younger row is kept. Also pinned: every expired tombstone kind
// goes and live ones stay; an idle guild's expired attempt counters and OAuth states are drained; the scheduled job
// visits every guild; the request_nonce backlog is not touched (H-10's); a member is never forgotten whole on expiry;
// a read writes nothing (no request-path purge on GET); each purge statement is LIMIT-bounded; the tick's work is
// bounded and the rest is the next tick's; two guilds stay isolated. All data is synthetic.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ConfigError, importHubKeys } from "../../src/crypto/at-rest.ts";
import { ATTEMPT_BUCKETS, RETENTION_MS, TOMBSTONE_KINDS } from "../../src/db/columns.ts";
import { TenantError } from "../../src/db/tenant.ts";
import { PURGE_CAP, PURGE_STATEMENTS, purgeCalls, purgeGuild, SCHEDULED_CRON, SCHEDULED_STATEMENT_BUDGET, SCHEDULED_TICK_MS, scheduledTick } from "../../src/forget/purge.ts";
import { CURSOR_WRITE, GUILD_READS, StatementBudget, type ReplayDeps } from "../../src/forget/replay.ts";
import worker, { runScheduled } from "../../src/index.ts";
import { fixedClock } from "../../src/time.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, seedGuild, T0, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";

const KIND = "addons.inventory";
const DAY = 24 * 60 * MIN;
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };

let hub: Hub;
beforeEach(async () => {
  hub = await openHub();
  hub.now = T0;
});
afterEach(() => hub.dispose());

function share() {
  const d = structuredClone(VALID);
  d.generated_at = new Date(hub.now).toISOString();
  for (const s of d.sections) s.observed_at = d.generated_at;
  return d;
}
const deps = async (): Promise<ReplayDeps> => ({ tenant: hub.tenant, forgetLog: hub.d1.forgetLog, keys: await importHubKeys(hub.secrets), members: hub.d1.members });
const env = () => ({ members: hub.d1.members, forget_log: hub.d1.forgetLog, ...hub.secrets });
/** Stored section rows of a member, expired or not (a raw count: what a read would hide, the purge must delete). */
const stored = (g: Seeded, m: TestMember) => hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
const rows = (table: string, g: Seeded) => hub.count(`SELECT count(*) AS n FROM ${table} WHERE guild_id = ?`, g.guildId);

/** A member who granted and uploaded (one section) at the hub clock. */
async function sharer(g: Seeded): Promise<TestMember> {
  const m = await addMember(hub, g.guildId);
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 })).status).toBe(200);
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share())).status).toBe(200);
  return m;
}

/** Expired and live rows of every purge-scope kind in a guild, seeded at T0 (no request touches the guild later). */
async function seedExpiring(g: Seeded): Promise<void> {
  const G = { guildId: g.guildId };
  const key = () => crypto.getRandomValues(new Uint8Array(32));
  for (const kind of TOMBSTONE_KINDS) await hub.tenant.query(G, "tombstonePut", { kind, key_hash: key(), created_at: T0, expires_at: T0 + MIN });
  await hub.tenant.query(G, "tombstonePut", { kind: "member", key_hash: key(), created_at: T0, expires_at: T0 + 60 * DAY });
  for (const bucket of ATTEMPT_BUCKETS) {
    await hub.tenant.query(G, "attemptCount", { bucket, expires_at: T0 + 15 * MIN, scope: "client", key_hash: key(), created_at: T0, n: 1, n_limit: 5 });
    await hub.tenant.query(G, "attemptCount", { bucket, expires_at: T0 + 15 * MIN, scope: "guild", key_hash: new Uint8Array(32), created_at: T0, n: 1, n_limit: 5 });
  }
  await hub.tenant.query(G, "oauthStatePut", { state_hash: key(), browser_hash: key(), invite_id: null, scope_set: "identify", expires_at: T0 + 10 * MIN });
}

describe("the 30-day expiry purge (RULINGS #3), injected clock", () => {
  it("a section is purged 30 days after the last successful upload, a younger one is kept, and the member is not forgotten", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    expect(await stored(g, m)).toBe(1);
    const kept = await purgeGuild(hub.tenant, g.guildId, T0 + RETENTION_MS - 1);
    expect([kept.sections, await stored(g, m)]).toEqual([0, 1]);
    const purged = await purgeGuild(hub.tenant, g.guildId, T0 + RETENTION_MS);
    expect([purged.sections, await stored(g, m)]).toEqual([1, 0]);
    // Only the expired section goes: the member, their device and their consent stay (no whole-member forget on expiry).
    expect([await rows("member", g), await rows("device", g), await rows("consent", g)]).toEqual([2, 2, 1]);
  });

  it("a heartbeat moves the 30 days on: the row is kept at upload + 30 days and purged 30 days after the heartbeat", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.now = T0 + 20 * DAY;
    const beat = hub.now;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/heartbeat")).status).toBe(200);
    expect((await purgeGuild(hub.tenant, g.guildId, T0 + RETENTION_MS)).sections).toBe(0);
    expect((await purgeGuild(hub.tenant, g.guildId, beat + RETENTION_MS - 1)).sections).toBe(0);
    expect(await stored(g, m)).toBe(1);
    expect((await purgeGuild(hub.tenant, g.guildId, beat + RETENTION_MS)).sections).toBe(1);
    expect(await stored(g, m)).toBe(0);
  });

  it("the scheduled tick purges it (not only hides it): GET /v1/me writes nothing and leaves the expired row stored until the tick", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.now = T0 + RETENTION_MS + MIN;
    const me = await hub.signed(m.device, g.guildId, "GET", "/v1/me");
    expect(me.status).toBe(200);
    expect(((await me.json()) as { sections: unknown[] }).sections).toEqual([]);
    expect(await stored(g, m)).toBe(1);
    const tick = await runScheduled(env(), fixedClock(hub.now));
    expect([tick.purged.sections, await stored(g, m)]).toEqual([1, 0]);
  });

  it("every expired tombstone kind, an idle guild's ended attempt counters and expired OAuth states are deleted; live rows and the request_nonce backlog stay", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    await seedExpiring(g);
    // An expired replay row (the upload's own guard rows expire 15 minutes after it): the purge never takes them (H-10).
    const nonces = await rows("request_nonce", g);
    expect(nonces).toBeGreaterThan(0);
    const early = await purgeGuild(hub.tenant, g.guildId, T0 + MIN - 1);
    expect(early).toEqual({ sections: 0, tombstones: 0, attemptCounters: 0, oauthStates: 0 });
    const p = await purgeGuild(hub.tenant, g.guildId, T0 + DAY);
    expect(p).toEqual({ sections: 0, tombstones: TOMBSTONE_KINDS.length, attemptCounters: 2 * ATTEMPT_BUCKETS.length, oauthStates: 1 });
    expect([await rows("tombstone", g), await rows("attempt_counter", g), await rows("oauth_state", g), await stored(g, m)]).toEqual([1, 0, 0, 1]);
    expect(await rows("request_nonce", g)).toBe(nonces);
  });

  it("each purge statement is LIMIT-bounded (PURGE_CAP per statement per visit); the rest goes on a later visit", async () => {
    expect(PURGE_CAP).toBeLessThanOrEqual(1000);
    expect(purgeCalls().map(([n, p]) => [n, (p as { limit: number }).limit])).toEqual([["sectionExpire", PURGE_CAP], ["tombstoneExpire", PURGE_CAP], ...ATTEMPT_BUCKETS.map(() => ["attemptCountTrim", PURGE_CAP]), ["oauthStateTrim", PURGE_CAP]]);
    const g = await seedGuild(hub);
    for (let i = 0; i < 3; i++) await hub.tenant.query({ guildId: g.guildId }, "tombstonePut", { kind: "refused_request", key_hash: crypto.getRandomValues(new Uint8Array(32)), created_at: T0, expires_at: T0 + MIN });
    const t = hub.tenant.withClock(fixedClock(T0 + DAY));
    expect((await t.batch({ guildId: g.guildId }, [["tombstoneExpire", { limit: 2 }]]))[0]?.changes).toBe(2);
    expect((await t.batch({ guildId: g.guildId }, [["tombstoneExpire", { limit: 2 }]]))[0]?.changes).toBe(1);
    expect(await rows("tombstone", g)).toBe(0);
  });

  it("two guilds: purging one never touches the other's expired rows", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    await sharer(a);
    const mb = await sharer(b);
    await seedExpiring(a);
    await seedExpiring(b);
    const before = { t: await rows("tombstone", b), c: await rows("attempt_counter", b), o: await rows("oauth_state", b), s: await stored(b, mb) };
    const p = await purgeGuild(hub.tenant, a.guildId, T0 + RETENTION_MS);
    expect(p.sections).toBe(1);
    expect({ t: await rows("tombstone", b), c: await rows("attempt_counter", b), o: await rows("oauth_state", b), s: await stored(b, mb) }).toEqual(before);
  });
});

describe("the scheduled job (cron) visits every guild, within a bounded budget", () => {
  it("one tick purges every guild, not only one that made a request (cross-guild system scope)", async () => {
    const gs = [await seedGuild(hub), await seedGuild(hub), await seedGuild(hub)];
    for (const g of gs) await seedExpiring(g);
    const tick = await scheduledTick(await deps(), T0 + DAY);
    expect([tick.guilds, tick.visited, tick.purgeSkipped, tick.deferred]).toEqual([3, 3, 0, false]);
    for (const g of gs) expect([await rows("attempt_counter", g), await rows("oauth_state", g), await rows("tombstone", g)]).toEqual([0, 0, 1]);
    // The 3 guilds of the G1 budget fit one tick: the guild cursor, then per guild its member cursor, member list, one
    // events page and the purge, with the cursor write kept free.
    expect(1 + 3 * (PURGE_STATEMENTS + GUILD_READS) + CURSOR_WRITE).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
  });

  it("a short budget visits what fits and defers the rest; the next tick starts at another guild (rotation) and finishes it", async () => {
    const gs = [await seedGuild(hub), await seedGuild(hub)];
    for (const g of gs) await seedExpiring(g);
    const now = 10 * SCHEDULED_TICK_MS * Math.ceil(T0 / (10 * SCHEDULED_TICK_MS)) + DAY;
    const one = 1 + GUILD_READS + PURGE_STATEMENTS + CURSOR_WRITE;
    const first = await scheduledTick(await deps(), now, new StatementBudget(one));
    expect([first.visited, first.deferred]).toEqual([1, true]);
    const left = await Promise.all(gs.map((g) => rows("attempt_counter", g)));
    expect(left.sort()).toEqual([0, 2 * ATTEMPT_BUCKETS.length]);
    const second = await scheduledTick(await deps(), now + SCHEDULED_TICK_MS, new StatementBudget(one));
    expect([second.visited, second.deferred]).toEqual([1, true]);
    expect(await Promise.all(gs.map((g) => rows("attempt_counter", g)))).toEqual([0, 0]);
  });

  it("the guild cursor pages every guild in order; it runs only through guildPage", async () => {
    const ids = [];
    for (let i = 0; i < 5; i++) ids.push((await seedGuild(hub)).guildId);
    const t = hub.tenant;
    const first = await t.guildPage(null, 2);
    const second = await t.guildPage(first.at(-1) ?? null, 2);
    const third = await t.guildPage(second.at(-1) ?? null, 2);
    expect([...first, ...second, ...third]).toEqual([...ids].sort());
    expect(third.length).toBe(1);
    await expect(t.query({ guildId: ids[0] ?? "" }, "guildPageAfter", { limit: 2 })).rejects.toThrow(TenantError);
    await expect(t.batch({ guildId: ids[0] ?? "" }, [["guildPageFirst", { limit: 2 }]])).rejects.toThrow(TenantError);
    await expect(t.guildPage("not-an-id", 2)).rejects.toThrow(TenantError);
    await expect(t.guildPage(null, 0)).rejects.toThrow(TenantError);
  });

  it("the Worker's scheduled handler is wired, runs on the cron in wrangler.jsonc, and fails closed without a binding or key", async () => {
    expect(SCHEDULED_CRON).toBe("*/15 * * * *");
    expect(SCHEDULED_TICK_MS).toBe(15 * MIN);
    expect(typeof worker.scheduled).toBe("function");
    await expect(worker.scheduled({}, undefined)).rejects.toThrow(ConfigError);
    const clock = fixedClock(T0 + DAY);
    const without = (k: "forget_log" | "members" | "HUB_LOOKUP_KEY") => Object.fromEntries(Object.entries(env()).filter(([n]) => n !== k));
    for (const k of ["forget_log", "members", "HUB_LOOKUP_KEY"] as const) await expect(runScheduled(without(k), clock)).rejects.toThrow(ConfigError);
    const g = await seedGuild(hub);
    await seedExpiring(g);
    const r = await runScheduled(env(), clock);
    expect([r.visited, r.purged.oauthStates, r.replay.findings]).toEqual([1, 1, []]);
  });
});
