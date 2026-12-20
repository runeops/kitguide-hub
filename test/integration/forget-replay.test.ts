// H-07c acceptance: restore-then-replay and replay's rules (src/forget/replay.ts), pinned on local D1 with an injected
// clock. A file snapshot of the member D1 (test/helpers-snapshot.ts) stands in for Time Travel, which local D1 does not
// have (no Cloudflare account, no token). forget_log is never restored. Mandatory items:
//   * restore-then-replay of a full-member forget and, separately, of a group-off: without replay the forgotten rows
//     (Discord ID and linked-role columns included) are back and the verifier fails (the control); after replay they
//     are gone again and the verifier is clean; the only residue of a full forget is the hashed member tombstone;
//   * Lead Q1 (c): replaying a group-off removes only that group (another group of the same member stays);
//   * Lead option B: an orphan group-off `requested` is applied (and healed with one `completed`);
//   * Lead H-07b High: an orphan full-member `requested` is applied (and healed with one `completed`);
//   * the grace window: the cron sweep acts on an orphan only when older than 15 minutes, and so does restore-replay
//     while any request can reach the Worker; a completed cycle is re-applied at once;
//   * H-07d (Kitguide Lead 5:38 AM CT option A, confirmed 2:38 PM CT): operator restore-replay and the reopen check
//     apply every orphan at once (RESTORE_GRACE_MS, 0) only when the operator states the hub is closed, meaning no
//     request reaches the Worker; a guild status of `closed` is not enough (guard v2 still admits self_forget). A cron
//     tick on the same state applies nothing. A self-forget after restore-replay applied its `requested` forgets nothing
//     twice and appends nothing;
//   * the tie: a re-grant stamped the same millisecond as its completed revoke stands;
//   * a cycle that already has its `completed` is a no-op heal: no second `completed`, verifier still clean;
//   * two guilds: replaying one never touches the other.
// All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { Tenant } from "../../src/db/tenant.ts";
import { fixedClock } from "../../src/time.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { APPEND_SQL, appendForgetEvent, MEMBER_EVENTS_MAX_MEMBERS, MEMBER_SUMMARY_CAP, memberCycleSummarySql } from "../../src/forget/log.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { forcedPurgeTick, PURGE_STATEMENTS, SCHEDULED_STATEMENT_BUDGET, SCHEDULED_TICK_MS, scheduledTick } from "../../src/forget/purge.ts";
import { APPLY_RESERVE, assertCompletedNotBeforeRequest, canReopen, CURSOR_WRITE, emptyReplay, FULL_APPLY_STATEMENTS, groupApplyStatements, GUILD_READS, hashPosition, healAt, HUB_CLOSED, HUB_REACHABLE, memberWorstCase, ORPHAN_GRACE_MS, planCycles, reopenCheck, replayAll, replayGuild, RESTORE_GRACE_MS, restoreGraceMs, restoreReplay, StatementBudget, VERIFY_GROUP_STATEMENTS, VERIFY_MEMBER_STATEMENTS, type HubState, type ReplayDeps } from "../../src/forget/replay.ts";
import { CONSENT_GROUPS } from "../../src/routes/consent.ts";
import { memberFootprint, verifyGroupOff, verifyMemberForgotten } from "../../src/forget/verify.ts";
import { newHubId } from "../../src/crypto/encoding.ts";
import { ROOT, tempDir } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";
import { linkDiscord } from "../helpers-isolation.ts";
import { captureMembers, restoreMembers, snapshotMembers } from "../helpers-snapshot.ts";

const KIND = "addons.inventory";
/** A second consent group, seeded directly (catalog v1 names one group): replay of KIND's group-off must leave it. */
const OTHER = "addons.other";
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
const grantBody = { consent_group: KIND, catalog_version: 1, section_version: 1 };
const deps = async (): Promise<ReplayDeps> => ({ tenant: hub.tenant, forgetLog: hub.d1.forgetLog, keys: await importHubKeys(hub.secrets), members: hub.d1.members });

/** A member with something in every table a forget walks, and two consent groups (KIND by the routes, OTHER seeded). */
async function richMember(g: Seeded): Promise<TestMember> {
  const m = await addMember(hub, g.guildId);
  const ctx = { guildId: g.guildId, memberId: m.memberId };
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", grantBody)).status).toBe(200);
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share())).status).toBe(200);
  await linkDiscord(hub, g.guildId, m.memberId);
  await hub.tenant.query(ctx, "contactOptIn", { kind: "linked_role", opted_in_at: hub.now });
  await hub.tenant.query(ctx, "pairingPut", { code_hash: crypto.getRandomValues(new Uint8Array(32)), expires_at: hub.now + 10 * MIN });
  await hub.tenant.query({ guildId: g.guildId }, "inviteInsert", { invite_id: newHubId(), code_hash: crypto.getRandomValues(new Uint8Array(32)), role: "member", created_by: m.memberId, created_at: hub.now, expires_at: hub.now + 86_400_000 });
  await hub.tenant.query({ guildId: g.guildId }, "auditInsert", { at: hub.now, actor_member_id: g.owner.memberId, action: "member_suspend", subject_member_id: m.memberId });
  await hub.tenant.query(ctx, "consentGrant", { consent_group: OTHER, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
  await hub.tenant.query(ctx, "sectionUpsert", { kind: OTHER, observed_at: hub.now, expires_at: hub.now + RETENTION_MS, content_hash: crypto.getRandomValues(new Uint8Array(32)), body: JSON.stringify({ kind: OTHER, entries: [] }), consent_group: OTHER, catalog_version: 1, section_version: 1 });
  return m;
}

/** Discord and linked-role values the member row holds (non-null counts). */
const discordCount = (g: Seeded, m: TestMember) => hub.count("SELECT count(discord_id_enc) + count(discord_id_hmac) + count(role_connection_enc) + count(discord_login_hmac) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
const sectionsOf = (g: Seeded, m: TestMember, group: string) => hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND member_id = ? AND consent_group = ?", g.guildId, m.memberId, group);
const activeConsent = (g: Seeded, m: TestMember, group: string) => hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL", g.guildId, m.memberId, group);
/** Every row of a guild, per table (for "nothing else changed"). */
async function guildRows(guildId: string): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const t of Object.keys(FORGET_MANIFEST).filter((x) => x !== "guard_policy")) out[t] = await hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, guildId);
  return out;
}

/** One member's forget_log events, oldest first: [action, consent_group]. */
async function cycle(g: Seeded, m: TestMember): Promise<[string, string | null][]> {
  const keys = await importHubKeys(hub.secrets);
  const gh = toHex(await lookupHash(keys, "forget-guild", g.guildId)).toUpperCase();
  const mh = toHex(await lookupHash(keys, "forget-member", m.memberId)).toUpperCase();
  const r = await hub.d1.forgetLog.prepare("SELECT action, consent_group FROM forget_event WHERE hex(guild_key_hash) = ? AND hex(member_key_hash) = ? ORDER BY event_id").bind(gh, mh).all<{ action: string; consent_group: string | null }>();
  return r.results.map((e) => [e.action, e.consent_group]);
}
/** The guild's stored member cursor (replay_cursor.resume_at), or null. Read directly: a test may look, never write. */
const cursorOf = async (g: Seeded): Promise<number | null> => (await hub.d1.members.prepare("SELECT resume_at FROM replay_cursor WHERE guild_id = ?").bind(g.guildId).all<{ resume_at: number }>()).results[0]?.resume_at ?? null;
/** The explicit grace (review 1 High 2): every path, the live cron and restore-replay alike, waits 15 minutes for an orphan. */
const CRON = { graceMs: ORPHAN_GRACE_MS } as const;
const allEvents = async () => (await hub.d1.forgetLog.prepare("SELECT count(*) AS n FROM forget_event").all<{ n: number }>()).results[0]?.n ?? -1;

const selfForget = (g: Seeded, m: TestMember) => hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {});
const revoke = (g: Seeded, m: TestMember) => hub.signed(m.device, g.guildId, "POST", "/v1/consent/revoke", grantBody);
/** A members D1 whose batch fails when it holds `sql` (every other statement, the guard probe included, runs). */
const failingOn = (sql: string) => recordingD1(hub.d1.members, (sqls) => (sqls.includes(sql) ? Promise.reject(new Error("members unavailable")) : undefined)).db;

describe("planCycles (pure)", () => {
  const ev = (action: "requested" | "completed", at: number, consentGroup: string | null = null) => ({ action, at, consentGroup });
  it("the cron's grace: a completed cycle applies at once at its completed time; an orphan only once older than the 15-minute grace window", () => {
    expect(ORPHAN_GRACE_MS).toBe(15 * 60 * 1000);
    const now = T0 + ORPHAN_GRACE_MS;
    const G = ORPHAN_GRACE_MS;
    expect(planCycles([ev("requested", T0), ev("completed", T0 + 1)], T0 + 2, G)).toEqual([{ consentGroup: null, applyAt: T0 + 1, healOrphan: false, youngOrphan: false, requestedAt: null }]);
    expect(planCycles([ev("requested", T0)], now, G)).toEqual([{ consentGroup: null, applyAt: null, healOrphan: false, youngOrphan: true, requestedAt: T0 }]);
    expect(planCycles([ev("requested", T0)], now + 1, G)).toEqual([{ consentGroup: null, applyAt: T0, healOrphan: true, youngOrphan: false, requestedAt: T0 }]);
    // An earlier completed cycle still applies while a young orphan of the same group is left alone.
    expect(planCycles([ev("requested", T0, KIND), ev("completed", T0, KIND), ev("requested", now, KIND)], now + 1, G)).toEqual([{ consentGroup: KIND, applyAt: T0, healOrphan: false, youngOrphan: true, requestedAt: now }]);
    // Cycles are per consent group; replayed / verified (never written) are ignored.
    expect(planCycles([ev("completed", T0, KIND), { action: "replayed", at: T0, consentGroup: OTHER }, ev("requested", T0, OTHER)], now + 1, G)).toEqual([
      { consentGroup: KIND, applyAt: T0, healOrphan: false, youngOrphan: false, requestedAt: null },
      { consentGroup: OTHER, applyAt: T0, healOrphan: true, youngOrphan: false, requestedAt: T0 },
    ]);
  });

  it("the grace is always explicit and one of the two named windows: anything else throws", () => {
    for (const bad of [Number.NaN, 1.5, Number.POSITIVE_INFINITY, -1, 1, MIN, ORPHAN_GRACE_MS - 1, ORPHAN_GRACE_MS + 1]) expect(() => planCycles([], T0, bad)).toThrow(TypeError);
    for (const ok of [ORPHAN_GRACE_MS, RESTORE_GRACE_MS]) expect(planCycles([], T0, ok)).toEqual([]);
  });

  it("H-07d: restore-replay's zero grace makes every orphan due whatever its age once its time has come (stamped now or earlier); completed cycles plan the same at either grace", () => {
    expect(RESTORE_GRACE_MS).toBe(0);
    const R = RESTORE_GRACE_MS;
    for (const at of [T0, T0 - 1, T0 - ORPHAN_GRACE_MS]) {
      expect(planCycles([ev("requested", at)], T0, R)).toEqual([{ consentGroup: null, applyAt: at, healOrphan: true, youngOrphan: false, requestedAt: at }]);
      expect(planCycles([ev("requested", at, KIND)], T0, R)).toEqual([{ consentGroup: KIND, applyAt: at, healOrphan: true, youngOrphan: false, requestedAt: at }]);
    }
    // An earlier completed cycle and a young orphan of the same group: the orphan's time (the later) is applied, and healed.
    expect(planCycles([ev("requested", T0, KIND), ev("completed", T0, KIND), ev("requested", T0 + MIN, KIND)], T0 + MIN, R)).toEqual([{ consentGroup: KIND, applyAt: T0 + MIN, healOrphan: true, youngOrphan: false, requestedAt: T0 + MIN }]);
    const done = [ev("requested", T0), ev("completed", T0 + 1)];
    expect(planCycles(done, T0 + 2, R)).toEqual(planCycles(done, T0 + 2, ORPHAN_GRACE_MS));
  });

  it("H-07d review 1 High (Lead ruling 2026-12-06 3:30 PM CT): zero grace removes only the delay; a future-stamped orphan is never due before its own time, at either grace", () => {
    for (const grace of [RESTORE_GRACE_MS, ORPHAN_GRACE_MS]) {
      for (const ahead of [1, MIN, ORPHAN_GRACE_MS, ORPHAN_GRACE_MS + 1]) {
        for (const group of [null, KIND]) {
          expect(planCycles([ev("requested", T0 + ahead, group)], T0, grace)).toEqual([{ consentGroup: group, applyAt: null, healOrphan: false, youngOrphan: true, requestedAt: T0 + ahead }]);
          // A completed cycle before it still applies at its own time; the future orphan waits.
          expect(planCycles([ev("requested", T0 - MIN, group), ev("completed", T0 - MIN, group), ev("requested", T0 + ahead, group)], T0, grace)).toEqual([{ consentGroup: group, applyAt: T0 - MIN, healOrphan: false, youngOrphan: true, requestedAt: T0 + ahead }]);
        }
      }
    }
    // Its own time: due at once under zero grace (requested.at === now), still young under the cron's grace.
    expect(planCycles([ev("requested", T0 + MIN, KIND)], T0 + MIN, RESTORE_GRACE_MS)).toEqual([{ consentGroup: KIND, applyAt: T0 + MIN, healOrphan: true, youngOrphan: false, requestedAt: T0 + MIN }]);
    expect(planCycles([ev("requested", T0 + MIN, KIND)], T0 + MIN, ORPHAN_GRACE_MS)[0]?.healOrphan).toBe(false);
  });

  it("H-07d review 1 High: a completed event is never older than its requested (table and seeded property over healAt and its guard)", () => {
    // [now, requested.at, expected completed.at]
    const table: [number, number, number][] = [
      [T0, T0, T0],
      [T0 + 1, T0, T0 + 1],
      [T0, T0 + 1, T0 + 1],
      [T0 - MIN, T0, T0],
      [T0 + ORPHAN_GRACE_MS, T0, T0 + ORPHAN_GRACE_MS],
    ];
    for (const [now, requestedAt, want] of table) {
      expect(healAt(now, requestedAt)).toBe(want);
      expect(() => { assertCompletedNotBeforeRequest(healAt(now, requestedAt), requestedAt); }).not.toThrow();
    }
    // The guard refuses a completed older than its requested, and any time that is not a finite number.
    for (const [completedAt, requestedAt] of [[T0 - 1, T0], [T0, T0 + MIN], [Number.NaN, T0], [T0, Number.NaN], [Number.POSITIVE_INFINITY, T0], [T0, Number.NEGATIVE_INFINITY]] as [number, number][]) {
      expect(() => { assertCompletedNotBeforeRequest(completedAt, requestedAt); }).toThrow(/never older than its requested/);
    }
    let seed = 0x07d_4ea1;
    const rand = (n: number) => ((seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0), seed % n);
    for (let i = 0; i < 2_000; i++) {
      const now = T0 + (rand(121) - 60) * MIN + rand(1_000);
      const requestedAt = T0 + (rand(121) - 60) * MIN + rand(1_000);
      const at = healAt(now, requestedAt);
      expect(at >= requestedAt && at >= now && (at === now || at === requestedAt), `now ${String(now)}, requested ${String(requestedAt)}`).toBe(true);
      // Every orphan a run heals is due, and so at or before its now: the heal is the run's time.
      for (const grace of [RESTORE_GRACE_MS, ORPHAN_GRACE_MS]) {
        const plan = planCycles([ev("requested", requestedAt, KIND)], now, grace)[0];
        if (plan?.healOrphan) expect(healAt(now, requestedAt)).toBe(now);
        else expect(plan?.youngOrphan).toBe(true);
      }
    }
  });
});

describe("H-07d: the closed-hub statement (closed means no request reaches the Worker)", () => {
  it("restoreGraceMs is zero only for an explicit noRequestReachesWorker === true; anything else, a guild status of closed included, keeps the 15-minute grace", () => {
    expect(HUB_CLOSED).toEqual({ noRequestReachesWorker: true });
    expect(HUB_REACHABLE).toEqual({ noRequestReachesWorker: false });
    expect(Object.isFrozen(HUB_CLOSED) && Object.isFrozen(HUB_REACHABLE)).toBe(true);
    expect(restoreGraceMs(HUB_CLOSED)).toBe(RESTORE_GRACE_MS);
    expect(restoreGraceMs({ noRequestReachesWorker: true })).toBe(RESTORE_GRACE_MS);
    for (const notClosed of [HUB_REACHABLE, {}, null, undefined, "closed", true, { guildStatus: "closed" }, { status: "closed" }, { noRequestReachesWorker: "true" }, { noRequestReachesWorker: 1 }, [true]]) {
      expect(restoreGraceMs(notClosed as unknown as HubState), JSON.stringify(notClosed) ?? "undefined").toBe(ORPHAN_GRACE_MS);
    }
  });

  it("the zero-grace path is refused unless the hub is stated closed, and never with the cron's options (budget, cursor resume, purge): it throws before any statement", async () => {
    const g = await seedGuild(hub);
    const zero = { graceMs: RESTORE_GRACE_MS } as const;
    const recorded = recordingD1(hub.d1.members);
    const d = { ...(await deps()), tenant: new Tenant(recorded.db, fixedClock(T0)) };
    const purge = { statements: 1, run: () => Promise.resolve() };
    for (const opts of [zero, { ...zero, hub: HUB_REACHABLE }, { ...zero, hub: { guildStatus: "closed" } as unknown as HubState }, { ...zero, hub: HUB_CLOSED, resume: true }, { ...zero, hub: HUB_CLOSED, budget: new StatementBudget(45) }, { ...zero, hub: HUB_CLOSED, purge }]) {
      await expect(replayGuild(d, g.guildId, T0, opts)).rejects.toThrow(/zero grace/);
    }
    await expect(replayAll(d, T0, zero)).rejects.toThrow(/zero grace/);
    expect(recorded.log).toEqual([]);
    // Stated closed, unbudgeted, from the first member: allowed.
    expect((await replayGuild(d, g.guildId, T0, { ...zero, hub: HUB_CLOSED })).deferred).toBe(false);
  });

  it("docs/restore-policy.md and ADR 0001 state both sentences: closed means no request reaches the Worker, and a guild status of closed is not enough", () => {
    const policy = readFileSync(join(ROOT, "docs/restore-policy.md"), "utf8");
    const adr = readFileSync(join(ROOT, "docs/adr/0001-d1-schema-and-local-d1.md"), "utf8");
    for (const text of [policy, adr]) {
      expect(text).toContain("Closed means no request reaches the Worker.");
      expect(text).toContain("A guild status of `closed` is not enough: guard v2 still admits `self_forget` in a closed guild, so a forget can be in flight while any request can reach the Worker.");
    }
    expect(policy).toContain("Only while the hub is closed, restore-replay applies every orphan `requested` at once, whatever its age (`RESTORE_GRACE_MS`, 0)");
    expect(policy).toContain("A cron tick always keeps the 15-minute grace");
  });
});

describe("restore-then-replay (file snapshot of the member D1; forget_log is not restored)", () => {
  it("the snapshot restores the member D1 faithfully, triggers and all, and leaves forget_log alone", async () => {
    const g = await seedGuild(hub);
    await richMember(g);
    const file = join(tempDir(), "members.json");
    const before = await snapshotMembers(hub.d1.members, file);
    expect(Object.keys(before.rows)).toEqual(expect.arrayContaining([...Object.keys(FORGET_MANIFEST), "d1_migrations"]));
    expect(before.schema.filter((o) => o.type === "trigger").length).toBeGreaterThan(10);
    const events = await allEvents();
    await restoreMembers(hub.d1.members, file);
    expect(await captureMembers(hub.d1.members)).toEqual(before);
    expect(await allEvents()).toBe(events);
  });

  it("full-member forget: the control (no replay) brings the member back, Discord ID included, and fails the verifier; replay forgets them again, at once (no grace for a completed cycle), and the verifier is clean", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const other = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    const othersBefore = await memberFootprint(hub.d1.members, { guildId: g.guildId, memberId: other.memberId });

    hub.now = T0 + 5 * MIN;
    expect((await selfForget(g, m)).status).toBe(200);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);

    // Restore the member D1 only (a stand-in for Time Travel), and do NOT replay: the forgotten rows are back.
    await restoreMembers(hub.d1.members, file);
    const control = await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId });
    expect(control.ok).toBe(false);
    expect(control.findings).toEqual(expect.arrayContaining([expect.stringContaining("member.discord_id_enc"), expect.stringContaining("member.role_connection_enc"), expect.stringContaining("section.member_id"), expect.stringContaining("device.member_id")]));
    expect(await discordCount(g, m)).toBe(4);

    // Replay one minute after the completed event: a completed cycle is not subject to the grace window.
    hub.now = T0 + 6 * MIN;
    const r = await replayAll(await deps(), hub.now, CRON);
    expect([r.fullApplied, r.groupsApplied, r.healed, r.findings]).toEqual([1, 0, 0, []]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await discordCount(g, m)).toBe(0);
    // The only residue: the hashed member tombstone, with its 30-day lifetime from the replay.
    const keys = await importHubKeys(hub.secrets);
    const tomb = await lookupHash(keys, "member-tombstone", m.memberId);
    const t = (await hub.d1.members.prepare("SELECT created_at, expires_at FROM tombstone WHERE guild_id = ? AND kind = 'member' AND key_hash = ?").bind(g.guildId, tomb).all<{ created_at: number; expires_at: number }>()).results;
    expect(t.map((x) => x.expires_at - x.created_at)).toEqual([RETENTION_MS]);
    // The other member is untouched; the completed cycle gets no second completed.
    expect(await memberFootprint(hub.d1.members, { guildId: g.guildId, memberId: other.memberId })).toEqual(othersBefore);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);

    // Again: a no-op (nothing of the member present, nothing appended).
    const again = await replayAll(await deps(), hub.now + MIN, CRON);
    expect([again.fullApplied, again.healed]).toEqual([0, 0]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
  });

  it("F1: a self-forgotten member's core.confirmation (granted and uploaded through the routes) comes back with a restore and is gone again after replay; the verifier is clean", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const core = "core.confirmation";
    const doc = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/core_pending.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    doc.generated_at = new Date(hub.now).toISOString();
    for (const s of doc.sections) s.observed_at = doc.generated_at;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { ...grantBody, consent_group: core })).status).toBe(200);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", doc)).status).toBe(200);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await selfForget(g, m)).status).toBe(200);
    expect([await sectionsOf(g, m, core), await activeConsent(g, m, core)]).toEqual([0, 0]);
    await restoreMembers(hub.d1.members, file);
    expect([await sectionsOf(g, m, core), await activeConsent(g, m, core)]).toEqual([1, 1]);
    hub.now = T0 + 6 * MIN;
    expect((await replayAll(await deps(), hub.now, CRON)).fullApplied).toBe(1);
    expect([await sectionsOf(g, m, core), await activeConsent(g, m, core)]).toEqual([0, 0]);
    expect(await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).toEqual({ ok: true, findings: [] });
  });

  it("group-off: the control brings the group's consent and sections back and fails the verifier; replay turns only that group off again (Lead Q1 (c)): the other group, the member row, devices, Discord ID and linked-role connection stay", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const target = { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND };
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);

    hub.now = T0 + 5 * MIN;
    expect((await revoke(g, m)).status).toBe(200);
    expect((await verifyGroupOff(hub.d1.members, target)).ok).toBe(true);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);

    await restoreMembers(hub.d1.members, file);
    const control = await verifyGroupOff(hub.d1.members, target);
    expect(control.ok).toBe(false);
    expect(control.findings).toEqual(expect.arrayContaining([expect.stringContaining("consent: the group's consent is still active"), expect.stringContaining("section: 1 row(s) of the group remain")]));
    const restored = await memberFootprint(hub.d1.members, target);
    expect([restored.discord, restored.consents, restored.sections]).toEqual([{ discord_id_enc: 1, discord_id_hmac: 1, role_connection_enc: 1, discord_login_hmac: 1 }, { [KIND]: "active", [OTHER]: "active" }, { [KIND]: 1, [OTHER]: 1 }]);

    hub.now = T0 + 6 * MIN;
    const r = await replayGuild(await deps(), g.guildId, hub.now, CRON);
    expect([r.fullApplied, r.groupsApplied, r.healed, r.findings]).toEqual([0, 1, 0, []]);
    // Only KIND is off: verifyGroupOff against the restored footprint finds nothing else of the member changed.
    expect(await verifyGroupOff(hub.d1.members, target, restored)).toEqual({ ok: true, findings: [] });
    expect([await activeConsent(g, m, OTHER), await sectionsOf(g, m, OTHER), await sectionsOf(g, m, KIND), await discordCount(g, m)]).toEqual([1, 1, 0, 4]);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
    // Again: a no-op.
    expect((await replayGuild(await deps(), g.guildId, hub.now + MIN, CRON)).groupsApplied).toBe(0);
  });

  it("two guilds: replaying one guild re-applies its forgets only; the other guild's restored rows are untouched", async () => {
    const a = await seedGuild(hub);
    const b = await seedGuild(hub);
    const ma = await richMember(a);
    const mb = await richMember(b);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await selfForget(a, ma)).status).toBe(200);
    expect((await selfForget(b, mb)).status).toBe(200);
    await restoreMembers(hub.d1.members, file);
    const bRows = await guildRows(b.guildId);
    const r = await replayGuild(await deps(), a.guildId, hub.now + MIN, CRON);
    expect(r.fullApplied).toBe(1);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: a.guildId, memberId: ma.memberId })).ok).toBe(true);
    expect(await guildRows(b.guildId)).toEqual(bRows);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: b.guildId, memberId: mb.memberId })).ok).toBe(false);
  });
});

describe("orphan cycles: the 15-minute grace window on the live cron (review 1 High 2: grace only there)", () => {
  // The live sweep with the cron's grace: replay over every guild with ORPHAN_GRACE_MS, and the scheduled tick itself.
  const runners = {
    "replay with the cron's grace": async (now: number) => (await replayAll(await deps(), now, CRON)),
    "cron sweep": async (now: number) => (await scheduledTick(await deps(), now)).replay,
  } as const;

  it.each(Object.keys(runners) as (keyof typeof runners)[])("%s: an orphan full-member requested (the forget batch failed, nobody retried) is left alone at exactly 15 minutes, then applied and healed with one completed (Lead H-07b High)", async (runner) => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const other = await addMember(hub, g.guildId);
    hub.now = T0 + 5 * MIN;
    const at = hub.now;
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), failingOn(QUERIES.memberForget.sql))).status).toBe(500);
    expect(await cycle(g, m)).toEqual([["requested", null]]);

    const young = await runners[runner](at + ORPHAN_GRACE_MS);
    expect([young.fullApplied, young.healed, young.youngOrphans]).toEqual([0, 0, 1]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(false);
    expect(await cycle(g, m)).toEqual([["requested", null]]);

    const old = await runners[runner](at + ORPHAN_GRACE_MS + 1);
    expect([old.fullApplied, old.healed, old.youngOrphans, old.findings]).toEqual([1, 1, 0, []]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await discordCount(g, m)).toBe(0);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, other.memberId)).toBe(1);

    // Already completed: a no-op heal (no second completed), the verifier still clean.
    const again = await runners[runner](at + ORPHAN_GRACE_MS + 2);
    expect([again.fullApplied, again.healed]).toEqual([0, 0]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
  });

  it.each(Object.keys(runners) as (keyof typeof runners)[])("%s: an orphan group-off requested (the revoke batch failed, nobody retried) is left alone at exactly 15 minutes, then applied to that group only and healed with one completed (Lead option B)", async (runner) => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const target = { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND };
    hub.now = T0 + 5 * MIN;
    const at = hub.now;
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/consent/revoke", grantBody), failingOn(QUERIES.consentRevoke.sql))).status).toBe(500);
    expect(await cycle(g, m)).toEqual([["requested", KIND]]);
    const before = await memberFootprint(hub.d1.members, target);

    const young = await runners[runner](at + ORPHAN_GRACE_MS);
    expect([young.groupsApplied, young.healed, young.youngOrphans]).toEqual([0, 0, 1]);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    expect(await cycle(g, m)).toEqual([["requested", KIND]]);

    const old = await runners[runner](at + ORPHAN_GRACE_MS + 1);
    expect([old.groupsApplied, old.healed, old.findings]).toEqual([1, 1, []]);
    expect(await verifyGroupOff(hub.d1.members, target, before)).toEqual({ ok: true, findings: [] });
    expect([await activeConsent(g, m, OTHER), await sectionsOf(g, m, OTHER), await discordCount(g, m)]).toEqual([1, 1, 4]);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);

    const again = await runners[runner](at + ORPHAN_GRACE_MS + 2);
    expect([again.groupsApplied, again.healed]).toEqual([0, 0]);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });

  it("an orphan whose group is already off (or never granted) is healed once and nothing else is written", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const keys = await importHubKeys(hub.secrets);
    const key = { guildKeyHash: await lookupHash(keys, "forget-guild", g.guildId), memberKeyHash: await lookupHash(keys, "forget-member", m.memberId) };
    await appendForgetEvent(hub.d1.forgetLog, { ...key, receiptId: newHubId(), action: "requested", at: T0, consentGroup: KIND });
    const rows = await guildRows(g.guildId);
    const r = await replayGuild(await deps(), g.guildId, T0 + ORPHAN_GRACE_MS + 1, CRON);
    expect([r.groupsApplied, r.healed]).toEqual([0, 1]);
    expect(await guildRows(g.guildId)).toEqual(rows);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });

  it("a group re-granted after its revoke completed is the member's newer choice: replay leaves it on (superseded) and appends nothing", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    hub.now = T0 + 5 * MIN;
    expect((await revoke(g, m)).status).toBe(200);
    hub.now = T0 + 10 * MIN;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", grantBody)).status).toBe(200);
    const r = await replayGuild(await deps(), g.guildId, T0 + 60 * MIN, CRON);
    expect([r.groupsApplied, r.superseded, r.healed]).toEqual([0, 1, 0]);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });

  it("tie (Kitguide Lead ruling 2026-12-06 2:38 PM CT): a re-grant stamped the same millisecond as its completed revoke stands against a cron tick: superseded, nothing applied, the group's consent and sections stay", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    hub.now = T0 + 5 * MIN;
    const at = hub.now;
    expect((await revoke(g, m)).status).toBe(200);
    // The same clock reading: the re-grant's granted_at equals the revoke's `completed` at (no time gap).
    expect(hub.now).toBe(at);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", grantBody)).status).toBe(200);
    // A section under the new grant (seeded directly, as richMember seeds OTHER's: the upload's rate limit is spent).
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "sectionUpsert", { kind: KIND, observed_at: at, expires_at: at + RETENTION_MS, content_hash: crypto.getRandomValues(new Uint8Array(32)), body: JSON.stringify({ kind: KIND, entries: [] }), consent_group: KIND, catalog_version: 1, section_version: 1 });
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL AND granted_at = ?", g.guildId, m.memberId, KIND, at)).toBe(1);
    expect(await sectionsOf(g, m, KIND)).toBe(1);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);

    const t = await scheduledTick(await deps(), T0 + 60 * MIN);
    expect([t.replay.groupsApplied, t.replay.superseded, t.replay.healed, t.replay.findings]).toEqual([0, 1, 0, []]);
    expect([await activeConsent(g, m, KIND), await sectionsOf(g, m, KIND)]).toEqual([1, 1]);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });
});

describe("replay's reads and budget", () => {
  it("reads forget_log with one SELECT per chunk of members (the cycle summary), binding only keyed hashes and a limit; never writes but the heal", async () => {
    expect(memberCycleSummarySql(2)).toMatch(/^SELECT .* WHERE guild_key_hash = \? AND member_key_hash IN \(\?, \?\) AND action IN \('requested', 'completed'\) GROUP BY member_key_hash, consent_group\) AS s JOIN forget_event AS e ON e.event_id = s.last_id ORDER BY s.first_id LIMIT \?$/);
    expect(() => memberCycleSummarySql(0)).toThrow();
    expect(() => memberCycleSummarySql(MEMBER_EVENTS_MAX_MEMBERS + 1)).toThrow();
    const g = await seedGuild(hub);
    const members = await Promise.all(Array.from({ length: 3 }, () => addMember(hub, g.guildId)));
    const log: { sql: string; binds: unknown[]; via: string }[] = [];
    const real = hub.d1.forgetLog;
    const wrap = (sql: string, binds: unknown[]): ReturnType<typeof real.prepare> => ({
      bind: (...v) => wrap(sql, v),
      run: () => (log.push({ sql, binds, via: "run" }), real.prepare(sql).bind(...(binds as never[])).run()) as never,
      all: () => (log.push({ sql, binds, via: "all" }), real.prepare(sql).bind(...(binds as never[])).all()) as never,
    });
    const forgetLog = { prepare: (sql: string) => wrap(sql, []), batch: () => Promise.reject(new Error("no batch")) };
    const r = await replayGuild({ ...(await deps()), forgetLog }, g.guildId, T0, CRON);
    expect(r.members).toBe(4);
    expect(log.map((l) => [l.via, l.sql])).toEqual([["all", memberCycleSummarySql(4)]]);
    // Binds: the guild hash, the 4 member hashes (32 bytes each) and the row cap: no raw id, no cursor.
    const binds = log[0]?.binds ?? [];
    expect(binds.slice(0, 5).every((b) => b instanceof Uint8Array && b.byteLength === 32)).toBe(true);
    expect(binds.slice(5)).toEqual([MEMBER_SUMMARY_CAP]);
    const text = JSON.stringify(binds, (_k, v: unknown) => (v instanceof Uint8Array ? toHex(v) : v));
    for (const id of [g.guildId, g.owner.memberId, ...members.map((m) => m.memberId)]) expect(text).not.toContain(id);
  });

  it("Medium (ii): a member with more than 1,000 events costs one forget_log statement per chunk and finishes under a small budget (01dddb8 paged 500 events per statement and deferred at the same page every tick)", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const keys = await importHubKeys(hub.secrets);
    const gh = await lookupHash(keys, "forget-guild", g.guildId);
    const mh = await lookupHash(keys, "forget-member", m.memberId);
    // A grant-then-revoke loop's history: 1,100 events of KIND (never granted here, so the group is off), ending completed.
    const EVENTS = 1100;
    const stmts = Array.from({ length: EVENTS }, (_, i) => hub.d1.forgetLog.prepare(APPEND_SQL).bind(newHubId(), gh, mh, i % 2 ? "completed" : "requested", T0 + i, KIND));
    for (let i = 0; i < stmts.length; i += 100) await hub.d1.forgetLog.batch(stmts.slice(i, i + 100));
    expect(await allEvents()).toBe(EVENTS);
    // The member cursor, the member list, one summary, then that member's group worst case, with the cursor write kept.
    const small = GUILD_READS + groupApplyStatements(1, 0, true) + CURSOR_WRITE;
    expect(small).toBe(3 + 1 + 2 + VERIFY_GROUP_STATEMENTS + 1);
    const rec = recordingForgetLog();
    const r = await replayGuild({ ...(await deps()), forgetLog: rec.db }, g.guildId, T0 + EVENTS + MIN, { ...CRON, budget: new StatementBudget(small), resume: true });
    expect([r.deferred, r.members, r.groupsApplied, r.healed, r.findings]).toEqual([false, 2, 0, 0, []]);
    // One chunk, one forget_log statement, a SELECT (no write: the cycle is completed and the group already off).
    expect(rec.log.map((l) => [l.via, l.sql])).toEqual([["all", memberCycleSummarySql(2)]]);
    expect(r.statements).toBeLessThanOrEqual(small);
    expect(await cursorOf(g)).toBeNull();
    expect(await allEvents()).toBe(EVENTS);
  });

  it("stops before a step its budget cannot cover (deferred), and the next run finishes it", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    hub.now = T0 + 5 * MIN;
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), failingOn(QUERIES.memberForget.sql))).status).toBe(500);
    const later = hub.now + ORPHAN_GRACE_MS + 1;
    // The member cursor, the member list, one cycle summary; the apply does not fit, so the cursor is stored (1 more).
    const short = await replayGuild(await deps(), g.guildId, later, { ...CRON, budget: new StatementBudget(10), resume: true });
    expect([short.deferred, short.fullApplied, short.statements]).toEqual([true, 0, GUILD_READS + CURSOR_WRITE]);
    expect(await cycle(g, m)).toEqual([["requested", null]]);
    expect(await cursorOf(g)).not.toBeNull();
    const rest = await replayGuild(await deps(), g.guildId, later, { ...CRON, budget: new StatementBudget(45), resume: true });
    expect([rest.deferred, rest.fullApplied, rest.healed, rest.resumed]).toEqual([false, 1, 1, 1]);
    expect(rest.statements).toBeLessThanOrEqual(45);
    // The pass finished: the cursor is gone, so the next pass starts at the first member.
    expect(await cursorOf(g)).toBeNull();
  });
});

/** A forget_log D1 that records every statement and its binds (reads pass through; nothing else is changed). */
function recordingForgetLog(failCompleted = false) {
  const log: { sql: string; binds: unknown[]; via: string }[] = [];
  const real = hub.d1.forgetLog;
  const wrap = (sql: string, binds: unknown[]): ReturnType<typeof real.prepare> => ({
    bind: (...v) => wrap(sql, v),
    run: () => {
      log.push({ sql, binds, via: "run" });
      // A forget whose `completed` append fails after its members batch committed (the lost-completed orphan).
      if (failCompleted && binds.includes("completed")) return Promise.reject(new Error("forget_log unavailable")) as never;
      return real.prepare(sql).bind(...(binds as never[])).run() as never;
    },
    all: () => (log.push({ sql, binds, via: "all" }), real.prepare(sql).bind(...(binds as never[])).all()) as never,
  });
  return { log, db: { prepare: (sql: string) => wrap(sql, []), batch: () => Promise.reject(new Error("no batch")) } };
}

/** `n` plain members (inserted directly, no device), each with a forget-member hash sorting before `before`. */
async function membersBefore(g: Seeded, before: Uint8Array, n: number): Promise<void> {
  const keys = await importHubKeys(hub.secrets);
  for (let added = 0; added < n; ) {
    const id = newHubId();
    if (toHex(await lookupHash(keys, "forget-member", id)) >= toHex(before)) continue;
    await hub.tenant.query({ guildId: g.guildId, memberId: id }, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 });
    added++;
  }
}

/** The guild's members' forget-member hashes, in keyed-hash order (the order replay visits them). */
async function hashOrder(g: Seeded): Promise<Uint8Array[]> {
  const keys = await importHubKeys(hub.secrets);
  const ids = (await hub.tenant.query({ guildId: g.guildId }, "memberListAll", { limit: 1000 })).rows.map((x) => String(x["member_id"]));
  const hashes = await Promise.all(ids.map((id) => lookupHash(keys, "forget-member", id)));
  return hashes.sort((a, b) => (toHex(a) < toHex(b) ? -1 : 1));
}

describe("review 1 High 1: the persisted member cursor (member migration 0009) and the tick's budget", () => {
  it("the budget figures: one apply-and-verify (a full-member forget, its verification, one heal) always fits a tick that resumes a guild from its cursor; under 224e9cc, 4 events pages after the purge did not leave room for it", () => {
    expect(APPLY_RESERVE).toBe(FULL_APPLY_STATEMENTS + VERIFY_MEMBER_STATEMENTS + 1);
    // The guild cursor, then this guild's member cursor, member list and one cycle summary (no purge: it has a cursor).
    expect(1 + GUILD_READS + APPLY_RESERVE + CURSOR_WRITE).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
    // 224e9cc: every tick restarted at the first 50-member chunk: guild cursor, purge, member list, 4 pages, then the apply.
    expect(1 + PURGE_STATEMENTS + 1 + 4 + FULL_APPLY_STATEMENTS + VERIFY_MEMBER_STATEMENTS).toBeGreaterThan(SCHEDULED_STATEMENT_BUDGET);
  });

  it("a restored, completed full-member forget whose member sits in the fourth 50-member chunk (deferred on every tick under 224e9cc) completes within a few cron ticks at the cron's budget: verifier clean, data gone", { timeout: 120_000 }, async () => {
    const g = await seedGuild(hub);
    const keys = await importHubKeys(hub.secrets);
    // A target whose keyed hash sorts in the upper half, so 160 plain members can be placed before it.
    let m = await richMember(g);
    for (let i = 0; i < 20 && hashPosition(await lookupHash(keys, "forget-member", m.memberId)) < 0x8000; i++) m = await richMember(g);
    const target = await lookupHash(keys, "forget-member", m.memberId);
    expect(hashPosition(target)).toBeGreaterThanOrEqual(0x8000);
    await membersBefore(g, target, 3 * MEMBER_EVENTS_MAX_MEMBERS + 10);
    const rank = (await hashOrder(g)).findIndex((h) => toHex(h) === toHex(target));
    expect(Math.floor(rank / MEMBER_EVENTS_MAX_MEMBERS)).toBeGreaterThanOrEqual(3);

    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await selfForget(g, m)).status).toBe(200);
    await restoreMembers(hub.d1.members, file);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(false);
    expect(await discordCount(g, m)).toBe(4);

    // One guild, so every tick is its leading tick and every other one forces its purge first (the floor). Tick 1 is
    // aligned to a forced tick; at the other parity the apply lands one leading tick later (the next non-forced one).
    const tickAt = (k: number) => (Math.floor(hub.now / SCHEDULED_TICK_MS) + 1 + k) * SCHEDULED_TICK_MS;
    expect([forcedPurgeTick(tickAt(1) / SCHEDULED_TICK_MS, 1), forcedPurgeTick(tickAt(2) / SCHEDULED_TICK_MS, 1)]).toEqual([true, false]);
    const ticks = [];
    for (let k = 1; k <= 5 && !(await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok; k++) {
      const t = await scheduledTick(await deps(), tickAt(k));
      expect(t.replay.findings).toEqual([]);
      expect(t.replay.statements).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
      expect(t.statements).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
      ticks.push(t);
    }
    // Tick 1 purged first (forced), read the first chunks, could not fit the apply, and stored the cursor at the target.
    expect([ticks[0]?.forced, ticks[0]?.deferred, ticks[0]?.replay.fullApplied, ticks[0]?.purgeSkipped]).toEqual([true, true, 0, 0]);
    // Tick 2 resumed there, skipped the purge (a deferred replay), and applied and verified the forget.
    expect([ticks.length, ticks[1]?.forced, ticks[1]?.replay.resumed, ticks[1]?.replay.fullApplied, ticks[1]?.purgeSkipped, ticks[1]?.deferred]).toEqual([2, false, 1, 1, 1, false]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await discordCount(g, m)).toBe(0);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    // The pass finished: the cursor is gone, and the next tick starts at the first member and purges again.
    expect(await cursorOf(g)).toBeNull();
    const next = await scheduledTick(await deps(), tickAt(6));
    expect([next.forced, next.replay.resumed, next.replay.fullApplied, next.purgeSkipped, next.deferred]).toEqual([false, 0, 0, 0, false]);
  });

  it("the cursor survives a restart: a deferred run stores it in the member D1; a new Tenant, new keys and a new tick (no JS state carried over) resume from it, not from the first member", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    for (let i = 0; i < 70; i++) await hub.tenant.query({ guildId: g.guildId, memberId: newHubId() }, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 });
    const order = await hashOrder(g);
    expect(order.length).toBe(71);
    // Budget for the member cursor, the member list and the first page (and the cursor write): it defers at chunk 2.
    const first = await replayGuild(await deps(), g.guildId, T0, { ...CRON, budget: new StatementBudget(GUILD_READS + CURSOR_WRITE), resume: true });
    expect([first.deferred, first.members]).toEqual([true, MEMBER_EVENTS_MAX_MEMBERS]);
    // The stored cursor is the hash position of the first member the run did not read (the 51st in keyed-hash order).
    const stored = await cursorOf(g);
    const at = order[MEMBER_EVENTS_MAX_MEMBERS] ?? new Uint8Array(32);
    expect(stored).toBe(hashPosition(at));
    const after = order.filter((h) => hashPosition(h) >= (stored ?? -1));

    // "Restart": a new Tenant on the same member D1, keys imported again, a new scheduledTick; forget_log reads recorded.
    const rec = recordingForgetLog();
    const fresh = (): Promise<ReplayDeps> => importHubKeys(hub.secrets).then((keys) => ({ tenant: new Tenant(hub.d1.members, fixedClock(T0)), forgetLog: rec.db, keys, members: hub.d1.members }));
    const tick = await scheduledTick(await fresh(), T0 + 15 * MIN);
    expect([tick.replay.resumed, tick.replay.members, tick.purgeSkipped, tick.deferred]).toEqual([1, after.length, 1, false]);
    // It read only the members at or after the cursor: no hash of the members before it was bound.
    const bound = rec.log.flatMap((l) => l.binds.slice(1, -1)).map((b) => toHex(b as Uint8Array));
    expect(bound.sort()).toEqual(after.map(toHex).sort());
    expect(order.filter((h) => hashPosition(h) < (stored ?? 0)).some((h) => bound.includes(toHex(h)))).toBe(false);
    // The pass finished: the cursor is deleted, and the next tick (another fresh start) reads every member again.
    expect(await cursorOf(g)).toBeNull();
    rec.log.length = 0;
    const next = await scheduledTick(await fresh(), T0 + 30 * MIN);
    expect([next.replay.resumed, next.replay.members, next.purgeSkipped]).toEqual([0, 71, 0]);
  });
});

describe("Fable round 3 re-plan (Kitguide Lead option A): the reserve, the floor and the catalog guard", () => {
  it("guard: the catalog's consent-group count fits one member's worst case in a leading tick that keeps the reserve; a fifth group would not (it fails CI here first)", () => {
    // A leading tick that does not force the purge, resuming the guild from its cursor (heavy: no purge): the guild
    // cursor, the guild's reads, the member's worst case (a full-member forget healing every cycle, or every group
    // re-applied, verified and healed), and the cursor write.
    const leading = (groups: number) => 1 + GUILD_READS + memberWorstCase(groups) + CURSOR_WRITE;
    expect(CONSENT_GROUPS.size).toBeGreaterThanOrEqual(1);
    expect(leading(CONSENT_GROUPS.size)).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
    expect(leading(4)).toBeLessThanOrEqual(SCHEDULED_STATEMENT_BUDGET);
    expect(leading(5)).toBeGreaterThan(SCHEDULED_STATEMENT_BUDGET);
    // The guard is what keeps a fifth group out until per-group budgeting lands (H-10 carry-over).
    expect(CONSENT_GROUPS.size).toBeLessThanOrEqual(4);
    expect(memberWorstCase(1)).toBe(Math.max(APPLY_RESERVE + 1, groupApplyStatements(1, 1, true)));
  });

  // [the forget, the first leading tick forced, fullApplied per tick]. A completed forget has no heal, so it fits the
  // 33 statements a forced tick leaves after the leader's reads; an orphan's apply with its heal needs 34, so on a forced
  // tick it waits for the next leading tick, which keeps the reserve.
  const CASES = [
    ["restored completed", true, [1, 0]],
    ["restored completed", false, [1, 0]],
    ["orphan", true, [0, 1]],
    ["orphan", false, [1, 0]],
  ] as const;
  it.each(CASES)("acceptance 3: a %s full-member forget in the first chunk, with expired rows present, is applied and verified, and the rows purged, within two leading ticks (first tick forced: %s), each at or under the budget", async (kind, forcedFirst, applied) => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    if (kind === "orphan") {
      expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), failingOn(QUERIES.memberForget.sql))).status).toBe(500);
    } else {
      expect((await selfForget(g, m)).status).toBe(200);
      await restoreMembers(hub.d1.members, file);
    }
    // Expired rows of the guild: an OAuth state and a tombstone, past their expiry by the ticks below.
    await hub.tenant.query({ guildId: g.guildId }, "oauthStatePut", { state_hash: crypto.getRandomValues(new Uint8Array(32)), browser_hash: crypto.getRandomValues(new Uint8Array(32)), invite_id: null, scope_set: "identify", expires_at: hub.now + MIN });
    await hub.tenant.query({ guildId: g.guildId }, "tombstonePut", { kind: "refused_request", key_hash: crypto.getRandomValues(new Uint8Array(32)), created_at: hub.now, expires_at: hub.now + MIN });
    const expired = async () => (await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId)) + (await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND kind = 'refused_request'", g.guildId));
    expect(await expired()).toBe(2);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(false);

    let k = Math.floor(hub.now / SCHEDULED_TICK_MS) + 2;
    if (forcedPurgeTick(k, 1) !== forcedFirst) k++;
    const ticks = [];
    for (const at of [k, k + 1]) {
      const t = await scheduledTick(await deps(), at * SCHEDULED_TICK_MS);
      expect([t.statements <= SCHEDULED_STATEMENT_BUDGET, t.replay.findings]).toEqual([true, []]);
      ticks.push(t);
    }
    expect(ticks.map((t) => t.forced)).toEqual([forcedFirst, !forcedFirst]);
    // Not forced first: the apply needs the reserve, so the purge waits; the next tick forces it.
    expect(ticks.map((t) => t.replay.fullApplied)).toEqual(applied);
    expect(ticks.map((t) => t.purgeSkipped)).toEqual(forcedFirst ? [0, applied[0] ? 0 : 1] : [1, 0]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await discordCount(g, m)).toBe(0);
    expect(await expired()).toBe(0);
    expect(await cursorOf(g)).toBeNull();
  });
});

describe("review 1 High 2: while any request can reach the Worker, restore-replay keeps the 15-minute grace; the hub reopens only when canReopen", () => {
  it("a young orphan full-member requested after a restore (deletion committed, completed lost), the hub stated reachable: restore-replay leaves it alone and reopen is refused; a cron tick never flips it; one millisecond past the grace restore-replay applies it, heals it once, verifies it, and reopen is allowed", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    const lost = recordingForgetLog(true);
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), undefined, lost.db as never)).status).toBe(500);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await cycle(g, m)).toEqual([["requested", null]]);

    // A prompt restore brings the member back, Discord ID included.
    await restoreMembers(hub.d1.members, file);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(false);
    const at = hub.now;
    const present = async () => [await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId), await discordCount(g, m)];

    // Inside the grace (one minute old, and again at exactly 15 minutes): restore-replay applies nothing, appends
    // nothing, and reopen is refused (the orphan is left alone).
    for (const now of [at + MIN, at + ORPHAN_GRACE_MS]) {
      const rr = await restoreReplay(await deps(), now, HUB_REACHABLE);
      expect([rr.graceMs, rr.check.graceMs]).toEqual([ORPHAN_GRACE_MS, ORPHAN_GRACE_MS]);
      expect([rr.applied.fullApplied, rr.applied.healed, rr.applied.youngOrphans, rr.applied.findings]).toEqual([0, 0, 1, []]);
      expect([rr.check.youngOrphans, rr.check.outstanding, rr.check.canReopen, rr.canReopen]).toEqual([1, 0, false, false]);
      expect((await reopenCheck(await deps(), now, HUB_REACHABLE)).canReopen).toBe(false);
      // Stated closed, the reopen check (a dry run) counts the same orphan as outstanding, not young: still refused.
      const closedCheck = await reopenCheck(await deps(), now, HUB_CLOSED);
      expect([closedCheck.graceMs, closedCheck.outstanding, closedCheck.youngOrphans, closedCheck.canReopen]).toEqual([RESTORE_GRACE_MS, 1, 0, false]);
      expect(await present()).toEqual([1, 4]);
      expect(await cycle(g, m)).toEqual([["requested", null]]);
      // A cron tick keeps the same grace and leaves it alone, so no tick flips reopening: the member, Discord ID
      // included, is still present and the check still refuses.
      const tick = await scheduledTick(await deps(), now);
      expect([tick.replay.fullApplied, tick.replay.healed, tick.replay.youngOrphans]).toEqual([0, 0, 1]);
      expect((await reopenCheck(await deps(), now, HUB_REACHABLE)).canReopen).toBe(false);
      expect(await present()).toEqual([1, 4]);
      expect(await cycle(g, m)).toEqual([["requested", null]]);
    }

    // One millisecond past the grace: restore-replay applies it, verifies it and heals it with one completed; then
    // reopening is allowed.
    const now = at + ORPHAN_GRACE_MS + 1;
    const rr = await restoreReplay(await deps(), now, HUB_REACHABLE);
    expect([rr.applied.fullApplied, rr.applied.healed, rr.applied.youngOrphans, rr.applied.findings]).toEqual([1, 1, 0, []]);
    expect([rr.check.outstanding, rr.check.youngOrphans, rr.check.findings, rr.check.canReopen, rr.canReopen]).toEqual([0, 0, [], true, true]);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await present()).toEqual([0, 0]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    // Healed once: running it again appends nothing and reopen stays allowed.
    const again = await restoreReplay(await deps(), now + MIN, HUB_REACHABLE);
    expect([again.applied.fullApplied, again.applied.healed, again.canReopen]).toEqual([0, 0, true]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    for (const state of [HUB_REACHABLE, HUB_CLOSED]) expect((await reopenCheck(await deps(), now, state)).canReopen).toBe(true);
  });

  it("a completed group-off brought back by a restore: reopen is refused until restore-replay; the check then verifies the group off; a later re-grant does not block reopening", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await revoke(g, m)).status).toBe(200);
    await restoreMembers(hub.d1.members, file);
    const rows = await guildRows(g.guildId);
    const before = await reopenCheck(await deps(), hub.now + MIN, HUB_CLOSED);
    expect([before.canReopen, before.outstanding]).toEqual([false, 1]);
    // The check is a dry run: it changed nothing.
    expect(await guildRows(g.guildId)).toEqual(rows);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    const rr = await restoreReplay(await deps(), hub.now + MIN, HUB_CLOSED);
    expect([rr.applied.groupsApplied, rr.check.outstanding, rr.check.findings, rr.canReopen]).toEqual([1, 0, [], true]);
    expect([await activeConsent(g, m, KIND), await sectionsOf(g, m, KIND), await activeConsent(g, m, OTHER)]).toEqual([0, 0, 1]);
    // The member re-grants later: their newer choice stands and does not block reopening.
    hub.now = T0 + 30 * MIN;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", grantBody)).status).toBe(200);
    const after = await reopenCheck(await deps(), hub.now, HUB_CLOSED);
    expect([after.canReopen, after.superseded]).toEqual([true, 1]);
  });

  it("canReopen (pure) refuses any outstanding cycle, verifier finding, deferral or orphan left alone", () => {
    expect(canReopen(emptyReplay())).toBe(true);
    for (const bad of [{ outstanding: 1 }, { youngOrphans: 1 }, { deferred: true }, { findings: ["member.member_id: 1 row(s) remain"] }]) expect(canReopen({ ...emptyReplay(), ...bad })).toBe(false);
  });
});

describe("H-07d: zero-grace operator restore-replay while the hub is closed (Kitguide Lead 5:38 AM CT option A, confirmed 2:38 PM CT)", () => {
  /** A young orphan after a restore: the request's members batch committed, its `completed` append was lost, and a prompt restore brought the rows back. */
  async function youngOrphanAfterRestore(kind: "full-member" | "group-off", memberAt = T0) {
    const g = await seedGuild(hub);
    hub.now = memberAt;
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    const lost = recordingForgetLog(true);
    const req = kind === "full-member" ? await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}) : await hub.sign(m.device, g.guildId, "POST", "/v1/consent/revoke", grantBody);
    expect((await hub.call(req, undefined, lost.db as never)).status).toBe(500);
    const group = kind === "full-member" ? null : KIND;
    expect(await cycle(g, m)).toEqual([["requested", group]]);
    await restoreMembers(hub.d1.members, file);
    return { g, m, group, at: hub.now, file };
  }
  /** One member's forget_log events with their times, oldest first: [action, consent_group, at]. */
  async function timedCycle(g: Seeded, m: TestMember): Promise<[string, string | null, number][]> {
    const keys = await importHubKeys(hub.secrets);
    const gh = toHex(await lookupHash(keys, "forget-guild", g.guildId)).toUpperCase();
    const mh = toHex(await lookupHash(keys, "forget-member", m.memberId)).toUpperCase();
    const r = await hub.d1.forgetLog.prepare("SELECT action, consent_group, at FROM forget_event WHERE hex(guild_key_hash) = ? AND hex(member_key_hash) = ? ORDER BY event_id").bind(gh, mh).all<{ action: string; consent_group: string | null; at: number }>();
    return r.results.map((e) => [e.action, e.consent_group, e.at]);
  }
  /** The invariant: in every cycle, each `completed` is at or after the `requested` before it. */
  const completedNeverOlder = (events: [string, string | null, number][]) => {
    const lastRequested = new Map<string | null, number>();
    for (const [action, group, at] of events) {
      if (action === "requested") lastRequested.set(group, at);
      if (action === "completed") expect(at).toBeGreaterThanOrEqual(lastRequested.get(group) ?? Number.NEGATIVE_INFINITY);
    }
  };

  it.each(["full-member", "group-off"] as const)("acceptance 1 and 2: a young %s orphan after a restore: a cron tick applies nothing, appends nothing and reopen stays refused; restore-replay with the hub closed applies it at once, heals it once, verifies it, and canReopen is true in the same run", async (kind) => {
    const { g, m, group, at } = await youngOrphanAfterRestore(kind);
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    const footprint = () => memberFootprint(hub.d1.members, ctx);
    const restored = await footprint();
    const verified = () => (group === null ? verifyMemberForgotten(hub.d1.members, ctx) : verifyGroupOff(hub.d1.members, { ...ctx, consentGroup: group }, restored));
    expect((await verified()).ok).toBe(false);
    const events = await allEvents();
    const now = at + MIN;

    // The live cron on the same state keeps the 15-minute grace: nothing applied, nothing appended, reopen refused.
    const tick = await scheduledTick(await deps(), now);
    expect([tick.replay.fullApplied, tick.replay.groupsApplied, tick.replay.healed, tick.replay.youngOrphans, tick.replay.findings]).toEqual([0, 0, 0, 1, []]);
    expect(await allEvents()).toBe(events);
    expect(await footprint()).toEqual(restored);
    for (const state of [HUB_CLOSED, HUB_REACHABLE]) expect((await reopenCheck(await deps(), now, state)).canReopen).toBe(false);
    expect(await footprint()).toEqual(restored);
    expect(await cycle(g, m)).toEqual([["requested", group]]);

    // Operator restore-replay, the hub stated closed (no request reaches the Worker): zero grace, one minute after.
    const rr = await restoreReplay(await deps(), now, HUB_CLOSED);
    expect([rr.graceMs, rr.check.graceMs]).toEqual([RESTORE_GRACE_MS, RESTORE_GRACE_MS]);
    expect([rr.applied.fullApplied, rr.applied.groupsApplied, rr.applied.healed, rr.applied.youngOrphans, rr.applied.findings]).toEqual(group === null ? [1, 0, 1, 0, []] : [0, 1, 1, 0, []]);
    expect([rr.check.outstanding, rr.check.youngOrphans, rr.check.findings, rr.check.canReopen, rr.canReopen]).toEqual([0, 0, [], true, true]);
    expect(await verified()).toEqual({ ok: true, findings: [] });
    expect(await cycle(g, m)).toEqual([["requested", group], ["completed", group]]);
    completedNeverOlder(await timedCycle(g, m));
    expect(await allEvents()).toBe(events + 1);
    if (group === null) expect(await discordCount(g, m)).toBe(0);
    else expect([await activeConsent(g, m, KIND), await sectionsOf(g, m, KIND), await activeConsent(g, m, OTHER), await sectionsOf(g, m, OTHER), await discordCount(g, m)]).toEqual([0, 0, 1, 1, 4]);

    // Healed once: restore-replay again and a later cron tick apply nothing and append nothing.
    const again = await restoreReplay(await deps(), now + MIN, HUB_CLOSED);
    expect([again.applied.fullApplied, again.applied.groupsApplied, again.applied.healed, again.canReopen]).toEqual([0, 0, 0, true]);
    const later = await scheduledTick(await deps(), now + 2 * MIN);
    expect([later.replay.fullApplied, later.replay.groupsApplied, later.replay.healed, later.replay.youngOrphans]).toEqual([0, 0, 0, 0]);
    expect(await allEvents()).toBe(events + 1);
  });

  it.each(["full-member", "group-off"] as const)("review 1 High (Lead ruling 2026-12-06 3:30 PM CT): a %s orphan stamped after restore-replay's clock is not applied or healed before its time, even with the hub closed; at its own time it is, and its completed is not older than its requested", async (kind) => {
    const { g, m, group, at } = await youngOrphanAfterRestore(kind);
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    const restored = await memberFootprint(hub.d1.members, ctx);
    const events = await allEvents();
    for (const early of [at - MIN, at - 1]) {
      const rr = await restoreReplay(await deps(), early, HUB_CLOSED);
      expect([rr.graceMs, rr.applied.fullApplied, rr.applied.groupsApplied, rr.applied.healed, rr.applied.youngOrphans, rr.check.youngOrphans, rr.check.outstanding, rr.canReopen]).toEqual([RESTORE_GRACE_MS, 0, 0, 0, 1, 1, 0, false]);
      expect((await reopenCheck(await deps(), early, HUB_CLOSED)).canReopen).toBe(false);
      expect(await allEvents()).toBe(events);
      expect(await memberFootprint(hub.d1.members, ctx)).toEqual(restored);
    }
    // Its own time (requested.at === now): due under zero grace, applied, healed once, stamped no earlier than the request.
    const rr = await restoreReplay(await deps(), at, HUB_CLOSED);
    expect([rr.applied.fullApplied, rr.applied.groupsApplied, rr.applied.healed, rr.applied.findings, rr.canReopen]).toEqual(group === null ? [1, 0, 1, [], true] : [0, 1, 1, [], true]);
    expect(await timedCycle(g, m)).toEqual([["requested", group, at], ["completed", group, at]]);
    completedNeverOlder(await timedCycle(g, m));
  });

  it("review 1 High: a second restore after a group-off whose requested.at >= restoreReplay(now): the group-off still wins over the restored original grant, and canReopen stays false while the group is active", async () => {
    // The original grant at T0 + 2 min; the revoke's `requested` at T0 + 5 min (its `completed` lost); restored.
    const { g, m, at, file } = await youngOrphanAfterRestore("group-off", T0 + 2 * MIN);
    const grantAt = T0 + 2 * MIN;
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL AND granted_at = ?", g.guildId, m.memberId, KIND, grantAt)).toBe(1);
    const events = await allEvents();

    // 1. Restore-replay with its clock behind the request (and the grant): requested.at > now. Nothing applied, nothing
    //    healed (before the fix: applied and healed with a `completed` at T0 + 1 min, older than the request and the grant).
    const early = await restoreReplay(await deps(), T0 + MIN, HUB_CLOSED);
    expect([early.applied.groupsApplied, early.applied.healed, early.applied.youngOrphans, early.canReopen]).toEqual([0, 0, 1, false]);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    expect(await allEvents()).toBe(events);

    // 2. At the request's own time (requested.at === now): applied and healed once, the completed at the request's time.
    const onTime = await restoreReplay(await deps(), at, HUB_CLOSED);
    expect([onTime.applied.groupsApplied, onTime.applied.healed, onTime.applied.findings, onTime.canReopen]).toEqual([1, 1, [], true]);
    expect(await timedCycle(g, m)).toEqual([["requested", KIND, at], ["completed", KIND, at]]);
    expect(await activeConsent(g, m, KIND)).toBe(0);

    // 3. A second restore brings back the original grant (granted at T0 + 2 min, before the request).
    await restoreMembers(hub.d1.members, file);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    const later = at + MIN;
    // While the group is active, reopen is refused (the completed revoke outranks the older grant: outstanding, not superseded).
    for (const state of [HUB_CLOSED, HUB_REACHABLE]) {
      const check = await reopenCheck(await deps(), later, state);
      expect([check.outstanding, check.superseded, check.canReopen]).toEqual([1, 0, false]);
    }
    const tick = await scheduledTick(await deps(), later);
    expect([tick.replay.superseded, tick.replay.healed]).toEqual([0, 0]);
    // The cron may already have re-applied the completed revoke; either way restore-replay finishes it and reopens.
    const second = await restoreReplay(await deps(), later, HUB_CLOSED);
    expect([second.applied.superseded, second.applied.healed, second.applied.findings, second.canReopen]).toEqual([0, 0, [], true]);
    expect(tick.replay.groupsApplied + second.applied.groupsApplied).toBe(1);
    expect([await activeConsent(g, m, KIND), await sectionsOf(g, m, KIND), await activeConsent(g, m, OTHER), await sectionsOf(g, m, OTHER)]).toEqual([0, 0, 1, 1]);
    expect(await timedCycle(g, m)).toEqual([["requested", KIND, at], ["completed", KIND, at]]);
    completedNeverOlder(await timedCycle(g, m));
  });

  it("acceptance 5: a guild status of closed is not a closed hub: guard v2 still admits a self-forget there (a forget in flight), and restore-replay stated reachable keeps the grace in that closed guild; only the closed-hub statement takes zero grace", async () => {
    const { g, m, at } = await youngOrphanAfterRestore("full-member");
    const leaver = await addMember(hub, g.guildId);
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId);
    // A request still reaches the Worker in a closed guild: a self-forget is admitted and runs.
    expect((await selfForget(g, leaver)).status).toBe(200);
    expect(await cycle(g, leaver)).toEqual([["requested", null], ["completed", null]]);
    const events = await allEvents();
    const reachable = await restoreReplay(await deps(), at + MIN, HUB_REACHABLE);
    expect([reachable.graceMs, reachable.applied.fullApplied, reachable.applied.healed, reachable.applied.youngOrphans, reachable.canReopen]).toEqual([ORPHAN_GRACE_MS, 0, 0, 1, false]);
    expect((await reopenCheck(await deps(), at + MIN, HUB_REACHABLE)).canReopen).toBe(false);
    expect(await allEvents()).toBe(events);
    expect(await discordCount(g, m)).toBe(4);
    // The operator's statement that no request reaches the Worker is what takes the zero-grace path.
    const closed = await restoreReplay(await deps(), at + MIN, HUB_CLOSED);
    expect([closed.graceMs, closed.applied.fullApplied, closed.applied.healed, closed.applied.findings, closed.canReopen]).toEqual([RESTORE_GRACE_MS, 1, 1, [], true]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
  });

  it("acceptance 4: a self-forget whose `requested` restore-replay has already applied (the closed-hub premise broken for this one request) forgets the member nothing twice and appends nothing; a later retry is refused and appends nothing", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const ctx = { guildId: g.guildId, memberId: m.memberId };
    hub.now = T0 + 5 * MIN;
    const forgetCompletes = () => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'forget_complete'", g.guildId);
    const memberTombstones = () => hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND kind = 'member'", g.guildId);
    // The request's `requested` has landed; restore-replay runs (zero grace, the same millisecond) before its members batch.
    let seen: [string, string | null][] | undefined;
    let rr: Awaited<ReturnType<typeof restoreReplay>> | undefined;
    const racing = recordingD1(hub.d1.members, async (sqls) => {
      if (rr || !sqls.includes(QUERIES.memberForget.sql)) return;
      seen = await cycle(g, m);
      rr = await restoreReplay(await deps(), hub.now, HUB_CLOSED);
    }).db;
    const res = await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), racing);
    expect(seen).toEqual([["requested", null]]);
    expect([rr?.graceMs, rr?.applied.fullApplied, rr?.applied.healed, rr?.applied.findings, rr?.canReopen]).toEqual([RESTORE_GRACE_MS, 1, 1, [], true]);
    // The request's own batch is refused (its device went with the member): no receipt, and nothing forgotten twice.
    expect(res.status).toBe(401);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
    expect([await forgetCompletes(), await memberTombstones()]).toEqual([1, 1]);
    expect((await verifyMemberForgotten(hub.d1.members, ctx)).ok).toBe(true);

    // A retry: refused before forget_log (the device is gone); nothing appended, nothing forgotten again.
    const events = await allEvents();
    hub.now += MIN;
    expect((await selfForget(g, m)).status).toBe(401);
    expect(await allEvents()).toBe(events);
    expect([await forgetCompletes(), await memberTombstones()]).toEqual([1, 1]);
    // The apply is idempotent: restore-replay again applies nothing and appends nothing.
    const again = await restoreReplay(await deps(), hub.now, HUB_CLOSED);
    expect([again.applied.fullApplied, again.applied.healed, again.canReopen]).toEqual([0, 0, true]);
    expect(await allEvents()).toBe(events);
    expect(await forgetCompletes()).toBe(1);
  });
});

describe("review 1 Medium 1: the group-off re-check runs in the revoke batch", () => {
  it("a re-grant between replay's consent pre-read and its revoke batch is left on: superseded, not applied, not healed (the newer grant wins)", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await revoke(g, m)).status).toBe(200);
    await restoreMembers(hub.d1.members, file);
    expect(await activeConsent(g, m, KIND)).toBe(1);

    // The member re-grants KIND just after replay's pre-read, before its batch commits.
    const regrantAt = T0 + 20 * MIN;
    let raced = 0;
    const racing = recordingD1(hub.d1.members, async (sqls) => {
      if (raced > 0 || !sqls.includes(QUERIES.consentRevokeReplay.sql)) return;
      raced++;
      await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: regrantAt });
    }).db;
    const r = await replayGuild({ ...(await deps()), tenant: new Tenant(racing, fixedClock(T0)) }, g.guildId, T0 + 30 * MIN, CRON);
    expect(raced).toBe(1);
    expect([r.groupsApplied, r.superseded, r.healed, r.findings]).toEqual([0, 1, 0, []]);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND granted_at = ?", g.guildId, m.memberId, KIND, regrantAt)).toBe(1);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
    // POST /v1/consent/revoke's statement is unchanged; replay's is its twin with the granted_at pin.
    expect(QUERIES.consentRevoke.sql).toBe("UPDATE consent SET revoked_at = ? WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND revoked_at IS NULL");
    expect(QUERIES.consentRevokeReplay.sql).toBe(`${QUERIES.consentRevoke.sql} AND granted_at = ?`);
  });
});

describe("hub-hardening-replay-audit-guard (member migration 0013): a replay revoke that does not apply writes no audit row", () => {
  /** consent_revoke audit rows with no actor (replay's) naming the member. */
  const replayAudits = (g: Seeded, m: TestMember) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'consent_revoke' AND actor_member_id IS NULL AND subject_member_id = ?", g.guildId, m.memberId);
  /** A member whose KIND revoke completed, then a restore from before it: the grant (and its sections) are back, the group-off is due. */
  async function restoredGrant(): Promise<[Seeded, TestMember]> {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    const file = join(tempDir(), "members.json");
    await snapshotMembers(hub.d1.members, file);
    hub.now = T0 + 5 * MIN;
    expect((await revoke(g, m)).status).toBe(200);
    await restoreMembers(hub.d1.members, file);
    expect([await activeConsent(g, m, KIND), (await sectionsOf(g, m, KIND)) > 0, await replayAudits(g, m)]).toEqual([1, true, 0]);
    return [g, m];
  }
  /** Replay the guild at T0 + 30 min, running `race` once just before the batch that holds replay's revoke. */
  async function racedReplay(g: Seeded, race: () => Promise<unknown>) {
    let raced = 0;
    const recorded = recordingD1(hub.d1.members, async (sqls) => {
      if (raced > 0 || !sqls.includes(QUERIES.consentRevokeReplay.sql)) return;
      raced++;
      await race();
    });
    const r = await replayGuild({ ...(await deps()), tenant: new Tenant(recorded.db, fixedClock(T0)) }, g.guildId, T0 + 30 * MIN, CRON);
    expect(raced).toBe(1);
    return { r, log: recorded.log };
  }

  it("C: a due group-off still revokes, drops the group's sections and writes exactly one consent_revoke audit row with no actor", async () => {
    const [g, m] = await restoredGrant();
    const { r } = await racedReplay(g, () => Promise.resolve());
    expect([r.groupsApplied, r.superseded, r.healed, r.findings]).toEqual([1, 0, 0, []]);
    expect([await activeConsent(g, m, KIND), await sectionsOf(g, m, KIND), await replayAudits(g, m)]).toEqual([0, 0, 1]);
    expect(await sectionsOf(g, m, OTHER)).toBe(1);
  });

  it("A: a re-grant between the pre-read and the batch aborts it (kg_replay_superseded): no audit row, superseded, not applied or healed, charged once; the newer grant stands", async () => {
    const [g, m] = await restoredGrant();
    const regrantAt = T0 + 20 * MIN;
    let sections = -1;
    const { r, log } = await racedReplay(g, async () => {
      await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: regrantAt });
      sections = await sectionsOf(g, m, KIND);
    });
    expect([r.groupsApplied, r.superseded, r.healed, r.findings]).toEqual([0, 1, 0, []]);
    // Every members-D1 statement replay sent (the aborted batch's two, once) plus its one forget_log summary read.
    expect([log.filter((e) => e.sql === QUERIES.consentRevokeReplay.sql).length, r.statements]).toEqual([1, log.length + 1]);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'consent_revoke'", g.guildId)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND granted_at = ? AND revoked_at IS NULL", g.guildId, m.memberId, KIND, regrantAt)).toBe(1);
    expect(await sectionsOf(g, m, KIND)).toBe(sections);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });

  it("B: a forget between the pre-read and the batch aborts it (kg_replay_gone): no audit row names the forgotten member, the verifier is clean", async () => {
    const [g, m] = await restoredGrant();
    hub.now = T0 + 20 * MIN;
    const { r, log } = await racedReplay(g, async () => expect((await selfForget(g, m)).status).toBe(200));
    expect([r.groupsApplied, r.superseded, r.healed, r.findings, r.statements]).toEqual([0, 1, 0, [], log.length + 1]);
    expect(await replayAudits(g, m)).toBe(0);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND subject_member_id = ?", g.guildId, m.memberId)).toBe(0);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).ok).toBe(true);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND], ["requested", null], ["completed", null]]);
  });

  it("any other error of the revoke batch still propagates", async () => {
    const [g] = await restoredGrant();
    await expect(replayGuild({ ...(await deps()), tenant: new Tenant(failingOn(QUERIES.consentRevokeReplay.sql), fixedClock(T0)) }, g.guildId, T0 + 30 * MIN, CRON)).rejects.toThrow(/members unavailable/);
  });
});
