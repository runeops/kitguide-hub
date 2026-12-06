// H-07c acceptance: restore-then-replay and replay's rules (src/forget/replay.ts), pinned on local D1 with an injected
// clock. A file snapshot of the member D1 (test/helpers-snapshot.ts) stands in for Time Travel, which local D1 does not
// have (no Cloudflare account, no token). forget_log is never restored. Mandatory items:
//   * restore-then-replay of a full-member forget and, separately, of a group-off: without replay the forgotten rows
//     (Discord ID and linked-role columns included) are back and the verifier fails (the control); after replay they
//     are gone again and the verifier is clean; the only residue of a full forget is the hashed member tombstone;
//   * Lead Q1 (c): replaying a group-off removes only that group (another group of the same member stays);
//   * Lead option B: an orphan group-off `requested` is applied (and healed with one `completed`);
//   * Lead H-07b High: an orphan full-member `requested` is applied (and healed with one `completed`);
//   * the grace window: an orphan is acted on only when older than 15 minutes, by replay and by the cron sweep alike;
//     a completed cycle is re-applied at once;
//   * a cycle that already has its `completed` is a no-op heal: no second `completed`, verifier still clean;
//   * two guilds: replaying one never touches the other.
// All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { appendForgetEvent, MEMBER_EVENTS_MAX_MEMBERS, memberEventsPage, memberEventsSql } from "../../src/forget/log.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { scheduledTick } from "../../src/forget/purge.ts";
import { ORPHAN_GRACE_MS, planCycles, replayAll, replayGuild, StatementBudget, type ReplayDeps } from "../../src/forget/replay.ts";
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
const allEvents = async () => (await hub.d1.forgetLog.prepare("SELECT count(*) AS n FROM forget_event").all<{ n: number }>()).results[0]?.n ?? -1;

const selfForget = (g: Seeded, m: TestMember) => hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {});
const revoke = (g: Seeded, m: TestMember) => hub.signed(m.device, g.guildId, "POST", "/v1/consent/revoke", grantBody);
/** A members D1 whose batch fails when it holds `sql` (every other statement, the guard probe included, runs). */
const failingOn = (sql: string) => recordingD1(hub.d1.members, (sqls) => (sqls.includes(sql) ? Promise.reject(new Error("members unavailable")) : undefined)).db;

describe("planCycles (pure)", () => {
  const ev = (action: "requested" | "completed", at: number, consentGroup: string | null = null) => ({ action, at, consentGroup });
  it("a completed cycle applies at once at its completed time; an orphan only once older than the 15-minute grace window", () => {
    expect(ORPHAN_GRACE_MS).toBe(15 * 60 * 1000);
    const now = T0 + ORPHAN_GRACE_MS;
    expect(planCycles([ev("requested", T0), ev("completed", T0 + 1)], T0 + 2)).toEqual([{ consentGroup: null, applyAt: T0 + 1, healOrphan: false, youngOrphan: false }]);
    expect(planCycles([ev("requested", T0)], now)).toEqual([{ consentGroup: null, applyAt: null, healOrphan: false, youngOrphan: true }]);
    expect(planCycles([ev("requested", T0)], now + 1)).toEqual([{ consentGroup: null, applyAt: T0, healOrphan: true, youngOrphan: false }]);
    // An earlier completed cycle still applies while a young orphan of the same group is left alone.
    expect(planCycles([ev("requested", T0, KIND), ev("completed", T0, KIND), ev("requested", now, KIND)], now + 1)).toEqual([{ consentGroup: KIND, applyAt: T0, healOrphan: false, youngOrphan: true }]);
    // Cycles are per consent group; replayed / verified (never written) are ignored.
    expect(planCycles([ev("completed", T0, KIND), { action: "replayed", at: T0, consentGroup: OTHER }, ev("requested", T0, OTHER)], now + 1)).toEqual([
      { consentGroup: KIND, applyAt: T0, healOrphan: false, youngOrphan: false },
      { consentGroup: OTHER, applyAt: T0, healOrphan: true, youngOrphan: false },
    ]);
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
    const r = await replayAll(await deps(), hub.now);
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
    const again = await replayAll(await deps(), hub.now + MIN);
    expect([again.fullApplied, again.healed]).toEqual([0, 0]);
    expect(await cycle(g, m)).toEqual([["requested", null], ["completed", null]]);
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
    const r = await replayGuild(await deps(), g.guildId, hub.now);
    expect([r.fullApplied, r.groupsApplied, r.healed, r.findings]).toEqual([0, 1, 0, []]);
    // Only KIND is off: verifyGroupOff against the restored footprint finds nothing else of the member changed.
    expect(await verifyGroupOff(hub.d1.members, target, restored)).toEqual({ ok: true, findings: [] });
    expect([await activeConsent(g, m, OTHER), await sectionsOf(g, m, OTHER), await sectionsOf(g, m, KIND), await discordCount(g, m)]).toEqual([1, 1, 0, 4]);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
    // Again: a no-op.
    expect((await replayGuild(await deps(), g.guildId, hub.now + MIN)).groupsApplied).toBe(0);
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
    const r = await replayGuild(await deps(), a.guildId, hub.now + MIN);
    expect(r.fullApplied).toBe(1);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: a.guildId, memberId: ma.memberId })).ok).toBe(true);
    expect(await guildRows(b.guildId)).toEqual(bRows);
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: b.guildId, memberId: mb.memberId })).ok).toBe(false);
  });
});

describe("orphan cycles: the 15-minute grace window (replay and the cron sweep alike)", () => {
  // The two entry points that may act on an orphan: an operator replay, and the scheduled tick's sweep.
  const runners = {
    replay: async (now: number) => (await replayAll(await deps(), now)),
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
    const r = await replayGuild(await deps(), g.guildId, T0 + ORPHAN_GRACE_MS + 1);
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
    const r = await replayGuild(await deps(), g.guildId, T0 + 60 * MIN);
    expect([r.groupsApplied, r.superseded, r.healed]).toEqual([0, 1, 0]);
    expect(await activeConsent(g, m, KIND)).toBe(1);
    expect(await cycle(g, m)).toEqual([["requested", KIND], ["completed", KIND]]);
  });
});

describe("replay's reads and budget", () => {
  it("reads forget_log with one SELECT per page of members, binding only keyed hashes, a cursor and a limit; never writes but the heal", async () => {
    expect(memberEventsSql(2)).toBe("SELECT event_id, member_key_hash, consent_group, action, at FROM forget_event WHERE guild_key_hash = ? AND member_key_hash IN (?, ?) AND event_id > ? ORDER BY event_id LIMIT ?");
    expect(() => memberEventsSql(0)).toThrow();
    expect(() => memberEventsSql(MEMBER_EVENTS_MAX_MEMBERS + 1)).toThrow();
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
    const r = await replayGuild({ ...(await deps()), forgetLog }, g.guildId, T0);
    expect(r.members).toBe(4);
    expect(log.map((l) => [l.via, l.sql])).toEqual([["all", memberEventsSql(4)]]);
    // Binds: the guild hash, the 4 member hashes (32 bytes each), the cursor 0 and the page limit: no raw id.
    const binds = log[0]?.binds ?? [];
    expect(binds.slice(0, 5).every((b) => b instanceof Uint8Array && b.byteLength === 32)).toBe(true);
    expect(binds.slice(5)).toEqual([0, 500]);
    const text = JSON.stringify(binds, (_k, v: unknown) => (v instanceof Uint8Array ? toHex(v) : v));
    for (const id of [g.guildId, g.owner.memberId, ...members.map((m) => m.memberId)]) expect(text).not.toContain(id);
  });

  it("pages events by event id: a member with more events than a page still gets every one", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const keys = await importHubKeys(hub.secrets);
    const gh = await lookupHash(keys, "forget-guild", g.guildId);
    const mh = await lookupHash(keys, "forget-member", m.memberId);
    for (let i = 0; i < 5; i++) await appendForgetEvent(hub.d1.forgetLog, { guildKeyHash: gh, memberKeyHash: mh, receiptId: newHubId(), action: i % 2 ? "completed" : "requested", at: T0 + i, consentGroup: KIND });
    const first = await memberEventsPage(hub.d1.forgetLog, gh, [mh], 0, 2);
    const second = await memberEventsPage(hub.d1.forgetLog, gh, [mh], first.at(-1)?.eventId ?? 0, 2);
    const third = await memberEventsPage(hub.d1.forgetLog, gh, [mh], second.at(-1)?.eventId ?? 0, 2);
    expect([...first, ...second, ...third].map((e) => [e.action, e.at, e.consentGroup])).toEqual(Array.from({ length: 5 }, (_, i) => [i % 2 ? "completed" : "requested", T0 + i, KIND]));
    expect(third.length).toBe(1);
  });

  it("stops before a step its budget cannot cover (deferred), and the next run finishes it", async () => {
    const g = await seedGuild(hub);
    const m = await richMember(g);
    hub.now = T0 + 5 * MIN;
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", "/v1/me/forget", {}), failingOn(QUERIES.memberForget.sql))).status).toBe(500);
    const later = hub.now + ORPHAN_GRACE_MS + 1;
    const short = await replayGuild(await deps(), g.guildId, later, new StatementBudget(10));
    expect([short.deferred, short.fullApplied, short.statements]).toEqual([true, 0, 2]);
    expect(await cycle(g, m)).toEqual([["requested", null]]);
    const rest = await replayGuild(await deps(), g.guildId, later, new StatementBudget(45));
    expect([rest.deferred, rest.fullApplied, rest.healed]).toEqual([false, 1, 1]);
    expect(rest.statements).toBeLessThanOrEqual(45);
  });
});
