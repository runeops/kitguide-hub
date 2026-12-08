// H-10a acceptance on local D1: the per-member login throttle (member migration 0010; Kitguide Lead 2026-12-08 Q5 a).
// At most 6 callback logins per member per UTC day, counted in the callback's one batch (memberLoginCount, then
// memberLoginRoll) and refused there by the named CHECK kg_login_member: 429 login_throttled, Retry-After to 00:00 UTC,
// nothing written. Enroll is not counted; the count is the member's own (no guild counter). Fake Discord, no network.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { CLEAR_STATE_COOKIE } from "../../src/auth/oauth-state.ts";
import { DAY_MS, dayEnd } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { addMember, callbackRequest, createInvite, MIN, openHub, seedGuild, startFlow, T0, type Hub, type Seeded } from "../helpers-hub.ts";

let hub: Hub;
let keys: HubKeys;
beforeAll(async () => {
  hub = await openHub();
  keys = await importHubKeys(hub.secrets);
});
afterAll(() => hub.dispose());
afterEach(() => {
  hub.now = T0;
});

const END = dayEnd(T0);
const THROTTLED = '{"ok":false,"error":"login_throttled"}';

/** A started flow for `discordId` (an enroll with `inviteCode`), consented at the fake Discord; call it to finish. */
async function begin(g: Seeded, discordId: string, opts: { linked?: boolean; inviteCode?: string } = {}) {
  const linked = opts.linked === true;
  const flow = await startFlow(hub, g.guildId, { linkedRoles: linked, ...(opts.inviteCode === undefined ? {} : { inviteCode: opts.inviteCode }) });
  const grant = hub.idp.consent(discordId, linked ? "identify_linked_roles" : "identify");
  return async (cookie = true) => {
    const res = await hub.call(callbackRequest({ code: grant.code, state: flow.state }, cookie ? flow.cookie : undefined));
    return { res, text: await res.text() };
  };
}
const callback = async (g: Seeded, discordId: string, opts: { linked?: boolean } = {}) => (await begin(g, discordId, opts))();
async function enroll(g: Seeded) {
  const discordId = fakeSnowflake();
  const r = await (await begin(g, discordId, { inviteCode: (await createInvite(hub, g)).code }))();
  expect(r.res.status).toBe(200);
  return { discordId, memberId: String((JSON.parse(r.text) as Record<string, unknown>)["member_id"]) };
}
const day = async (memberId: string) => (await hub.d1.members.prepare("SELECT login_day_n AS n, login_day_end AS end FROM member WHERE member_id = ?").bind(memberId).all()).results[0];
const setDay = (memberId: string, n: number, end: number) => hub.raw("UPDATE member SET login_day_n = ?, login_day_end = ? WHERE member_id = ?", n, end, memberId);
/** Everything a login can write: the member row (counter, Discord ID, role connection), its pairing code and opt-ins, the guild's audit. */
const written = (g: Seeded, memberId: string) =>
  Promise.all(([["member", memberId], ["pairing", memberId], ["contact_consent", memberId], ["audit", g.guildId]] as const).map(async ([t, id]) => (await hub.d1.members.prepare(`SELECT * FROM ${t} WHERE ${t === "audit" ? "guild_id" : "member_id"} = ?`).bind(id).all()).results));

describe("at most 6 callback logins per member per UTC day (member migration 0010, kg_login_member)", () => {
  it("an enroll is not counted; six logins pass, plain and linked alternating; the seventh is 429 to 00:00 UTC and writes nothing", async () => {
    const g = await seedGuild(hub);
    const m = await enroll(g);
    expect(await day(m.memberId)).toEqual({ n: 0, end: 0 });
    for (let i = 1; i <= 6; i++) {
      hub.now = T0 + i * MIN;
      expect([i, (await callback(g, m.discordId, { linked: i % 2 === 0 })).res.status, await day(m.memberId)]).toEqual([i, 200, { n: i, end: END }]);
    }
    for (const [at, linked, retry] of [[T0 + 7 * MIN, false, String(Math.ceil((END - T0 - 7 * MIN) / 1000))], [END - 1, true, "1"]] as const) {
      hub.now = at;
      const before = await written(g, m.memberId);
      const r = await callback(g, m.discordId, { linked });
      expect([r.res.status, r.text, r.res.headers.get("Retry-After"), r.res.headers.get("Set-Cookie"), r.res.headers.get("Cache-Control")]).toEqual([429, THROTTLED, retry, CLEAR_STATE_COOKIE, "no-store"]);
      expect(r.res.headers.get("Content-Type")).toMatch(/^application\/json/);
      expect(JSON.stringify([...r.res.headers])).not.toContain(m.discordId);
      expect(await written(g, m.memberId)).toEqual(before);
    }
    expect(await day(m.memberId)).toEqual({ n: 6, end: END });
  });

  it("the day ends at 00:00 UTC: dayEnd - 1 ms counts in the old day, dayEnd starts a new one at 1 with the next day's end", async () => {
    const g = await seedGuild(hub);
    const m = await enroll(g);
    await setDay(m.memberId, 5, END);
    hub.now = END - 1;
    expect([(await callback(g, m.discordId)).res.status, await day(m.memberId)]).toEqual([200, { n: 6, end: END }]);
    hub.now = END;
    expect([(await callback(g, m.discordId, { linked: true })).res.status, await day(m.memberId)]).toEqual([200, { n: 1, end: END + DAY_MS }]);
  });

  it("per member: a member at 6 is refused while another member of the same guild logs in", async () => {
    const g = await seedGuild(hub);
    const [a, b] = [await enroll(g), await enroll(g)];
    await setDay(a.memberId, 6, END);
    expect([(await callback(g, a.discordId)).res.status, (await callback(g, b.discordId)).res.status]).toEqual([429, 200]);
    expect([await day(a.memberId), await day(b.memberId)]).toEqual([{ n: 6, end: END }, { n: 1, end: END }]);
  });

  it("refusals before the batch do not count: a state without its cookie, a suspended member, a frozen or closed guild", async () => {
    const g = await seedGuild(hub);
    const m = await enroll(g);
    await setDay(m.memberId, 5, END);
    expect((await (await begin(g, m.discordId))(false)).res.status).toBe(400);
    for (const [table, status, id, undo] of [["member", "suspended", m.memberId, "pending"], ["guild", "frozen", g.guildId, "active"], ["guild", "closed", g.guildId, "active"]] as const) {
      const finish = await begin(g, m.discordId);
      await hub.raw(`UPDATE ${table} SET status = ? WHERE ${table}_id = ?`, status, id);
      expect([status, (await finish()).res.status]).toEqual([status, 403]);
      await hub.raw(`UPDATE ${table} SET status = ? WHERE ${table}_id = ?`, undo, id);
    }
    expect(await day(m.memberId)).toEqual({ n: 5, end: END });
    expect([(await callback(g, m.discordId)).res.status, await day(m.memberId)]).toEqual([200, { n: 6, end: END }]);
  });

  it("two callbacks at once for a member at 5: one 200 and one 429 (the batch's CHECK decides; no pre-read)", async () => {
    const g = await seedGuild(hub);
    const m = await enroll(g);
    await setDay(m.memberId, 5, END);
    const finishes = [await begin(g, m.discordId), await begin(g, m.discordId, { linked: true })];
    const both = await Promise.all(finishes.map((f) => f()));
    expect(both.map((r) => r.res.status).sort()).toEqual([200, 429]);
    expect(await day(m.memberId)).toEqual({ n: 6, end: END });
  });

  it("forgetting the member (POST /v1/me/forget) leaves no row that holds its counter", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const discordId = fakeSnowflake();
    await hub.raw("UPDATE member SET discord_login_hmac = ? WHERE member_id = ?", await lookupHash(keys, "discord-login", discordId), m.memberId);
    expect([(await callback(g, discordId)).res.status, await day(m.memberId)]).toEqual([200, { n: 1, end: END }]);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
    expect(await day(m.memberId)).toBeUndefined();
    // Member-row state only: no other table or trigger names a login-day column.
    expect((await hub.d1.members.prepare("SELECT name FROM sqlite_master WHERE sql LIKE '%login_day%'").all()).results).toEqual([{ name: "member" }]);
  });
});
