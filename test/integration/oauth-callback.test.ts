// H-04d acceptance on local D1 (packet hub-h-04d, items 1-7): GET /v1/oauth/callback through handle(), after real
// enroll and login starts, with the fake Discord IdP (random ids, codes and tokens made at run time), throwaway keys
// and no network (openHub's dispose fails this file if the global fetch is called).
//   1. a forwarded invite (or state) alone creates nothing; the state is single use, cookie-bound and expires;
//   2. an invite used, revoked or expired after the start, or between the callback's pre-read and its batch (seam),
//      aborts the batch: no member, no pairing code, the invite unchanged;
//   3. two callbacks on one invite → one member; two invites for one Discord account → one member, one unused invite;
//   4. a default enroll stores only the keyed login hash; linked roles store the Discord ID and token encrypted
//      (AAD row + column) with the ID's lookup hash; tokens are dropped otherwise;
//   5. a scope mismatch or any IdP failure stores nothing (502), and the state stays consumed;
//   6. login: suspended member or frozen/closed guild (also between pre-read and batch) → no pairing code;
//   plus W1 at run time, the cookie cleared on every response, and fail-closed configuration.
// The no-leak checks for these paths are in test/integration/no-leak.test.ts.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { normalisePairingCode, PAIRING_TTL_MS } from "../../src/auth/invite.ts";
import { dayEnd } from "../../src/auth/rate-limit.ts";
import { CLEAR_STATE_COOKIE, OAUTH_STATE_TTL_MS } from "../../src/auth/oauth-state.ts";
import { AtRestError, decryptAtRest, importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { CALLBACK_ROUTES, handle, hubDeps } from "../../src/index.ts";
import { callbackAbort, sameScopes } from "../../src/routes/oauth-callback.ts";
import { fakeSnowflake, type Grant } from "../fake-discord.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, b64Key, callbackRequest, createInvite, HOST, MIN, openHub, recordingD1, seedGuild, startFlow, T0, type Hub, type Seeded, type StartedFlow } from "../helpers-hub.ts";

let hub: Hub;
let keys: HubKeys;
beforeAll(async () => {
  hub = await openHub();
  keys = await importHubKeys(hub.secrets);
});
afterAll(() => hub.dispose());
afterEach(() => {
  hub.now = T0;
  hub.idp.failNext = null;
});

type Db = Parameters<Hub["call"]>[1];
interface Answer {
  readonly res: Response;
  readonly body: Record<string, unknown>;
}
const answer = async (req: Request, db?: Db): Promise<Answer> => {
  const res = await hub.call(req, db);
  return { res, body: (await res.json()) as Record<string, unknown> };
};
const finish = (flow: StartedFlow, grant: Pick<Grant, "code">, db?: Db) => answer(callbackRequest({ code: grant.code, state: flow.state }, flow.cookie), db);
const outcome = (a: Answer) => [a.res.status, a.body];
const err = (code: string) => ({ ok: false, error: code });

const enrolled = (guildId: string) => hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND discord_login_hmac IS NOT NULL", guildId);
const rows = (table: string, guildId: string) => hub.count(`SELECT count(*) AS n FROM ${table} WHERE guild_id = ?`, guildId);
const one = async (sql: string, ...binds: (string | number)[]) => (await hub.d1.members.prepare(sql).bind(...binds).all()).results[0] as Record<string, unknown> | undefined;
const inviteRow = (inviteId: string) => one("SELECT redeemed_by, redeemed_at, revoked_at, expires_at FROM invite WHERE invite_id = ?", inviteId);
const memberRow = (memberId: string) => one("SELECT * FROM member WHERE member_id = ?", memberId);
const bytesOf = (v: unknown) => new Uint8Array(v as number[]);
const loginHash = (discordId: string) => lookupHash(keys, "discord-login", discordId);

/** Enroll start for a fresh (or given) invite, then consent at the fake Discord; the callback is not sent yet. */
async function startEnroll(g: Seeded, opts: { discordId?: string; linkedRoles?: boolean; inviteCode?: string; scopes?: readonly string[] } = {}) {
  const invite = opts.inviteCode === undefined ? await createInvite(hub, g) : { code: opts.inviteCode, inviteId: "" };
  const linked = opts.linkedRoles === true;
  const flow = await startFlow(hub, g.guildId, { inviteCode: invite.code, linkedRoles: linked });
  const discordId = opts.discordId ?? fakeSnowflake();
  const grant = hub.idp.consent(discordId, linked ? "identify_linked_roles" : "identify", opts.scopes);
  return { invite, flow, grant, discordId };
}

async function enroll(g: Seeded, opts: Parameters<typeof startEnroll>[1] = {}) {
  const s = await startEnroll(g, opts);
  return { ...s, ...(await finish(s.flow, s.grant)) };
}

async function startLogin(g: Seeded, discordId: string, linkedRoles = false, scopes?: readonly string[]) {
  const flow = await startFlow(hub, g.guildId, { linkedRoles });
  return { flow, grant: hub.idp.consent(discordId, linkedRoles ? "identify_linked_roles" : "identify", scopes) };
}

describe("1. a forwarded invite alone creates nothing; the state is single use, cookie-bound and expires", () => {
  it("no state, no cookie, a state without its cookie, or with another browser's cookie: 400, nothing taken or stored, Discord not called", async () => {
    const g = await seedGuild(hub);
    const victim = await startEnroll(g);
    const attacker = await startFlow(hub, g.guildId, { inviteCode: (await createInvite(hub, g)).code });
    const calls = { ...hub.idp.calls };
    for (const req of [
      callbackRequest({}),
      callbackRequest({ code: victim.grant.code }),
      callbackRequest({ code: victim.grant.code, state: victim.flow.state }),
      callbackRequest({ code: victim.grant.code, state: victim.flow.state }, attacker.cookie),
      callbackRequest({ code: victim.grant.code, state: victim.flow.state }, "A".repeat(43)),
      callbackRequest({ code: victim.grant.code, state: attacker.state }, victim.flow.cookie),
    ]) {
      expect(outcome(await answer(req))).toEqual([400, err("oauth_state_invalid")]);
    }
    expect(hub.idp.calls).toEqual(calls);
    expect([await enrolled(g.guildId), await rows("pairing", g.guildId), await rows("oauth_state", g.guildId)]).toEqual([0, 0, 2]);
    expect((await inviteRow(victim.invite.inviteId))?.["redeemed_at"]).toBeNull();
    // The victim's own browser still completes: a wrong cookie takes nothing.
    expect((await finish(victim.flow, victim.grant)).res.status).toBe(200);
  });

  it("malformed or ambiguous input is refused before any read: bad state, bad cookie, repeated state, two cookies", async () => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g);
    const rec = recordingD1(hub.d1.members);
    const bad = [
      callbackRequest({ code: s.grant.code, state: "x" }, s.flow.cookie),
      callbackRequest({ code: s.grant.code, state: s.flow.state.toUpperCase() }, s.flow.cookie),
      callbackRequest({ code: s.grant.code, state: s.flow.state }, `${s.flow.cookie}x`),
      callbackRequest({ code: s.grant.code, state: s.flow.state }, s.flow.cookie, `&state=${encodeURIComponent(s.flow.state)}`),
      new Request(`${HOST}/v1/oauth/callback?code=${s.grant.code}&state=${encodeURIComponent(s.flow.state)}`, { headers: { Cookie: `__Host-kg_oauth=${s.flow.cookie}; __Host-kg_oauth=${s.flow.cookie}` } }),
    ];
    for (const req of bad) expect(outcome(await answer(req, rec.db))).toEqual([400, err("oauth_state_invalid")]);
    expect(rec.log).toEqual([]);
    expect((await finish(s.flow, s.grant)).res.status).toBe(200);
  });

  it("single use: a second callback with the same state gets 400 and Discord is asked once; two at once → one passes", async () => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g);
    expect((await finish(s.flow, s.grant)).res.status).toBe(200);
    const before = hub.idp.calls.exchange;
    expect(outcome(await finish(s.flow, s.grant))).toEqual([400, err("oauth_state_invalid")]);
    expect(hub.idp.calls.exchange).toBe(before);

    const t = await startEnroll(g);
    const both = await Promise.all([finish(t.flow, t.grant), finish(t.flow, t.grant)]);
    expect(both.map((a) => a.res.status).sort()).toEqual([200, 400]);
    expect(hub.idp.calls.exchange).toBe(before + 1);
    expect(await enrolled(g.guildId)).toBe(2);
  });

  it("a state expires 10 minutes after its start: 1 ms before passes, at expiry it is refused", async () => {
    const g = await seedGuild(hub);
    const late = await startEnroll(g);
    const onTime = await startEnroll(g);
    hub.now = T0 + OAUTH_STATE_TTL_MS;
    expect(outcome(await finish(late.flow, late.grant))).toEqual([400, err("oauth_state_invalid")]);
    hub.now = T0 + OAUTH_STATE_TTL_MS - 1;
    expect((await finish(onTime.flow, onTime.grant)).res.status).toBe(200);
  });

  it("Discord's denial (error=…) or a missing code: 400 oauth_denied, Discord not called, the state is consumed", async () => {
    const g = await seedGuild(hub);
    for (const params of [{ error: "access_denied" }, {}, { code: "" }]) {
      const s = await startEnroll(g);
      const calls = { ...hub.idp.calls };
      expect(outcome(await answer(callbackRequest({ ...params, state: s.flow.state }, s.flow.cookie)))).toEqual([400, err("oauth_denied")]);
      expect(hub.idp.calls).toEqual(calls);
      expect(outcome(await finish(s.flow, s.grant))).toEqual([400, err("oauth_state_invalid")]);
    }
    expect([await enrolled(g.guildId), await rows("oauth_state", g.guildId)]).toEqual([0, 0]);
  });
});

describe("2. the invite is re-checked inside the enroll batch (H-04c carry-over)", () => {
  const changes: [string, (inviteId: string, g: Seeded) => Promise<unknown>, string][] = [
    ["redeemed by someone else", (id) => hub.raw("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE invite_id = ?", newId(), hub.now, id), "invite_invalid"],
    ["revoked", (id) => hub.raw("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", hub.now, id), "invite_invalid"],
    ["expired", (id) => hub.raw("UPDATE invite SET expires_at = ? WHERE invite_id = ?", hub.now, id), "invite_invalid"],
  ];

  it.each(changes)("invite %s between the start and the callback: 403, no member, no pairing, the invite unchanged", async (_what, change, code) => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g);
    hub.now = T0 + MIN;
    await change(s.invite.inviteId, g);
    const before = await inviteRow(s.invite.inviteId);
    expect(outcome(await finish(s.flow, s.grant))).toEqual([403, err(code)]);
    expect([await enrolled(g.guildId), await rows("pairing", g.guildId)]).toEqual([0, 0]);
    expect(await inviteRow(s.invite.inviteId)).toEqual(before);
  });

  /** A members D1 that runs `change` once, just before the callback's write batch. */
  const seam = (first: string, change: () => Promise<unknown>) => {
    let fired = false;
    return recordingD1(hub.d1.members, async (sqls) => {
      if (!fired && sqls[0] === first) {
        fired = true;
        await change();
      }
    });
  };

  it.each([
    ...changes,
    ["guild frozen", (_id: string, g: Seeded) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId), "guild_frozen"],
    ["guild closed", (_id: string, g: Seeded) => hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId), "guild_closed"],
  ] as typeof changes)("%s between the callback's pre-read and its batch (seam): the batch aborts whole", async (_what, change, code) => {
    for (const linkedRoles of [false, true]) {
      hub.now = T0;
      const g = await seedGuild(hub);
      const s = await startEnroll(g, { linkedRoles });
      hub.now = T0 + MIN;
      let before: unknown;
      const rec = seam(QUERIES.memberEnroll.sql, async () => {
        await change(s.invite.inviteId, g);
        before = await inviteRow(s.invite.inviteId);
      });
      expect(outcome(await finish(s.flow, s.grant, rec.db))).toEqual([403, err(code)]);
      expect(rec.log.filter((r) => r.batch === 1).map((r) => r.sql)[0]).toBe(QUERIES.memberEnroll.sql);
      expect([await enrolled(g.guildId), await rows("pairing", g.guildId), await rows("contact_consent", g.guildId)]).toEqual([0, 0, 0]);
      expect(await rows("audit", g.guildId)).toBe(1); // only the owner's invite_create
      expect(await inviteRow(s.invite.inviteId)).toEqual(before);
    }
  });
});

describe("3. one invite, one member; one Discord account, one member", () => {
  it("two callbacks on one invite at once (two accounts, two browsers): one member, the other 403 invite_invalid", async () => {
    for (let round = 0; round < 3; round++) {
      const g = await seedGuild(hub);
      const a = await startEnroll(g);
      const b = await startEnroll(g, { inviteCode: a.invite.code });
      const both = await Promise.all([finish(a.flow, a.grant), finish(b.flow, b.grant)]);
      expect(both.map(outcome).map(([s]) => s).sort()).toEqual([200, 403]);
      expect(both.find((x) => x.res.status === 403)?.body).toEqual(err("invite_invalid"));
      const winner = both.find((x) => x.res.status === 200)?.body["member_id"];
      expect(await enrolled(g.guildId)).toBe(1);
      expect((await inviteRow(a.invite.inviteId))?.["redeemed_by"]).toBe(winner);
      expect(await rows("pairing", g.guildId)).toBe(1);
    }
  });

  it("two invites for one Discord account at once: one member, 409 already_enrolled, the other invite stays unused", async () => {
    for (let round = 0; round < 3; round++) {
      const g = await seedGuild(hub);
      const discordId = fakeSnowflake();
      const a = await startEnroll(g, { discordId });
      const b = await startEnroll(g, { discordId });
      const both = await Promise.all([finish(a.flow, a.grant), finish(b.flow, b.grant)]);
      expect(both.map((x) => x.res.status).sort()).toEqual([200, 409]);
      expect(both.find((x) => x.res.status === 409)?.body).toEqual(err("already_enrolled"));
      expect(await enrolled(g.guildId)).toBe(1);
      const redeemed = [await inviteRow(a.invite.inviteId), await inviteRow(b.invite.inviteId)].map((r) => r?.["redeemed_at"] !== null);
      expect(redeemed.sort()).toEqual([false, true]);
    }
  });

  it("an enrolled account enrolling again (pre-read): 409, the second invite unused, Discord's answer dropped", async () => {
    const g = await seedGuild(hub);
    const first = await enroll(g);
    const again = await enroll(g, { discordId: first.discordId });
    expect(outcome(again)).toEqual([409, err("already_enrolled")]);
    expect((await inviteRow(again.invite.inviteId))?.["redeemed_at"]).toBeNull();
    expect(await enrolled(g.guildId)).toBe(1);
  });
});

describe("4. what an enroll stores (D-025: the raw Discord ID only encrypted, only after opting in)", () => {
  it("default enroll: a pending member with the keyed login hash only; no Discord ID, token or opt-in; a hashed pairing code", async () => {
    const g = await seedGuild(hub);
    const e = await enroll(g);
    expect(e.res.status).toBe(200);
    expect(Object.keys(e.body).sort()).toEqual(["member_id", "ok", "pairing_code", "status"]);
    expect([e.body["ok"], e.body["status"]]).toEqual([true, "pending"]);
    expect(e.res.headers.get("Cache-Control")).toBe("no-store");
    expect(e.res.headers.get("Set-Cookie")).toBe(CLEAR_STATE_COOKIE);
    const memberId = String(e.body["member_id"]);
    const m = await memberRow(memberId);
    expect([m?.["role"], m?.["status"], m?.["discord_id_enc"], m?.["discord_id_hmac"], m?.["role_connection_enc"]]).toEqual(["member", "pending", null, null, null]);
    expect(bytesOf(m?.["discord_login_hmac"])).toEqual(await loginHash(e.discordId));
    expect(bytesOf(m?.["discord_login_hmac"])).not.toEqual(await lookupHash(keys, "discord-id", e.discordId));
    expect(await rows("contact_consent", g.guildId)).toBe(0);
    const audit = (await hub.d1.members.prepare("SELECT action, actor_member_id, subject_member_id FROM audit WHERE guild_id = ? AND subject_member_id = ? ORDER BY audit_id").bind(g.guildId, memberId).all()).results;
    expect(audit).toEqual([
      { action: "invite_redeem", actor_member_id: memberId, subject_member_id: memberId },
      { action: "member_enroll", actor_member_id: memberId, subject_member_id: memberId },
    ]);
    expect((await inviteRow(e.invite.inviteId))?.["redeemed_by"]).toBe(memberId);
    const p = await one("SELECT * FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, memberId);
    expect(bytesOf(p?.["code_hash"])).toEqual(await lookupHash(keys, "pairing-code", normalisePairingCode(String(e.body["pairing_code"])) ?? ""));
    expect(Number(p?.["expires_at"]) - Number(p?.["created_at"])).toBe(PAIRING_TTL_MS);
    expect(String(e.body["pairing_code"])).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  });

  it("an officer invite enrolls a pending officer", async () => {
    const g = await seedGuild(hub);
    const inv = await createInvite(hub, g, "officer");
    const e = await enroll(g, { inviteCode: inv.code });
    expect((await memberRow(String(e.body["member_id"])))?.["role"]).toBe("officer");
  });

  it("linked roles: the Discord ID and token are AES-GCM ciphertext that opens only with the right key, row and column", async () => {
    const g = await seedGuild(hub);
    const e = await enroll(g, { linkedRoles: true });
    expect(e.res.status).toBe(200);
    const memberId = String(e.body["member_id"]);
    const m = await memberRow(memberId);
    const idEnc = bytesOf(m?.["discord_id_enc"]);
    const rcEnc = bytesOf(m?.["role_connection_enc"]);
    const row = { guildId: g.guildId, memberId };
    expect(await decryptAtRest(keys, { ...row, column: "discord_id_enc" }, idEnc)).toBe(e.discordId);
    expect(JSON.parse(await decryptAtRest(keys, { ...row, column: "role_connection_enc" }, rcEnc))).toEqual({ access_token: e.grant.accessToken, refresh_token: e.grant.refreshToken, expires_at: T0 + 604_800_000 });
    const other = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });
    for (const [k, r, ct] of [
      [keys, { ...row, column: "role_connection_enc" }, idEnc],
      [keys, { ...row, memberId: newId(), column: "discord_id_enc" }, idEnc],
      [keys, { ...row, guildId: newId(), column: "discord_id_enc" }, idEnc],
      [other, { ...row, column: "discord_id_enc" }, idEnc],
    ] as const) {
      await expect(decryptAtRest(k, r, ct)).rejects.toBeInstanceOf(AtRestError);
    }
    expect(bytesOf(m?.["discord_id_hmac"])).toEqual(await lookupHash(keys, "discord-id", e.discordId));
    expect(bytesOf(m?.["discord_login_hmac"])).toEqual(await loginHash(e.discordId));
    expect(await one("SELECT kind, stopped_at FROM contact_consent WHERE guild_id = ? AND member_id = ?", g.guildId, memberId)).toEqual({ kind: "linked_role", stopped_at: null });
    const actions = (await hub.d1.members.prepare("SELECT action FROM audit WHERE subject_member_id = ? ORDER BY audit_id").bind(memberId).all<{ action: string }>()).results.map((r) => r.action);
    expect(actions).toEqual(["invite_redeem", "member_enroll", "discord_link", "contact_opt_in"]);
  });

  it("without linked roles the tokens and the raw ID are stored nowhere; with them only as ciphertext", async () => {
    const g = await seedGuild(hub);
    const plain = await enroll(g);
    const linked = await enroll(g, { linkedRoles: true });
    const all: string[] = [];
    for (const t of ["member", "pairing", "audit", "contact_consent", "invite", "oauth_state", "attempt", "attempt_counter"]) {
      for (const r of (await hub.d1.members.prepare(`SELECT * FROM ${t} WHERE guild_id = ?`).bind(g.guildId).all()).results) {
        for (const v of Object.values(r)) all.push(Array.isArray(v) ? Buffer.from(v as number[]).toString("latin1") : String(v));
      }
    }
    const text = all.join("\n");
    for (const e of [plain, linked]) {
      for (const secret of [e.discordId, e.grant.accessToken, e.grant.refreshToken, e.grant.code, e.flow.state, e.flow.cookie, String(e.body["pairing_code"])]) expect(text.includes(secret)).toBe(false);
    }
  });
});

describe("5. scopes must equal the request; Discord failures store nothing", () => {
  it("sameScopes: exactly the set, no extra, missing or repeated scope", () => {
    expect(sameScopes(["identify"], ["identify"])).toBe(true);
    expect(sameScopes(["role_connections.write", "identify"], ["identify", "role_connections.write"])).toBe(true);
    expect(sameScopes(["identify", "guilds"], ["identify"])).toBe(false);
    expect(sameScopes(["identify"], ["identify", "role_connections.write"])).toBe(false);
    expect(sameScopes(["identify", "identify"], ["identify", "role_connections.write"])).toBe(false);
    expect(sameScopes([], ["identify"])).toBe(false);
  });

  it.each<[string, boolean, readonly string[]]>([
    ["an extra scope (identify asked, identify guilds granted)", false, ["identify", "guilds"]],
    ["role_connections.write granted without the opt-in", false, ["identify", "role_connections.write"]],
    ["a missing scope (linked roles asked, identify granted)", true, ["identify"]],
    ["a repeated scope", true, ["identify", "identify"]],
  ])("%s: 502 discord_scope_mismatch, @me not asked, nothing stored, the state consumed", async (_what, linkedRoles, scopes) => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g, { linkedRoles, scopes });
    const me = hub.idp.calls.me;
    expect(outcome(await finish(s.flow, s.grant))).toEqual([502, err("discord_scope_mismatch")]);
    expect(hub.idp.calls.me).toBe(me);
    expect([await enrolled(g.guildId), await rows("pairing", g.guildId), await rows("oauth_state", g.guildId)]).toEqual([0, 0, 0]);
    expect((await inviteRow(s.invite.inviteId))?.["redeemed_at"]).toBeNull();
    const member = await addMember(hub, g.guildId);
    await hub.raw("UPDATE member SET discord_login_hmac = ? WHERE member_id = ?", await loginHash(s.discordId), member.memberId);
    const l = await startLogin(g, s.discordId, linkedRoles, scopes);
    expect(outcome(await finish(l.flow, l.grant))).toEqual([502, err("discord_scope_mismatch")]);
    expect(await rows("pairing", g.guildId)).toBe(0);
  });

  it.each<[string, (s: Awaited<ReturnType<typeof startEnroll>>) => Pick<Grant, "code">]>([
    ["the exchange fails at Discord", (s) => ((hub.idp.failNext = { at: "exchange", how: "discord" }), s.grant)],
    ["the exchange throws anything else", (s) => ((hub.idp.failNext = { at: "exchange", how: "throw" }), s.grant)],
    ["the code is not one Discord issued", () => ({ code: "not-a-real-code" })],
    ["@me fails at Discord", (s) => ((hub.idp.failNext = { at: "me", how: "discord" }), s.grant)],
    ["@me throws anything else", (s) => ((hub.idp.failNext = { at: "me", how: "throw" }), s.grant)],
  ])("%s: 502 discord_unavailable, nothing stored, the state stays consumed", async (_what, arrange) => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g, { linkedRoles: true });
    expect(outcome(await finish(s.flow, arrange(s)))).toEqual([502, err("discord_unavailable")]);
    expect([await enrolled(g.guildId), await rows("pairing", g.guildId), await rows("contact_consent", g.guildId)]).toEqual([0, 0, 0]);
    expect((await inviteRow(s.invite.inviteId))?.["redeemed_at"]).toBeNull();
    expect(outcome(await finish(s.flow, s.grant))).toEqual([400, err("oauth_state_invalid")]);
  });

  it("@me answering something that is not a Discord user id: 502 discord_unavailable", async () => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g, { discordId: "not-a-snowflake" });
    expect(outcome(await finish(s.flow, s.grant))).toEqual([502, err("discord_unavailable")]);
    expect(await enrolled(g.guildId)).toBe(0);
  });
});

describe("6. login: a pairing code only for a pending or active member of an active guild", () => {
  it("an active or pending member gets a fresh code; a new login replaces the old one (one row per member)", async () => {
    const g = await seedGuild(hub);
    const e = await enroll(g);
    const memberId = String(e.body["member_id"]);
    const l1 = await startLogin(g, e.discordId);
    const a = await finish(l1.flow, l1.grant);
    expect([a.res.status, a.body["member_id"], a.body["status"]]).toEqual([200, memberId, "pending"]);
    await hub.raw("UPDATE member SET status = 'active' WHERE member_id = ?", memberId);
    hub.now = T0 + MIN;
    const l2 = await startLogin(g, e.discordId);
    const b = await finish(l2.flow, l2.grant);
    expect([b.res.status, b.body["status"]]).toEqual([200, "active"]);
    expect(b.body["pairing_code"]).not.toBe(a.body["pairing_code"]);
    const p = await one("SELECT code_hash, created_at FROM pairing WHERE guild_id = ? AND member_id = ?", g.guildId, memberId);
    expect(bytesOf(p?.["code_hash"])).toEqual(await lookupHash(keys, "pairing-code", normalisePairingCode(String(b.body["pairing_code"])) ?? ""));
    expect(p?.["created_at"]).toBe(T0 + MIN);
    expect(await rows("pairing", g.guildId)).toBe(1);
  });

  it("an account that is not enrolled: 403 not_enrolled; a suspended member: 403 member_suspended; no code", async () => {
    const g = await seedGuild(hub);
    const stranger = await startLogin(g, fakeSnowflake());
    expect(outcome(await finish(stranger.flow, stranger.grant))).toEqual([403, err("not_enrolled")]);
    const e = await enroll(g);
    await hub.raw("DELETE FROM pairing WHERE guild_id = ?", g.guildId);
    await hub.raw("UPDATE member SET status = 'suspended' WHERE member_id = ?", String(e.body["member_id"]));
    const l = await startLogin(g, e.discordId);
    expect(outcome(await finish(l.flow, l.grant))).toEqual([403, err("member_suspended")]);
    expect(await rows("pairing", g.guildId)).toBe(0);
  });

  it.each<[string, string]>([
    ["frozen", "guild_frozen"],
    ["closed", "guild_closed"],
  ])("guild %s after the start: %s before Discord is asked; the state is consumed", async (status, code) => {
    const g = await seedGuild(hub);
    const e = await enroll(g);
    const l = await startLogin(g, e.discordId);
    const s = await startEnroll(g);
    await hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g.guildId);
    const calls = { ...hub.idp.calls };
    expect(outcome(await finish(l.flow, l.grant))).toEqual([403, err(code)]);
    expect(outcome(await finish(s.flow, s.grant))).toEqual([403, err(code)]);
    expect(hub.idp.calls).toEqual(calls);
    expect(await rows("oauth_state", g.guildId)).toBe(0);
  });

  it.each<[string, (g: Seeded, memberId: string) => Promise<unknown>, string]>([
    ["member suspended", (_g, m) => hub.raw("UPDATE member SET status = 'suspended' WHERE member_id = ?", m), "member_suspended"],
    ["member forgotten", (_g, m) => hub.raw("DELETE FROM member WHERE member_id = ?", m), "not_enrolled"],
    ["guild frozen", (g) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId), "guild_frozen"],
    ["guild closed", (g) => hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId), "guild_closed"],
  ])("%s between the login's pre-read and its batch (seam): refused, no pairing code, no Discord ID stored", async (_what, change, code) => {
    for (const linkedRoles of [false, true]) {
      const g = await seedGuild(hub);
      const e = await enroll(g);
      const memberId = String(e.body["member_id"]);
      await hub.raw("DELETE FROM pairing WHERE guild_id = ?", g.guildId);
      const l = await startLogin(g, e.discordId, linkedRoles);
      let fired = false;
      const rec = recordingD1(hub.d1.members, async (sqls) => {
        if (!fired && sqls[0] === QUERIES.pairingPut.sql) {
          fired = true;
          await change(g, memberId);
        }
      });
      expect(outcome(await finish(l.flow, l.grant, rec.db))).toEqual([403, err(code)]);
      expect(fired).toBe(true);
      expect([await rows("pairing", g.guildId), await rows("contact_consent", g.guildId)]).toEqual([0, 0]);
      expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND discord_id_enc IS NOT NULL", g.guildId)).toBe(0);
    }
  });

  it("a login that opts in to linked roles links the existing member; a later plain login keeps the link", async () => {
    const g = await seedGuild(hub);
    const e = await enroll(g);
    const memberId = String(e.body["member_id"]);
    const l = await startLogin(g, e.discordId, true);
    expect((await finish(l.flow, l.grant)).res.status).toBe(200);
    const m = await memberRow(memberId);
    expect(await decryptAtRest(keys, { guildId: g.guildId, memberId, column: "discord_id_enc" }, bytesOf(m?.["discord_id_enc"]))).toBe(e.discordId);
    const plain = await startLogin(g, e.discordId);
    expect((await finish(plain.flow, plain.grant)).res.status).toBe(200);
    expect((await memberRow(memberId))?.["discord_id_enc"]).toEqual(m?.["discord_id_enc"]);
  });
});

describe("W1 at run time: a state take, then one guarded write batch; only SELECTs outside them", () => {
  const ENROLL = [QUERIES.memberEnroll.sql, QUERIES.inviteRedeem.sql, QUERIES.auditInsert.sql, QUERIES.auditInsert.sql];
  const LINK = [QUERIES.memberLinkDiscord.sql, QUERIES.contactOptIn.sql, QUERIES.auditInsert.sql, QUERIES.auditInsert.sql];
  it.each<[string, boolean, boolean, string[]]>([
    ["enroll", true, false, [...ENROLL, QUERIES.pairingPut.sql]],
    ["enroll with linked roles", true, true, [...ENROLL, ...LINK, QUERIES.pairingPut.sql]],
    ["login", false, false, [QUERIES.pairingPut.sql, QUERIES.memberLoginCount.sql, QUERIES.memberLoginRoll.sql]],
    ["login with linked roles", false, true, [QUERIES.pairingPut.sql, ...LINK, QUERIES.memberLoginCount.sql, QUERIES.memberLoginRoll.sql]],
  ])("%s", async (_what, isEnroll, linkedRoles, batch) => {
    const g = await seedGuild(hub);
    const discordId = fakeSnowflake();
    if (!isEnroll) await enroll(g, { discordId });
    const s = isEnroll ? await startEnroll(g, { discordId, linkedRoles }) : await startLogin(g, discordId, linkedRoles);
    const rec = recordingD1(hub.d1.members);
    expect((await finish(s.flow, s.grant, rec.db)).res.status).toBe(200);
    expect(rec.log.filter((r) => r.batch === 0).map((r) => r.sql)).toEqual([QUERIES.oauthStateTake.sql]);
    expect(rec.log.filter((r) => r.batch === 1).map((r) => r.sql)).toEqual(batch);
    expect(new Set(rec.log.map((r) => r.batch).filter((b) => b !== null))).toEqual(new Set([0, 1]));
    for (const r of rec.log.filter((x) => x.batch === null)) expect(r.sql).toMatch(/^SELECT /);
  });

  it("the callback is mounted at the registered redirect path, GET only", () => {
    expect(Object.entries(CALLBACK_ROUTES).map(([p, [m, h]]) => [p, m, h.name])).toEqual([["/v1/oauth/callback", "GET", "oauthCallback"], ["/v1/verify/bnet/callback", "GET", "callbackBnetVerify"]]);
  });

  it("callbackAbort maps only the guards' tokens and the one-account UNIQUE keys; anything else is a 500", () => {
    expect(callbackAbort(new Error("D1_ERROR: kg_redeem_invite: SQLITE_CONSTRAINT"))?.code).toBe("invite_invalid");
    expect(callbackAbort(new Error("x", { cause: new Error("kg_pairing_status") }))?.code).toBe("member_suspended");
    expect(callbackAbort(new Error("kg_pairing_member"))?.code).toBe("not_enrolled");
    expect(callbackAbort(new Error("UNIQUE constraint failed: member.guild_id, member.discord_login_hmac"))?.status).toBe(409);
    expect(callbackAbort(new Error("UNIQUE constraint failed: member.guild_id, member.discord_id_hmac"))?.code).toBe("already_enrolled");
    expect(callbackAbort(new Error("UNIQUE constraint failed: pairing.guild_id, pairing.code_hash"))).toBeNull();
    expect(callbackAbort(new Error("kg_oauth_invite"))).toBeNull();
    expect(callbackAbort("kg_redeem_invite")).toBeNull();
    expect([callbackAbort(new Error("CHECK constraint failed: kg_login_member"), T0)].map((h) => [h?.status, h?.code, h?.headers["Retry-After"]])).toEqual([[429, "login_throttled", String(Math.ceil((dayEnd(T0) - T0) / 1000))]]);
  });
});

describe("the state cookie is cleared on every response; configuration fails closed", () => {
  it("success, 400, 403, 405, 500 and 503 all carry the clearing Set-Cookie and no-store", async () => {
    const g = await seedGuild(hub);
    const res: Response[] = [];
    res.push((await enroll(g)).res);
    res.push(await hub.call(callbackRequest({})));
    const frozen = await startEnroll(g);
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    res.push(await hub.call(callbackRequest({ code: frozen.grant.code, state: frozen.flow.state }, frozen.flow.cookie)));
    await hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", g.guildId);
    res.push(await hub.call(new Request(`${HOST}/v1/oauth/callback`, { method: "POST" })));
    const boom = await startEnroll(g);
    const failing = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.memberEnroll.sql ? Promise.reject(new Error("test: D1 unavailable")) : undefined));
    res.push(await hub.call(callbackRequest({ code: boom.grant.code, state: boom.flow.state }, boom.flow.cookie), failing.db));
    res.push(await handle(callbackRequest({}), {}));
    expect(res.map((r) => r.status)).toEqual([200, 400, 403, 405, 500, 503]);
    for (const r of res) expect([r.headers.get("Set-Cookie"), r.headers.get("Cache-Control")]).toEqual([CLEAR_STATE_COOKIE, "no-store"]);
    expect(res[3]?.headers.get("Allow")).toBe("GET");
    expect(await enrolled(g.guildId)).toBe(1);
  });

  it.each(["DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET", "DISCORD_REDIRECT_URI"] as const)("without %s: 503 before any read or write; the state is not taken", async (missing) => {
    const g = await seedGuild(hub);
    const s = await startEnroll(g);
    const rec = recordingD1(hub.d1.members);
    const env = { ...hub.secrets, members: rec.db, [missing]: undefined };
    const res = await handle(callbackRequest({ code: s.grant.code, state: s.flow.state }, s.flow.cookie), { hub: () => hubDeps(env, { now: () => hub.now }, hub.idp.factory) });
    expect([res.status, await res.text()]).toEqual([503, '{"ok":false,"error":"hub_not_configured"}']);
    expect(rec.log).toEqual([]);
    expect(await rows("oauth_state", g.guildId)).toBe(1);
  });
});
