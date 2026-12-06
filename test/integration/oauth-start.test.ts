// H-04c acceptance on local D1 (packet hub-h-04c, items 1-5): the OAuth start routes through handle(), with a
// fake Discord IdP, throwaway keys and random Discord secrets made at run time. The global fetch rejects and must
// stay uncalled (openHub's dispose fails this file otherwise).
//   1. exact scope sets per path; unknown fields refused;
//   2. used, expired, revoked, unknown, malformed and other-guild invites: 403 invite_invalid, counted, no state;
//      a valid start does not redeem the invite and gives its invite slot back;
//   3. invite or guild changed between the pre-read and the state batch: the batch aborts, nothing is stored;
//      an invite must outlive the state it starts (expires_at > now + the state TTL), at the pre-read and in the
//      trigger, so an invite expiring while the batch is in flight gets no state (H-04c fixup 1);
//   4. W1 at run time: a reservation batch, then one state batch whose first statement is the guarded insert;
//   5. the state is stored only as a keyed hash, lives 10 minutes, and is bound to a __Host- cookie.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { SCOPES } from "../../src/auth/discord.ts";
import { INVITE_TTL_MS } from "../../src/auth/invite.ts";
import { BROWSER_RE, CLEAR_STATE_COOKIE, OAUTH_STATE_TTL_MS, STATE_COOKIE, STATE_RE } from "../../src/auth/oauth-state.ts";
import { importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { handle, hubDeps, START_ROUTES } from "../../src/index.ts";
import { startAbort } from "../../src/routes/enroll.ts";
import { newId } from "../helpers-d1.ts";
import { createInvite, HOST, MIN, openHub, post, recordingD1, seedGuild, T0, type Hub, type Seeded } from "../helpers-hub.ts";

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

const ENROLL = "/v1/enroll/start";
const LOGIN = "/v1/login/start";
let ipN = 0;
const freshIp = () => `198.51.100.${(++ipN % 250) + 1}`;

interface Started {
  readonly res: Response;
  readonly body: Record<string, unknown>;
  readonly url: URL | null;
  readonly state: string;
  readonly cookie: string;
}

async function start(path: string, body: unknown, ip = freshIp(), db?: Parameters<Hub["call"]>[1]): Promise<Started> {
  const res = await hub.call(post(path, body, { "CF-Connecting-IP": ip }), db);
  const json = (await res.json()) as Record<string, unknown>;
  const url = typeof json["authorize_url"] === "string" ? new URL(json["authorize_url"]) : null;
  const cookie = /^__Host-kg_oauth=([^;]*);/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
  return { res, body: json, url, state: url?.searchParams.get("state") ?? "", cookie };
}
const outcome = (s: Started) => [s.res.status, s.body];
const stateRows = async (guildId: string) => (await hub.d1.members.prepare("SELECT * FROM oauth_state WHERE guild_id = ?").bind(guildId).all()).results;
/** Attempts counted in the bucket's live window (the guild counter; H-04d fixup 0). */
const attempts = (guildId: string, bucket: string) => hub.count("SELECT coalesce(sum(n), 0) AS n FROM attempt_counter WHERE guild_id = ? AND bucket = ? AND scope = 'guild' AND expires_at > ?", guildId, bucket, hub.now);
const inviteRow = async (inviteId: string) => (await hub.d1.members.prepare("SELECT redeemed_by, redeemed_at, revoked_at FROM invite WHERE invite_id = ?").bind(inviteId).all()).results[0];
const bytesOf = (v: unknown) => new Uint8Array(v as number[]);
const INVALID = { ok: false, error: "invite_invalid" };

describe("only the approved scopes are requested (D-025)", () => {
  it.each<[string, string, boolean | undefined, readonly string[]]>([
    ["enroll", ENROLL, undefined, ["identify"]],
    ["enroll, linked_roles false", ENROLL, false, ["identify"]],
    ["enroll with linked roles", ENROLL, true, ["identify", "role_connections.write"]],
    ["login", LOGIN, undefined, ["identify"]],
    ["login, linked_roles false", LOGIN, false, ["identify"]],
    ["login with linked roles", LOGIN, true, ["identify", "role_connections.write"]],
  ])("%s asks for exactly %#", async (_name, path, linked, scopes) => {
    const g = await seedGuild(hub);
    const body: Record<string, unknown> = { guild_id: g.guildId };
    if (linked !== undefined) body["linked_roles"] = linked;
    if (path === ENROLL) body["invite_code"] = (await createInvite(hub, g)).code;
    const s = await start(path, body);
    expect(s.res.status).toBe(200);
    expect(s.url?.origin + (s.url?.pathname ?? "")).toBe("https://discord.com/oauth2/authorize");
    expect(s.url?.searchParams.get("scope")?.split(" ")).toEqual(scopes);
    expect([...(s.url?.searchParams.keys() ?? [])].sort()).toEqual(["client_id", "prompt", "redirect_uri", "response_type", "scope", "state"]);
    expect(Object.fromEntries([...(s.url?.searchParams ?? [])].filter(([k]) => k !== "state" && k !== "scope"))).toEqual({
      response_type: "code", client_id: hub.secrets.DISCORD_CLIENT_ID, redirect_uri: hub.secrets.DISCORD_REDIRECT_URI, prompt: "consent",
    });
    expect(hub.idp.authorizeCalls.at(-1)?.scopes).toEqual(scopes);
    expect((await stateRows(g.guildId)).map((r) => r["scope_set"])).toEqual([scopes.length === 2 ? "identify_linked_roles" : "identify"]);
  });

  it("the scope table holds exactly the two D-025 sets", () => {
    expect(SCOPES).toEqual({ identify: ["identify"], identify_linked_roles: ["identify", "role_connections.write"] });
  });

  it.each<[string, Record<string, unknown>]>([
    ["a scope field", { scope: "identify email" }],
    ["a scopes field", { scopes: ["guilds"] }],
    ["linked_roles as a string", { linked_roles: "true" }],
    ["linked_roles as a number", { linked_roles: 1 }],
    ["linked_roles null", { linked_roles: null }],
    ["a prompt field", { prompt: "none" }],
  ])("refuses %s (400 bad_request, nothing counted or stored)", async (_what, extra) => {
    const g = await seedGuild(hub);
    const code = (await createInvite(hub, g)).code;
    for (const [path, body] of [[LOGIN, { guild_id: g.guildId, ...extra }], [ENROLL, { guild_id: g.guildId, invite_code: code, ...extra }]] as const) {
      expect(outcome(await start(path, body))).toEqual([400, { ok: false, error: "bad_request" }]);
    }
    expect(await hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await stateRows(g.guildId)).toEqual([]);
  });
});

describe("enroll start checks the invite and does not redeem it", () => {
  it("a valid invite: 200, the invite stays unredeemed, its invite slot is given back, one oauth slot is kept", async () => {
    const g = await seedGuild(hub);
    const inv = await createInvite(hub, g);
    hub.now = T0 + MIN;
    const s = await start(ENROLL, { guild_id: g.guildId, invite_code: inv.code });
    expect(s.res.status).toBe(200);
    expect(Object.keys(s.body).sort()).toEqual(["authorize_url", "ok"]);
    expect(await inviteRow(inv.inviteId)).toEqual({ redeemed_by: null, redeemed_at: null, revoked_at: null });
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([0, 1]);
    const rows = await stateRows(g.guildId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.["invite_id"]).toBe(inv.inviteId);
    expect([rows[0]?.["created_at"], rows[0]?.["expires_at"]]).toEqual([T0 + MIN, T0 + MIN + OAUTH_STATE_TTL_MS]);
  });

  it("a login start binds no invite", async () => {
    const g = await seedGuild(hub);
    expect((await start(LOGIN, { guild_id: g.guildId })).res.status).toBe(200);
    expect((await stateRows(g.guildId)).map((r) => r["invite_id"])).toEqual([null]);
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([0, 1]);
  });

  const BAD: [string, (g: Seeded) => Promise<string>][] = [
    ["unknown", () => Promise.resolve("A".repeat(22))],
    ["malformed", () => Promise.resolve("not-an-invite")],
    ["used", async (g) => {
      const inv = await createInvite(hub, g);
      await hub.raw("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE invite_id = ?", newId(), T0, inv.inviteId);
      return inv.code;
    }],
    ["revoked", async (g) => {
      const inv = await createInvite(hub, g);
      await hub.raw("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0, inv.inviteId);
      return inv.code;
    }],
    ["expired (7 days)", async (g) => {
      const inv = await createInvite(hub, g);
      hub.now = T0 + INVITE_TTL_MS;
      return inv.code;
    }],
    ["of another guild", async () => (await createInvite(hub, await seedGuild(hub))).code],
  ];

  it.each(BAD)("%s invite: 403 invite_invalid, counted as a failed invite, no state stored", async (_what, make) => {
    const g = await seedGuild(hub);
    const code = await make(g);
    const before = hub.idp.authorizeCalls.length;
    expect(outcome(await start(ENROLL, { guild_id: g.guildId, invite_code: code }))).toEqual([403, INVALID]);
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([1, 1]);
    expect(await stateRows(g.guildId)).toEqual([]);
    expect(hub.idp.authorizeCalls.length).toBe(before);
  });

  // An invite must outlive the state it starts (H-04c fixup 1): expires_at > now + OAUTH_STATE_TTL_MS.
  it.each<[string, boolean, number]>([
    ["1 ms after the request clock", false, 1],
    ["1 minute after", false, MIN],
    ["1 ms before now + the state TTL", false, OAUTH_STATE_TTL_MS - 1],
    ["exactly at now + the state TTL", false, OAUTH_STATE_TTL_MS],
    ["1 ms after now + the state TTL", true, OAUTH_STATE_TTL_MS + 1],
  ])("pre-read: an invite expiring %s → accepted: %s", async (_what, ok, left) => {
    const g = await seedGuild(hub);
    const inv = await createInvite(hub, g);
    hub.now = T0 + MIN;
    await hub.raw("UPDATE invite SET expires_at = ? WHERE invite_id = ?", hub.now + left, inv.inviteId);
    const s = await start(ENROLL, { guild_id: g.guildId, invite_code: inv.code });
    if (ok) {
      expect(s.res.status).toBe(200);
      expect((await stateRows(g.guildId)).map((r) => [r["invite_id"], r["expires_at"]])).toEqual([[inv.inviteId, hub.now + OAUTH_STATE_TTL_MS]]);
      expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([0, 1]);
    } else {
      expect(outcome(s)).toEqual([403, INVALID]);
      expect(await stateRows(g.guildId)).toEqual([]);
      expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([1, 1]);
    }
  });

  it.each<[string, "frozen" | "closed", string]>([
    ["frozen", "frozen", "guild_frozen"],
    ["closed", "closed", "guild_closed"],
  ])("a %s guild refuses both starts before counting anything", async (_what, status, code) => {
    const g = await seedGuild(hub, status);
    expect(outcome(await start(LOGIN, { guild_id: g.guildId }))).toEqual([403, { ok: false, error: code }]);
    expect(outcome(await start(ENROLL, { guild_id: g.guildId, invite_code: "A".repeat(22) }))).toEqual([403, { ok: false, error: code }]);
    expect(await hub.count("SELECT count(*) AS n FROM attempt_counter WHERE guild_id = ?", g.guildId)).toBe(0);
  });

  it("an unknown or malformed guild: 404 guild_not_found / 400 bad_request", async () => {
    expect(outcome(await start(LOGIN, { guild_id: newId() }))).toEqual([404, { ok: false, error: "guild_not_found" }]);
    expect(outcome(await start(LOGIN, { guild_id: "G".repeat(32) }))).toEqual([400, { ok: false, error: "bad_request" }]);
    expect(outcome(await start(ENROLL, { guild_id: newId(), invite_code: "A".repeat(22) }))).toEqual([404, { ok: false, error: "guild_not_found" }]);
  });

  it("refuses a body that is not a JSON object, or too large", async () => {
    const g = await seedGuild(hub);
    for (const raw of ["[]", "null", "{", '"x"']) {
      const res = await hub.call(new Request(`${HOST}${LOGIN}`, { method: "POST", body: raw }));
      expect([raw, res.status]).toEqual([raw, 400]);
    }
    const big = await hub.call(post(LOGIN, { guild_id: g.guildId, pad: "x".repeat(2000) }));
    expect([big.status, await big.json()]).toEqual([413, { ok: false, error: "body_too_large" }]);
  });
});

describe("W1: the state batch itself proves the invite and the guild (test seam before the batch)", () => {
  /** A members D1 that runs `change` once, just before the start's state batch. */
  const seam = (change: () => Promise<unknown>) => {
    let fired = false;
    return recordingD1(hub.d1.members, async (sqls) => {
      if (!fired && sqls[0] === QUERIES.oauthStatePut.sql) {
        fired = true;
        await change();
      }
    });
  };

  it.each<[string, (inviteId: string, g: Seeded) => Promise<unknown>, string]>([
    ["revoked", (id) => hub.raw("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", T0 + MIN, id), "invite_invalid"],
    ["redeemed", (id) => hub.raw("UPDATE invite SET redeemed_by = ?, redeemed_at = ? WHERE invite_id = ?", newId(), T0 + MIN, id), "invite_invalid"],
    ["expired", (id) => hub.raw("UPDATE invite SET expires_at = created_at + 1 WHERE invite_id = ?", id), "invite_invalid"],
    ["guild frozen", (_id, g) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId), "guild_frozen"],
    ["guild closed", (_id, g) => hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId), "guild_closed"],
  ])("invite %s in between: %s, no state, the invite reservation is kept", async (_what, change, code) => {
    const g = await seedGuild(hub);
    const inv = await createInvite(hub, g);
    hub.now = T0 + MIN;
    const rec = seam(() => change(inv.inviteId, g));
    const before = hub.idp.authorizeCalls.length;
    expect(outcome(await start(ENROLL, { guild_id: g.guildId, invite_code: inv.code }, freshIp(), rec.db))).toEqual([403, { ok: false, error: code }]);
    expect(await stateRows(g.guildId)).toEqual([]);
    expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([1, 1]);
    expect(hub.idp.authorizeCalls.length).toBe(before);
    expect(rec.log.filter((r) => r.batch === 1).map((r) => r.sql)[0]).toBe(QUERIES.oauthStatePut.sql);
  });

  // The review-1 race: the pre-read sees a 7-day invite, then (seam) its expiry moves to just after the request
  // clock, as if it expired while the state batch was in flight. The trigger must refuse any invite that does not
  // outlive the state (invite.expires_at > NEW.expires_at), not merely one already expired at created_at.
  it.each<[string, boolean, number]>([
    ["1 ms after the request clock", false, 1],
    ["1 ms before now + the state TTL", false, OAUTH_STATE_TTL_MS - 1],
    ["exactly at now + the state TTL", false, OAUTH_STATE_TTL_MS],
    ["1 ms after now + the state TTL", true, OAUTH_STATE_TTL_MS + 1],
  ])("trigger: invite set in between to expire %s → accepted: %s", async (_what, ok, left) => {
    const g = await seedGuild(hub);
    const inv = await createInvite(hub, g);
    hub.now = T0 + MIN;
    const rec = seam(() => hub.raw("UPDATE invite SET expires_at = ? WHERE invite_id = ?", hub.now + left, inv.inviteId));
    const before = hub.idp.authorizeCalls.length;
    const s = await start(ENROLL, { guild_id: g.guildId, invite_code: inv.code }, freshIp(), rec.db);
    expect(rec.log.filter((r) => r.batch === 1).map((r) => r.sql)[0]).toBe(QUERIES.oauthStatePut.sql);
    if (ok) {
      expect(s.res.status).toBe(200);
      expect((await stateRows(g.guildId)).map((r) => r["invite_id"])).toEqual([inv.inviteId]);
      expect(hub.idp.authorizeCalls.length).toBe(before + 1);
    } else {
      expect(outcome(s)).toEqual([403, INVALID]);
      expect(await stateRows(g.guildId)).toEqual([]);
      expect([await attempts(g.guildId, "invite"), await attempts(g.guildId, "oauth")]).toEqual([1, 1]);
      expect(hub.idp.authorizeCalls.length).toBe(before);
    }
  });

  it.each<[string, string]>([
    ["frozen", "guild_frozen"],
    ["closed", "guild_closed"],
  ])("login start: guild %s in between → %s, no state", async (status, code) => {
    const g = await seedGuild(hub);
    const rec = seam(() => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g.guildId));
    expect(outcome(await start(LOGIN, { guild_id: g.guildId }, freshIp(), rec.db))).toEqual([403, { ok: false, error: code }]);
    expect(await stateRows(g.guildId)).toEqual([]);
  });

  it("startAbort maps only the trigger's tokens; anything else is a 500", () => {
    expect(startAbort(new Error("D1_ERROR: kg_oauth_invite: SQLITE_CONSTRAINT"))?.code).toBe("invite_invalid");
    expect(startAbort(new Error("x", { cause: new Error("kg_oauth_frozen") }))?.code).toBe("guild_frozen");
    expect(startAbort(new Error("kg_oauth_other"))).toBeNull();
    expect(startAbort(new Error("kg_guard_device"))).toBeNull();
    expect(startAbort("kg_oauth_invite")).toBeNull();
  });
});

describe("W1 at run time: a reservation batch, then one guarded state batch; only SELECTs outside them", () => {
  const FIXTURES: Record<string, (g: Seeded) => Promise<Record<string, unknown>>> = {
    [ENROLL]: async (g) => ({ guild_id: g.guildId, invite_code: (await createInvite(hub, g)).code }),
    [LOGIN]: (g) => Promise.resolve({ guild_id: g.guildId }),
  };

  it("every mounted start route has a fixture here", () => {
    expect(Object.keys(FIXTURES).sort()).toEqual(Object.keys(START_ROUTES).sort());
  });

  it.each(Object.keys(START_ROUTES))("%s", async (path) => {
    const g = await seedGuild(hub);
    const body = await FIXTURES[path]?.(g);
    const rec = recordingD1(hub.d1.members);
    expect((await start(path, body, freshIp(), rec.db)).res.status).toBe(200);
    expect(new Set(rec.log.map((r) => r.batch).filter((b) => b !== null))).toEqual(new Set([0, 1]));
    const reservation = rec.log.filter((r) => r.batch === 0).map((r) => r.sql);
    // Counter buckets: oauth and its day budget oauth_day (fixup 2), and for enroll invite.
    const buckets = path === ENROLL ? 3 : 2;
    // H-04d: the counts first (every client counter, then every guild counter), then one capped trim per bucket.
    expect(reservation).toEqual([...Array.from({ length: 2 * buckets }, () => QUERIES.attemptCount.sql), ...Array.from({ length: buckets }, () => QUERIES.attemptCountTrim.sql)]);
    const state = rec.log.filter((r) => r.batch === 1).map((r) => r.sql);
    expect(state).toEqual(path === ENROLL ? [QUERIES.oauthStatePut.sql, QUERIES.attemptUncount.sql, QUERIES.attemptUncount.sql, QUERIES.oauthStateTrim.sql] : [QUERIES.oauthStatePut.sql, QUERIES.oauthStateTrim.sql]);
    for (const r of rec.log.filter((x) => x.batch === null)) expect(r.sql).toMatch(/^SELECT /);
  });

  it.each(Object.entries(START_ROUTES))("%s refuses other methods with 405", async (path, [method]) => {
    const res = await hub.call(new Request(`${HOST}${path}`, { method: "GET" }));
    expect([res.status, res.headers.get("Allow")]).toEqual([405, method]);
  });
});

describe("the state: keyed hash only, 10 minutes, bound to the browser", () => {
  it("stores HMAC(state) and HMAC(cookie), never either value; the state names the guild", async () => {
    const g = await seedGuild(hub);
    const s = await start(LOGIN, { guild_id: g.guildId });
    expect(STATE_RE.exec(s.state)?.[1]).toBe(g.guildId);
    expect(s.cookie).toMatch(BROWSER_RE);
    expect(s.cookie).not.toBe(s.state.split(".")[1]);
    const [row] = await stateRows(g.guildId);
    expect(bytesOf(row?.["state_hash"])).toEqual(await lookupHash(keys, "oauth-state", s.state));
    expect(bytesOf(row?.["browser_hash"])).toEqual(await lookupHash(keys, "oauth-browser", s.cookie));
    expect(Object.keys(row ?? {}).sort()).toEqual(["browser_hash", "created_at", "expires_at", "guild_id", "invite_id", "scope_set", "state_hash"]);
  });

  it("the cookie is __Host-, Secure, HttpOnly, SameSite=Lax, Path=/, no Domain, for the state's 10 minutes", async () => {
    const g = await seedGuild(hub);
    const s = await start(LOGIN, { guild_id: g.guildId });
    const [pair, ...attrs] = (s.res.headers.get("Set-Cookie") ?? "").split("; ");
    expect(pair).toBe(`${STATE_COOKIE}=${s.cookie}`);
    expect(STATE_COOKIE.startsWith("__Host-")).toBe(true);
    expect(attrs.sort()).toEqual(["HttpOnly", "Max-Age=600", "Path=/", "SameSite=Lax", "Secure"]);
    // The callback (H-04d) clears it with the same attributes.
    const [clearPair, ...clearAttrs] = CLEAR_STATE_COOKIE.split("; ");
    expect([clearPair, clearAttrs.sort()]).toEqual([`${STATE_COOKIE}=`, ["HttpOnly", "Max-Age=0", "Path=/", "SameSite=Lax", "Secure"]]);
  });

  it("each start gets its own state and cookie", async () => {
    const g = await seedGuild(hub);
    const a = await start(LOGIN, { guild_id: g.guildId });
    const b = await start(LOGIN, { guild_id: g.guildId });
    expect(new Set([a.state, b.state]).size).toBe(2);
    expect(new Set([a.cookie, b.cookie]).size).toBe(2);
    expect(await stateRows(g.guildId)).toHaveLength(2);
  });

  it("a start trims its guild's expired states, and only those", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    await start(LOGIN, { guild_id: g.guildId });
    await start(LOGIN, { guild_id: other.guildId });
    hub.now = T0 + OAUTH_STATE_TTL_MS;
    await start(LOGIN, { guild_id: g.guildId });
    expect((await stateRows(g.guildId)).map((r) => r["created_at"])).toEqual([T0 + OAUTH_STATE_TTL_MS]);
    expect(await stateRows(other.guildId)).toHaveLength(1);
  });

  it("responses carry the security headers and Cache-Control: no-store, on success and on error", async () => {
    const g = await seedGuild(hub);
    for (const s of [await start(LOGIN, { guild_id: g.guildId }), await start(ENROLL, { guild_id: g.guildId, invite_code: "A".repeat(22) })]) {
      for (const [h, v] of Object.entries({ "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY" })) {
        expect([h, s.res.headers.get(h)]).toEqual([h, v]);
      }
    }
  });
});

describe("Discord configuration fails closed", () => {
  it.each<[string, Record<string, string | undefined>]>([
    ["no client id", { DISCORD_CLIENT_ID: undefined }],
    ["a non-numeric client id", { DISCORD_CLIENT_ID: "not-an-id" }],
    ["no client secret", { DISCORD_CLIENT_SECRET: undefined }],
    ["no redirect URI", { DISCORD_REDIRECT_URI: undefined }],
    ["an http redirect URI", { DISCORD_REDIRECT_URI: "http://hub.invalid/v1/oauth/callback" }],
    ["a redirect URI on another path", { DISCORD_REDIRECT_URI: "https://hub.invalid/elsewhere" }],
  ])("%s: 503 hub_not_configured before any read or write", async (_what, over) => {
    const g = await seedGuild(hub);
    const rec = recordingD1(hub.d1.members);
    const env = { members: rec.db, ...hub.secrets, ...over };
    const call = (req: Request) => handle(req, { hub: () => hubDeps(env, { now: () => hub.now }, hub.idp.factory) });
    for (const req of [post(LOGIN, { guild_id: g.guildId }), post(ENROLL, { guild_id: g.guildId, invite_code: "A".repeat(22) })]) {
      const res = await call(req);
      expect([res.status, await res.text()]).toEqual([503, '{"ok":false,"error":"hub_not_configured"}']);
    }
    expect(rec.log).toEqual([]);
  });

  it("the signed routes do not need the Discord secrets", async () => {
    const g = await seedGuild(hub);
    const env = { members: hub.d1.members, HUB_DATA_KEY: hub.secrets.HUB_DATA_KEY, HUB_LOOKUP_KEY: hub.secrets.HUB_LOOKUP_KEY };
    const res = await handle(await hub.sign(g.owner.device, g.guildId, "POST", "/v1/admin/invites", {}), { hub: () => hubDeps(env, { now: () => hub.now }, hub.idp.factory) });
    expect(res.status).toBe(201);
  });
});
