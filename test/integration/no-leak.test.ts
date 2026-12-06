// H-04b acceptance 11: no raw ID, signature, invite code or key reaches a log, an error body or header, an audit
// row or any stored row. Console and stdio are captured across every signed-write path (success, replay,
// stale, bad signature, revoked device, freeze refusal, bad body, approve conflicts, internal error).
// H-04c acceptance 5: across every OAuth start path, no raw state, browser-binding cookie, invite code, client
// address or secret reaches a log, an error, a stored row, or any response other than the one success response
// that hands the state (in the authorize URL) and the cookie (in Set-Cookie) to the browser that started.
// H-04d acceptance 7: across every OAuth callback path, no raw Discord ID, token, authorization code, state, cookie,
// pairing code or key reaches a log, an error, a header or a stored row; the pairing code appears only in its owner's
// success body, and the Discord ID and token only as ciphertext (opt-in).
// H-05b2 acceptance 7: across the upload paths (success, kept_newer, invalid document, future stamp, consent, throttle,
// guard, freeze, replay, internal error), the request body is never logged and no document value reaches an error, a
// header, the audit or any table but section; refusals carry codes and JSON Pointers only.
// H-05c: across the consent grant and heartbeat paths (success, re-grant replay, unknown group, stale version, bad
// body, query string, guard, freeze, no-op, internal error), no request value, device id, signature or key reaches a
// log, an error, a header, the audit or any table; refusals are bare codes.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { toHex } from "../../src/crypto/encoding.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { addMember, addPending, callbackRequest, createInvite, findLeaks, MIN, openHub, post, recordingD1, seedGuild, startFlow, type Hub } from "../helpers-hub.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

/** Every row of every member-D1 table as text (BLOBs as hex and latin1). */
const dumpMembers = (): Promise<string> => dumpMembersExcept();

/** H-05b2: the same, without `skip` (the section table, which holds an accepted upload by design). */
async function dumpMembersExcept(skip?: string): Promise<string> {
  const tables = (await hub.d1.members.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all<{ name: string }>()).results;
  const out: string[] = [];
  for (const { name } of tables.filter((t) => t.name !== skip)) {
    for (const row of (await hub.d1.members.prepare(`SELECT * FROM ${name}`).all()).results) {
      for (const v of Object.values(row)) {
        if (Array.isArray(v) || v instanceof ArrayBuffer) {
          const b = Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : (v as number[]));
          out.push(b.toString("hex"), b.toString("latin1"));
        } else out.push(String(v));
      }
    }
  }
  return out.join("\n");
}

describe("no leaks across the signed-write paths", () => {
  it("logs nothing; errors, headers, audit rows and stored rows hold no device id, signature, code or key", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    const responses: string[] = [];
    const signatures: string[] = [];
    const codes: string[] = [];
    let g: Awaited<ReturnType<typeof seedGuild>>;
    let officer: Awaited<ReturnType<typeof addMember>>;
    const keep = async (req: Request, db?: Parameters<Hub["call"]>[1]) => {
      signatures.push(req.headers.get("Kitguide-Signature") ?? "");
      const res = await hub.call(req, db);
      const text = await res.text();
      if (res.status === 201) codes.push((JSON.parse(text) as { invite_code: string }).invite_code);
      else if (res.status >= 400) responses.push(text, JSON.stringify([...res.headers.entries()]));
      return res.status;
    };
    try {
      g = await seedGuild(hub);
      officer = await addMember(hub, g.guildId, "officer");
      const sign = (body: unknown, path = "/v1/admin/invites", opts = {}) => hub.sign(officer.device, g.guildId, "POST", path, body, opts);
      const ok = await sign({});
      const again = ok.clone();
      expect(await keep(ok)).toBe(201);
      expect(await keep(again)).toBe(401); // replay
      expect(await keep(await sign({}, "/v1/admin/invites", { timestamp: hub.now - 6 * MIN }))).toBe(401); // stale
      expect(await keep(await sign({}, "/v1/admin/invites", { sendBody: '{"role":"officer"}' }))).toBe(401); // bad signature
      expect(await keep(await sign({ role: "x".repeat(40) }))).toBe(400);
      expect(await keep(await sign({ member_id: (await addMember(hub, g.guildId)).memberId }, "/v1/admin/approve"))).toBe(409);
      expect(await keep(await sign({ member_id: await addPending(hub, g.guildId) }, "/v1/admin/approve"))).toBe(200);
      expect(await keep(await sign({}), recordingD1(hub.d1.members, () => Promise.reject(new Error(`boom ${officer.device.deviceId} ${hub.secrets.HUB_LOOKUP_KEY}`))).db)).toBe(500);
      await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
      expect(await keep(await sign({}))).toBe(403); // freeze refusal (audited)
      await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, officer.device.deviceId);
      expect(await keep(await sign({}))).toBe(401); // revoked
    } finally {
      for (const s of spies) s.mockRestore();
    }
    const needles = [
      hub.secrets.HUB_DATA_KEY,
      hub.secrets.HUB_LOOKUP_KEY,
      officer.device.deviceId,
      g.owner.device.deviceId,
      toHex(officer.device.publicKey),
      Buffer.from(officer.device.publicKey).toString("base64url"),
      ...signatures,
      ...codes,
    ];
    expect(codes).toHaveLength(1);
    expect(logged).toEqual([]);
    expect(findLeaks(responses, needles)).toEqual([]);
    for (const r of responses.filter((x) => x.startsWith("{"))) expect(r).toMatch(/^\{"ok":false,"error":"[a-z_]+"\}$/);
    const audit = JSON.stringify((await hub.d1.members.prepare("SELECT * FROM audit WHERE guild_id = ?").bind(g.guildId).all()).results);
    expect(audit).toContain("frozen_write_refused");
    expect(findLeaks([audit], needles)).toEqual([]);
    // Stored rows: the device's own row holds its id and key, by design; nothing else may (keys, codes, signatures).
    expect(findLeaks([await dumpMembers()], [hub.secrets.HUB_DATA_KEY, hub.secrets.HUB_LOOKUP_KEY, ...signatures, ...codes])).toEqual([]);
  });

  it("OAuth starts: logs nothing; errors, stored rows and other headers hold no state, cookie, invite code, address or secret", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    const errors: string[] = [];
    const states: string[] = [];
    const cookies: string[] = [];
    const codes: string[] = [];
    const ips: string[] = [];
    const successHeaders: string[] = [];
    let n = 0;
    const send = async (path: string, body: Record<string, unknown>, db?: Parameters<Hub["call"]>[1], ip = `203.0.113.${++n}`) => {
      ips.push(ip);
      if (typeof body["invite_code"] === "string") codes.push(body["invite_code"]);
      const res = await hub.call(post(path, body, { "CF-Connecting-IP": ip }), db);
      const text = await res.text();
      if (res.status === 200) {
        const url = new URL((JSON.parse(text) as { authorize_url: string }).authorize_url);
        states.push(url.searchParams.get("state") ?? "");
        cookies.push(/^__Host-kg_oauth=([^;]+);/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "");
        expect(Object.keys(JSON.parse(text) as object).sort()).toEqual(["authorize_url", "ok"]);
        successHeaders.push(JSON.stringify([...res.headers.entries()].filter(([k]) => k.toLowerCase() !== "set-cookie")));
      } else errors.push(text, JSON.stringify([...res.headers.entries()]));
      return res.status;
    };
    let g: Awaited<ReturnType<typeof seedGuild>>;
    try {
      g = await seedGuild(hub);
      const E = "/v1/enroll/start";
      const inv = await createInvite(hub, g);
      expect(await send(E, { guild_id: g.guildId, invite_code: inv.code })).toBe(200);
      expect(await send("/v1/login/start", { guild_id: g.guildId, linked_roles: true })).toBe(200);
      expect(await send(E, { guild_id: g.guildId, invite_code: "Z".repeat(22) })).toBe(403);
      expect(await send(E, { guild_id: g.guildId, invite_code: inv.code, extra: inv.code })).toBe(400);
      const racing = await createInvite(hub, g);
      const seam = recordingD1(hub.d1.members, async (sqls) => {
        if (sqls[0] === QUERIES.oauthStatePut.sql) await hub.raw("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", hub.now, racing.inviteId);
      });
      expect(await send(E, { guild_id: g.guildId, invite_code: racing.code }, seam.db)).toBe(403);
      const boom = (sqls: readonly string[]) => (sqls[0] === QUERIES.oauthStatePut.sql ? Promise.reject(new Error(`boom ${inv.code} 203.0.113.99 ${hub.secrets.DISCORD_CLIENT_SECRET}`)) : undefined);
      expect(await send(E, { guild_id: g.guildId, invite_code: inv.code }, recordingD1(hub.d1.members, boom).db, "203.0.113.99")).toBe(500);
      const limited = "203.0.113.200";
      for (let i = 0; i < 5; i++) await send(E, { guild_id: g.guildId, invite_code: "Y".repeat(22) }, undefined, limited);
      expect(await send(E, { guild_id: g.guildId, invite_code: inv.code }, undefined, limited)).toBe(429);
    } finally {
      for (const s of spies) s.mockRestore();
    }
    expect(states).toHaveLength(2);
    const secrets = Object.values(hub.secrets);
    const needles = [...states, ...states.map((x) => x.split(".")[1] ?? ""), ...cookies, ...codes, ...ips, ...secrets];
    expect(logged).toEqual([]);
    expect(findLeaks(errors, needles)).toEqual([]);
    for (const r of errors.filter((x) => x.startsWith("{"))) expect(r).toMatch(/^\{"ok":false,"error":"[a-z_]+"\}$/);
    expect(findLeaks(successHeaders, needles)).toEqual([]);
    expect(findLeaks([await dumpMembers()], needles)).toEqual([]);
  });

  it("OAuth callback: logs nothing; errors, headers and stored rows hold no Discord ID, token, code, state, cookie, pairing code or key", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    const outputs: string[] = [];
    const pairingCodes: string[] = [];
    const needles: string[] = [];
    const statuses: number[] = [];
    /** Start (enroll if `invite` is set), consent at the fake Discord as `discordId`, then send the callback. */
    const flow = async (guildId: string, discordId: string, o: { invite?: string; linked?: boolean; scopes?: readonly string[]; mangle?: "no-cookie" | "deny"; db?: Parameters<Hub["call"]>[1]; fail?: "exchange" | "me" } = {}) => {
      const f = await startFlow(hub, guildId, { ...(o.invite === undefined ? {} : { inviteCode: o.invite }), linkedRoles: o.linked === true });
      const grant = hub.idp.consent(discordId, o.linked === true ? "identify_linked_roles" : "identify", o.scopes);
      needles.push(discordId, f.state, f.state.split(".")[1] ?? "", f.cookie, grant.code, grant.accessToken, grant.refreshToken, ...(o.invite === undefined ? [] : [o.invite]));
      if (o.fail) hub.idp.failNext = { at: o.fail, how: "throw" };
      const params = o.mangle === "deny" ? { error: "access_denied", state: f.state } : { code: grant.code, state: f.state };
      const res = await hub.call(callbackRequest(params, o.mangle === "no-cookie" ? undefined : f.cookie), o.db);
      const text = await res.text();
      statuses.push(res.status);
      if (res.status === 200) {
        const body = JSON.parse(text) as Record<string, unknown>;
        expect(Object.keys(body).sort()).toEqual(["member_id", "ok", "pairing_code", "status"]);
        pairingCodes.push(String(body["pairing_code"]));
        outputs.push(JSON.stringify({ ...body, pairing_code: "<owner's>" }));
      } else outputs.push(text);
      outputs.push(JSON.stringify([...res.headers.entries()]));
    };
    try {
      const g = await seedGuild(hub);
      const ids = Array.from({ length: 4 }, () => fakeSnowflake());
      const inv = async () => (await createInvite(hub, g)).code;
      await flow(g.guildId, ids[0] ?? "", { invite: await inv() });
      await flow(g.guildId, ids[1] ?? "", { invite: await inv(), linked: true });
      await flow(g.guildId, ids[0] ?? "");
      await flow(g.guildId, ids[1] ?? "", { linked: true });
      await flow(g.guildId, ids[0] ?? "", { invite: await inv() }); // 409 already_enrolled
      await flow(g.guildId, ids[2] ?? ""); // 403 not_enrolled
      await flow(g.guildId, ids[2] ?? "", { invite: await inv(), mangle: "no-cookie" }); // 400
      await flow(g.guildId, ids[2] ?? "", { invite: await inv(), mangle: "deny" }); // 400 oauth_denied
      await flow(g.guildId, ids[2] ?? "", { invite: await inv(), scopes: ["identify", "guilds"] }); // 502 scope
      await flow(g.guildId, ids[2] ?? "", { invite: await inv(), linked: true, fail: "exchange" }); // 502
      await flow(g.guildId, ids[2] ?? "", { invite: await inv(), linked: true, fail: "me" }); // 502
      const racing = await createInvite(hub, g);
      const seam = recordingD1(hub.d1.members, async (sqls) => {
        if (sqls[0] === QUERIES.memberEnroll.sql) await hub.raw("UPDATE invite SET revoked_at = ? WHERE invite_id = ?", hub.now, racing.inviteId);
      });
      await flow(g.guildId, ids[3] ?? "", { invite: racing.code, linked: true, db: seam.db }); // 403 invite_invalid
      const boom = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.memberEnroll.sql ? Promise.reject(new Error(`boom ${ids[3] ?? ""} ${hub.secrets.HUB_DATA_KEY}`)) : undefined));
      await flow(g.guildId, ids[3] ?? "", { invite: await inv(), linked: true, db: boom.db }); // 500
      await hub.raw("UPDATE member SET status = 'suspended' WHERE guild_id = ? AND discord_login_hmac IS NOT NULL", g.guildId);
      await flow(g.guildId, ids[1] ?? "", { linked: true }); // 403 member_suspended
    } finally {
      for (const sp of spies) sp.mockRestore();
    }
    expect(statuses).toEqual([200, 200, 200, 200, 409, 403, 400, 400, 502, 502, 502, 403, 500, 403]);
    const secrets = Object.values(hub.secrets);
    const all = [...needles, ...pairingCodes, ...pairingCodes.map((c) => c.replace(/-/g, "")), ...secrets];
    expect(logged).toEqual([]);
    expect(findLeaks(outputs, all)).toEqual([]);
    for (const r of outputs.filter((x) => x.startsWith('{"ok":false'))) expect(r).toMatch(/^\{"ok":false,"error":"[a-z_]+"\}$/);
    expect(findLeaks([await dumpMembers()], all)).toEqual([]);
  });

  it("H-05b2 upload: logs nothing (the body included); no response, header, audit row or other table holds a document value; errors carry codes and paths only", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    // Synthetic, distinctive document values: if any of them reaches a log, error, header or a table other than
    // section (where the accepted section is stored by design), the finder sees it.
    const families = ["leakprobe-family-alpha", "leakprobe-family-beta"];
    const versions = ["lp7.31.4-rc9", "lp8.44.1-rc2"];
    const doc = (observed: number, extra: Record<string, unknown> = {}) => ({
      format: "guildhub-share", schema_version: 1, generated_by: "kitguide", generated_at: new Date(observed).toISOString(),
      sections: [{ kind: "addons.inventory", section_version: 1, consent_group: "addons.inventory", observed_at: new Date(observed).toISOString(), source: "addon_files", confidence: "likely",
        entries: families.map((family, i) => ({ family, version: versions[i], managed: true, forever_compatible: true, ...extra })) }],
    });
    const outputs: string[] = [];
    const statuses: number[] = [];
    const saved = hub.now;
    let g: Awaited<ReturnType<typeof seedGuild>>;
    let frozen: Awaited<ReturnType<typeof seedGuild>>;
    try {
      g = await seedGuild(hub);
      frozen = await seedGuild(hub, "frozen");
      const m = await addMember(hub, g.guildId);
      const s = await addMember(hub, g.guildId, "member", "suspended");
      const f = await addMember(hub, frozen.guildId);
      for (const [gid, x] of [[g.guildId, m], [g.guildId, s], [frozen.guildId, f]] as const) await hub.tenant.query({ guildId: gid, memberId: x.memberId }, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
      const none = await addMember(hub, g.guildId);
      const keep = async (res: Response) => {
        statuses.push(res.status);
        outputs.push(await res.text(), JSON.stringify([...res.headers.entries()]));
      };
      const send = async (who: typeof m, body: unknown, db?: Parameters<Hub["call"]>[1], gid = g.guildId) => keep(await hub.call(await hub.sign(who.device, gid, "POST", "/v1/upload", body), db));
      const first = await hub.sign(m.device, g.guildId, "POST", "/v1/upload", doc(hub.now));
      await keep(await hub.call(first.clone())); // 200 stored
      await keep(await hub.call(first)); // 401 auth_replayed
      await send(m, doc(hub.now)); // 429 upload_throttled
      hub.now += 16 * MIN;
      await send(m, doc(hub.now - 20 * MIN)); // 200 kept_newer
      await send(m, doc(hub.now, { note: "leakprobe free text value" })); // 422 unknown_field
      await send(m, { ...doc(hub.now), sections: [{ ...doc(hub.now).sections[0], confidence: "leakprobe-confidence" }] }); // 422 enum_mismatch
      await send(m, doc(hub.now + 11 * MIN)); // 422 future_stamp
      await send(none, doc(hub.now)); // 403 consent_required
      await send(s, doc(hub.now)); // 403 member_suspended
      await send(f, doc(hub.now), undefined, frozen.guildId); // 403 guild_frozen (audited)
      await send(none, doc(hub.now), recordingD1(hub.d1.members, () => Promise.reject(new Error(`boom ${families[0] ?? ""} ${versions[0] ?? ""}`))).db); // 500
    } finally {
      for (const sp of spies) sp.mockRestore();
      hub.now = saved;
    }
    expect(statuses).toEqual([200, 401, 429, 200, 422, 422, 422, 403, 403, 403, 500]);
    const needles = [...families, ...versions, "leakprobe free text value", "leakprobe-confidence", ...Object.values(hub.secrets)];
    expect(logged).toEqual([]);
    expect(findLeaks(outputs, needles)).toEqual([]);
    for (const r of outputs.filter((x) => x.startsWith('{"ok":false'))) expect(r).toMatch(/^\{"ok":false,"error":"[a-z_]+"(,"reasons":\[\{"code":"[a-z_]+","path":"(\/([a-z_]+|[0-9]+))*"\}(,\{"code":"[a-z_]+","path":"(\/([a-z_]+|[0-9]+))*"\})*\])?\}$/);
    // Only the section table holds the accepted values; audit and every other table hold none of them.
    const audit = JSON.stringify((await hub.d1.members.prepare("SELECT * FROM audit WHERE guild_id IN (?, ?)").bind(g.guildId, frozen.guildId).all()).results);
    expect(audit).toContain("frozen_write_refused");
    expect(findLeaks([audit], needles)).toEqual([]);
    const section = JSON.stringify((await hub.d1.members.prepare("SELECT body FROM section WHERE guild_id = ?").bind(g.guildId).all()).results);
    expect(findLeaks([section], families)).toEqual(families);
    expect(findLeaks([await dumpMembersExcept("section")], needles)).toEqual([]);
  });

  it("H-05c consent grant and heartbeat: logs nothing; no response, header, audit row or table holds a body or query value, a device id, a signature or a key; errors are bare codes", async () => {
    const logged: string[] = [];
    const spies = [
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")))),
      vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
      vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (logged.push(String(c)), true)),
    ];
    // Synthetic, distinctive request values: none may reach a log, an error, a header, the audit or any table.
    const probes = ["leakprobe.group.alpha", "leakprobe-field-beta", "leakprobe-value-gamma", "leakprobe-query-delta", "leakprobe-heartbeat-body"];
    const outputs: string[] = [];
    const statuses: number[] = [];
    const signatures: string[] = [];
    const saved = hub.now;
    let g: Awaited<ReturnType<typeof seedGuild>>;
    let frozen: Awaited<ReturnType<typeof seedGuild>>;
    let m: Awaited<ReturnType<typeof addMember>>;
    let f: Awaited<ReturnType<typeof addMember>>;
    try {
      g = await seedGuild(hub);
      frozen = await seedGuild(hub, "frozen");
      m = await addMember(hub, g.guildId);
      f = await addMember(hub, frozen.guildId);
      const s = await addMember(hub, g.guildId, "member", "suspended");
      const keep = async (req: Request, db?: Parameters<Hub["call"]>[1]) => {
        signatures.push(req.headers.get("Kitguide-Signature") ?? "");
        const res = await hub.call(req, db);
        statuses.push(res.status);
        outputs.push(await res.text(), JSON.stringify([...res.headers.entries()]));
      };
      const grant = (who: typeof m, body: unknown, gid = g.guildId, path = "/v1/consent/grant") => hub.sign(who.device, gid, "POST", path, body);
      const beat = (who: typeof m, gid = g.guildId, opts = {}) => hub.sign(who.device, gid, "POST", "/v1/heartbeat", undefined, opts);
      const ok = { consent_group: "addons.inventory", catalog_version: 1, section_version: 1 };
      const first = await grant(m, ok);
      const copy = first.clone();
      await keep(first); // 200 granted
      await keep(copy); // 401 auth_replayed
      await keep(await grant(m, { ...ok, consent_group: probes[0] })); // 422 unknown_consent_group
      await keep(await grant(m, { ...ok, catalog_version: 2 })); // 409 consent_version_mismatch
      await keep(await grant(m, { ...ok, [probes[1] ?? ""]: probes[2] })); // 400 bad_request
      await keep(await grant(m, ok, g.guildId, `/v1/consent/grant?q=${probes[3] ?? ""}`)); // 400 bad_request (query)
      await keep(await grant(s, ok)); // 403 member_suspended
      await keep(await grant(f, ok, frozen.guildId)); // 403 guild_frozen (audited)
      await keep(await grant(m, ok), recordingD1(hub.d1.members, () => Promise.reject(new Error(`boom ${m.device.deviceId} ${hub.secrets.HUB_LOOKUP_KEY}`))).db); // 500
      await keep(await beat(m)); // 200 slot taken
      await keep(await beat(m)); // 200 no-op
      await keep(await beat(m, g.guildId, { rawBody: probes[4] })); // 400 bad_request
      await keep(await hub.sign(m.device, g.guildId, "POST", `/v1/heartbeat?${probes[3] ?? ""}`)); // 400 bad_request (query)
      await keep(await beat(f, frozen.guildId)); // 403 guild_frozen (audited once per window)
      await keep(await beat(s)); // 403 member_suspended
      hub.now += 16 * 60_000;
      await keep(await beat(m), recordingD1(hub.d1.members, () => Promise.reject(new Error(`boom ${probes[4] ?? ""}`))).db); // 500
    } finally {
      for (const sp of spies) sp.mockRestore();
      hub.now = saved;
    }
    expect(statuses).toEqual([200, 401, 422, 409, 400, 400, 403, 403, 500, 200, 200, 400, 400, 403, 403, 500]);
    const needles = [...probes, m.device.deviceId, f.device.deviceId, toHex(m.device.publicKey), Buffer.from(m.device.publicKey).toString("base64url"), ...signatures, ...Object.values(hub.secrets)];
    expect(logged).toEqual([]);
    expect(findLeaks(outputs, needles)).toEqual([]);
    for (const r of outputs.filter((x) => x.startsWith('{"ok":false'))) expect(r).toMatch(/^\{"ok":false,"error":"[a-z_]+"\}$/);
    // Successes carry only catalog values, the hub's clock reading and the slot flag.
    for (const r of outputs.filter((x) => x.startsWith('{"ok":true'))) expect(r).toMatch(/^\{"ok":true,("consent_group":"addons\.inventory","audience":"guild","catalog_version":1,"section_version":1,"granted_at":[0-9]+|"slot_taken":(true|false))\}$/);
    const audit = JSON.stringify((await hub.d1.members.prepare("SELECT * FROM audit WHERE guild_id IN (?, ?)").bind(g.guildId, frozen.guildId).all()).results);
    expect(audit).toContain("consent_grant");
    expect(audit).toContain("frozen_write_refused");
    expect(findLeaks([audit], needles)).toEqual([]);
    // Stored rows: the device's own row holds its id and key, by design; nothing else may (probes, keys, signatures).
    expect(findLeaks([await dumpMembers()], [...probes, ...signatures, ...Object.values(hub.secrets)])).toEqual([]);
  });

  it("the leak finder finds a planted leak (the check is not vacuous)", () => {
    const planted = `x${"k".repeat(10)}y`;
    expect(findLeaks([`log: ${planted}`], [planted, "short"])).toEqual([planted]);
  });
});
