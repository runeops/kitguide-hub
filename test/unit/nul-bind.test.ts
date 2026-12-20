// The tenant layer stands between a NUL byte and the TEXT CHECKs that length() and GLOB cannot see past (schema.test.ts pins those): every id,
// enum, code and catalog-key class matches the whole value, and every write route of the router refuses a NUL field before it is bound.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildBnetAuthorizeUrl } from "../../src/auth/bnet.ts";
import { sealBnetState } from "../../src/auth/bnet-seal.ts";
import { newBrowserBinding } from "../../src/auth/oauth-state.ts";
import { lookupHash } from "../../src/crypto/at-rest.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import { COLUMNS, TEXT_CLASSES, type ColumnSpec } from "../../src/db/columns.ts";
import type { D1Database, D1PreparedStatement, D1Result } from "../../src/db/d1.ts";
import { CATALOG_KEY_RE, ID_RE } from "../../src/db/tenant.ts";
import * as router from "../../src/index.ts";
import { ROOT } from "../helpers.ts";
import { addMember, addPending, callbackRequest, createInvite, HOST, openHub, seedGuild, startFlow, TestDevice, type Hub, type Seeded } from "../helpers-hub.ts";

const nul = (v: string) => ["\0" + v.slice(1), v.slice(0, v.length >> 1) + "\0" + v.slice((v.length >> 1) + 1), v.slice(0, -1) + "\0", v + "\0", v + "\0C:/Users/x"];
const specs = [...Object.entries(COLUMNS.members), ...Object.entries(COLUMNS.forget_log)].flatMap(([t, cols]) => Object.entries(cols as Record<string, ColumnSpec>).filter(([, s]) => TEXT_CLASSES.includes(s.class)).map(([c, s]) => [`${t}.${c}`, s] as const));

it.each(specs.filter(([, s]) => ["id", "enum", "code_enum", "catalog_key"].includes(s.class)))("%s: its class refuses the value with a NUL anywhere", (_name, spec) => {
  const valid = spec.class === "id" ? "0123456789abcdef0123456789abcdef" : spec.class === "catalog_key" ? "addons.inventory" : (spec.values?.[0] ?? "");
  const accepts = (v: string) => (spec.class === "id" ? ID_RE.test(v) : spec.class === "catalog_key" ? CATALOG_KEY_RE.test(v) : (spec.values ?? []).includes(v));
  expect(accepts(valid)).toBe(true);
  for (const bad of nul(valid)) expect([JSON.stringify(bad), accepts(bad)]).toEqual([JSON.stringify(bad), false]);
});

// Every route of every exported *_ROUTES table but the signed reads; each string field of a fixture's fresh request takes each variant.
const WRITE_ROUTES = Object.entries(router).filter(([k]) => k.endsWith("_ROUTES") && k !== "SIGNED_READ_ROUTES").flatMap(([, t]) => Object.entries(t as unknown as Record<string, readonly [string]>).map(([p, [m]]) => [p, m] as const));
type Fields = Record<string, unknown>; type Fixture = { fields: () => Fields | Promise<Fields>; send?: (f: Fields, path: string, method: string) => Promise<Request> | Request };
let hub: Hub, g: Seeded, pairDev: TestDevice, cookie = "", ip = 0, bound: unknown[] = [], writes = 0; // every value the spy D1s saw bound; rows they wrote
const spy = (db: D1Database): D1Database => {
  const raw = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
  const wrote = <R extends { meta: { rows_written?: number } }>(rs: R[]) => (rs.forEach((r) => (writes += r.meta.rows_written ?? 0)), rs); // a committed statement only
  const wrap = (s: D1PreparedStatement): D1PreparedStatement => ((w: D1PreparedStatement) => (raw.set(w, s), w))({ bind: (...v) => (bound.push(...v), wrap(s.bind(...v))),
    run: async <T>() => wrote([await s.run<T>()])[0] as D1Result<T>, all: async <T>() => wrote([await s.all<T>()])[0] as D1Result<T> });
  return { prepare: (sql) => wrap(db.prepare(sql)), batch: async <T>(ss: D1PreparedStatement[]) => wrote(await db.batch<T>(ss.map((s) => raw.get(s) ?? s))) };
};
const leaves = (o: unknown, at: string[] = []): [string[], string][] => typeof o === "string" ? [[at, o]] : o && typeof o === "object" ? Object.entries(o).flatMap(([k, v]) => leaves(v, [...at, k])) : [];
const setAt = (o: Fields, at: string[], v: string): Fields => ((c) => ((at.slice(0, -1).reduce<Fields>((p, k) => p[k] as Fields, c)[at.at(-1) ?? ""] = v), c))(structuredClone(o));
const status = (st: string) => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", st, g.guildId);
const client = () => `2001:db8:${(++ip).toString(16)}::1`; // a fresh /64 per request, so no attempt limit answers first
const fromClient = (f: Fields, path: string, method: string) => new Request(`${HOST}${path}${method === "GET" ? `?${new URLSearchParams(f as Record<string, string>).toString()}` : ""}`,
  { method, headers: { "CF-Connecting-IP": client(), "Content-Type": "application/json" }, ...(method === "GET" ? {} : { body: JSON.stringify(f) }) });
const share = (): Fields => JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8").replace(/"\d{4}-[\d-]+T[\d:]+Z"/g, JSON.stringify(new Date(hub.now).toISOString()))) as Fields; // stamped now
const none: Fixture = { fields: () => ({}) }, grant: Fixture = { fields: () => ({ consent_group: "addons.inventory", catalog_version: 1, section_version: 1 }) };
const enroll: Fixture = { fields: async () => ({ guild_id: g.guildId, invite_code: (await createInvite(hub, g)).code }), send: fromClient }, login: Fixture = { fields: () => ({ guild_id: g.guildId }), send: fromClient };
const FIXTURES: Record<string, Fixture> = {
  "/v1/admin/invites": { fields: () => ({ role: "officer" }) }, "/v1/admin/approve": { fields: async () => ({ member_id: await addPending(hub, g.guildId) }) },
  "/v1/upload": { fields: share }, "/v1/consent/grant": grant, "/v1/heartbeat": none, "/v1/consent/revoke": grant, "/v1/me/forget": none, "/v1/verify/bnet/unlink": none,
  "/v1/admin/members/remove": { fields: async () => ({ member_id: (await addMember(hub, g.guildId)).memberId }) }, "/v1/admin/freeze": none, "/v1/admin/unfreeze": none,
  "/v1/verify/bnet/claim": { fields: () => ({ format: "guildhub-verify", schema_version: 1, kind: "claim", characters: [{ key: "examplechar-examplerealm" }] }) },
  "/v1/admin/characters/decide": { fields: () => ({ format: "guildhub-verify", schema_version: 1, kind: "decide", member_id: g.owner.memberId, key: "examplechar-examplerealm", decision: "approve" }) },
  "/v1/enroll/start": enroll, "/v1/enroll/begin": enroll, "/v1/login/start": login, "/v1/login/begin": login, "/v1/verify/bnet/start": none, // start: an empty body, no field
  "/v1/verify/bnet/begin": { fields: async () => ({ t: new URL(((await (await hub.signed(g.owner.device, g.guildId, "POST", "/v1/verify/bnet/start")).json()) as { begin_url: string }).begin_url).searchParams.get("t") ?? "" }), send: fromClient },
  "/v1/verify/bnet/callback": { fields: async () => { const keys = (await hub.deps()).keys; cookie = newBrowserBinding(); // a sealed state for the owner and its binding cookie (no begin, no limiter)
    return { code: "a-bnet-code", state: await sealBnetState(keys, { guild_id: g.guildId, member_id: g.owner.memberId, browser_hash: toBase64Url(await lookupHash(keys, "bnet-browser", cookie)) }, hub.now) }; },
    send: (f, path) => new Request(`${HOST}${path}?${new URLSearchParams(f as Record<string, string>).toString()}`, { headers: { Cookie: `__Host-kg_bnet=${cookie}` } }) },
  "/v1/oauth/callback": { fields: async () => ({ state: ((f) => ((cookie = f.cookie), f.state))(await startFlow(hub, g.guildId)), code: "a-discord-code" }), send: (f) => callbackRequest(f as Record<string, string>, cookie) },
  "/v1/devices/pair": { fields: () => ({ public_key: toBase64Url(pairDev.publicKey), pairing_code: "ABCD-EFGH-JKMN" }), send: async (f, path, method) => ((r) => (r.headers.set("CF-Connecting-IP", client()), r))(await hub.sign(pairDev, g.guildId, method, path, f)) },
};

describe("every write route refuses a NUL byte in each request field before it is bound", () => {
  beforeAll(async () => { hub = await openHub(); g = await seedGuild(hub); pairDev = await TestDevice.create();
    const base = hub.deps.bind(hub); // hub-v-bnet-start-begin: a fake Battle.net IdP (pure authorize URL; no network)
    hub.deps = async (db, log) => ({ ...(await base(db, log)), bnet: () => ({ authorizeUrl: (s) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: `${HOST}/v1/verify/bnet/callback` }, s), listCharacters: () => Promise.reject(new Error("unused")) }) }); });
  afterAll(() => hub.dispose());
  it("every write route of the router has a fixture here; a header or cookie cannot carry a NUL at all", () => {
    expect(Object.keys(FIXTURES).sort()).toEqual(WRITE_ROUTES.map(([p]) => p).sort());
    for (const h of ["Kitguide-Guild", "Cookie"]) expect(() => new Headers({ [h]: `${"0".repeat(32)}\0` })).toThrow();
  });
  // Active and frozen: a frozen guild's guard refusal is audited (tombstone and audit rows), so malformed input must be refused before it.
  it.each(WRITE_ROUTES.flatMap((r) => (["active", "frozen"] as const).map((st) => [...r, st] as const)))("%s (%s), guild %s: 4xx, no bound value holds a NUL, no D1 write", async (path, method, st) => {
    const fx = FIXTURES[path] ?? none, send = fx.send ?? ((f: Fields) => hub.sign(g.owner.device, g.guildId, method, path, f));
    for (const [i] of leaves(await status("active").then(fx.fields)).entries()) for (let k = 0; k < 5; k++) {
      await status("active"); // the fixture's seeding needs an active guild
      const f = await fx.fields(), [at, v] = leaves(f)[i] ?? [[], ""];
      await status(st);
      bound = []; writes = 0;
      const res = await hub.call(await send(setAt(f, at, nul(v)[k] ?? ""), path, method), spy(hub.d1.members), spy(hub.d1.forgetLog));
      expect([at.join("."), k, Math.floor(res.status / 100), bound.filter((b) => typeof b === "string" && b.includes("\0")), writes]).toEqual([at.join("."), k, 4, [], 0]);
    }
  });
});
