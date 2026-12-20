// H-06a (Kitguide Lead ruling 2026-12-06 12:39 AM CT): every mounted signed route refuses any "?" in the raw request
// URL, a bare trailing one included, with 400 bad_request, through the one shared helper at the top of
// readSignedRequest (src/auth/device-key.ts refuseQuery). The request is never read: no header, body or D1 statement,
// so nothing is parsed, reserved, audited or written. Signed with the query or without it, the answer is the same.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildBnetAuthorizeUrl } from "../../src/auth/bnet.ts";
import { PAIR_ROUTES, SIGNED_READ_ROUTES, SIGNED_ROUTES } from "../../src/index.ts";
import { addMember, HOST, openHub, recordingD1, seedGuild, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";

/** Every mounted signed path: the signed writes, the pair (signed by the new key) and the signed reads. */
const SIGNED_PATHS: Readonly<Record<string, readonly [string, unknown]>> = { ...SIGNED_ROUTES, ...PAIR_ROUTES, ...SIGNED_READ_ROUTES };

let hub: Hub;
let g: Seeded;
let m: TestMember;
beforeAll(async () => {
  hub = await openHub();
  const base = hub.deps.bind(hub); // hub-v-bnet-start-begin: a fake Battle.net IdP (pure authorize URL; no network), so the start is configured
  hub.deps = async (db, log) => ({ ...(await base(db, log)), bnet: () => ({ authorizeUrl: (s) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: `${HOST}/v1/verify/bnet/callback` }, s), listCharacters: () => Promise.reject(new Error("unused")) }) });
  g = await seedGuild(hub);
  m = await addMember(hub, g.guildId);
});
afterAll(() => hub.dispose());

/** Rows a refused request must not add, in this guild (every table a signed route or the pair can write). */
const footprint = async (guildId: string) => {
  const out: Record<string, number> = {};
  for (const t of ["request_nonce", "audit", "tombstone", "attempt_counter", "section", "consent", "invite", "device", "member", "upload_claim", "pair_claim", "pairing"]) {
    out[t] = await hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, guildId);
  }
  return out;
};

const queries = (): [string, string][] => [
  ["a non-empty query", "?x=1"],
  ["a member id", `?member_id=${m.memberId}`],
  ["a guild id", `?guild_id=${g.guildId}`],
  ["a bare trailing ?", "?"],
  ["an empty key", "?="],
];

describe("no query string on any signed route", () => {
  it("covers every mounted signed path", () => {
    expect(Object.keys(SIGNED_PATHS).sort()).toEqual(["/v1/admin/approve", "/v1/admin/characters", "/v1/admin/characters/decide", "/v1/admin/freeze", "/v1/admin/invites", "/v1/admin/members/remove", "/v1/admin/unfreeze", "/v1/consent/grant", "/v1/consent/revoke", "/v1/devices/me", "/v1/devices/pair", "/v1/guild/addons", "/v1/heartbeat", "/v1/me", "/v1/me/characters", "/v1/me/forget", "/v1/upload", "/v1/verify/bnet/claim", "/v1/verify/bnet/start", "/v1/verify/bnet/unlink"]);
  });

  it.each(Object.keys(SIGNED_PATHS))("%s: 400 bad_request for every query, signed with it or not; never read, nothing written", async (path) => {
    const [method] = SIGNED_PATHS[path] ?? [];
    if (typeof method !== "string") throw new Error("no method");
    const body = method === "GET" ? undefined : {};
    const before = await footprint(g.guildId);
    for (const [what, q] of queries()) {
      for (const signedWithQuery of [true, false]) {
        const req = signedWithQuery
          ? await hub.sign(m.device, g.guildId, method, `${path}${q}`, body)
          : await hub.sign(m.device, g.guildId, method, path, body, { sendPath: `${path}${q}` });
        expect(req.url).toBe(`${HOST}${path}${q}`);
        const rec = recordingD1(hub.d1.members);
        const res = await hub.call(req, rec.db);
        expect([what, signedWithQuery, res.status, await res.json(), res.headers.get("Cache-Control")]).toEqual([what, signedWithQuery, 400, { ok: false, error: "bad_request" }, "no-store"]);
        // Never read: no body read, and not one D1 statement (no device pre-read, reservation, probe or write).
        expect([what, req.bodyUsed, rec.log.map((r) => r.sql)]).toEqual([what, false, []]);
      }
    }
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("an unsigned request with a query is 400 bad_request too, before the missing headers are looked at", async () => {
    for (const [path, [method]] of Object.entries(SIGNED_PATHS)) {
      const res = await hub.call(new Request(`${HOST}${path}?`, { method }));
      expect([path, res.status, await res.json()]).toEqual([path, 400, { ok: false, error: "bad_request" }]);
    }
  });

  it("the same requests without a query still reach the route (the helper refuses only the query)", async () => {
    const res = await hub.call(await hub.sign(m.device, g.guildId, "GET", "/v1/devices/me"));
    expect([res.status, await res.json()]).toEqual([200, { ok: true, device: { status: "active" }, member: { status: "active" } }]);
  });
});
