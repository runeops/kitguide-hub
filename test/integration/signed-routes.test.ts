// W1 at run time (H-04b acceptance 1; H-05c adds the consent grant and the heartbeat, H-07a the consent revoke, H-07b the forget routes): every mounted signed write route makes exactly one state-changing D1
// batch, in which only declared replay-class statements (REPLAY_STATEMENTS: the upload's device mark) may precede the
// guard (requestNonceInsert), and whose last statement is the trim; everything outside that batch is a SELECT. The only second batch is the documented freeze-refusal audit, after the guard aborted.
// Also the /v1 router: methods, unknown paths, fail-closed dependencies, and security headers.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildBnetAuthorizeUrl } from "../../src/auth/bnet.ts";
import { REPLAY_STATEMENTS } from "../../src/auth/device-key.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import worker, { handle, SIGNED_ROUTES } from "../../src/index.ts";
import { ROOT } from "../helpers.ts";
import { addMember, addPending, HOST, openHub, recordingD1, seedGuild, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";

let hub: Hub;
let g: Seeded;
beforeAll(async () => {
  hub = await openHub();
  const base = hub.deps.bind(hub); // hub-v-bnet-start-begin: a fake Battle.net IdP (pure authorize URL; no network), so the start is configured
  hub.deps = async (db, log) => ({ ...(await base(db, log)), bnet: () => ({ authorizeUrl: (s) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: `${HOST}/v1/verify/bnet/callback` }, s), listCharacters: () => Promise.reject(new Error("unused")) }) });
  g = await seedGuild(hub);
});
afterAll(() => hub.dispose());

/** A valid body per mounted route. A route mounted without a fixture here fails the first test. */
const FIXTURES: Record<string, () => Promise<unknown>> = {
  "/v1/admin/invites": () => Promise.resolve({}),
  "/v1/admin/approve": async () => ({ member_id: await addPending(hub, g.guildId) }),
  // H-05b2: the valid fixture share, stamped now, under the owner's active consent (the owner's one upload of the slot).
  "/v1/upload": async () => {
    await hub.tenant.query({ guildId: g.guildId, memberId: g.owner.memberId }, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    const doc = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    doc.generated_at = new Date(hub.now).toISOString();
    for (const s of doc.sections) s.observed_at = doc.generated_at;
    return doc;
  },
  // H-05c: the owner's own grant at the current catalog versions (a re-grant after the upload fixture's seeded row).
  "/v1/consent/grant": () => Promise.resolve({ consent_group: "addons.inventory", catalog_version: 1, section_version: 1 }),
  // H-05c: an empty body; the clock moves past the upload fixture's slot so the heartbeat takes a free slot (a real write).
  "/v1/heartbeat": () => {
    hub.now += UPLOAD_SLOT_MS;
    return Promise.resolve(undefined);
  },
  // H-07a: the owner turns their own (active, granted above) consent group off.
  "/v1/consent/revoke": async () => {
    await hub.tenant.query({ guildId: g.guildId, memberId: g.owner.memberId }, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    return { consent_group: "addons.inventory", catalog_version: 1, section_version: 1 };
  },
  // H-07b: an empty body, signed by a fresh member (SIGNERS) who forgets themselves.
  "/v1/me/forget": () => Promise.resolve({}),
  // H-07b: the owner removes a fresh plain member.
  "/v1/admin/members/remove": async () => ({ member_id: (await addMember(hub, g.guildId)).memberId }),
  // hub-h-guild-freeze-routes: mounted last, freeze then unfreeze, so the shared guild ends active.
  "/v1/admin/freeze": () => Promise.resolve({}),
  "/v1/admin/unfreeze": () => Promise.resolve({}),
  // hub-v-claim-routes: the owner claims one character, then unlinks.
  "/v1/verify/bnet/claim": () => Promise.resolve({ format: "guildhub-verify", schema_version: 1, kind: "claim", characters: [{ key: "kelvan-doru" }] }),
  "/v1/verify/bnet/unlink": () => Promise.resolve({}),
  // hub-v-officer-decide: the owner approves a fresh member's claimed row (a real decision).
  "/v1/admin/characters/decide": async () => {
    const m = await addMember(hub, g.guildId);
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "characterClaimPut", { char_key: "mirel-tosk", state: "claimed", claimed_at: hub.now });
    return { format: "guildhub-verify", schema_version: 1, kind: "decide", member_id: m.memberId, key: "mirel-tosk", decision: "approve" };
  },
  // hub-v-bnet-start-begin: an empty body; the start writes only the guard's request_nonce row (and the trim).
  "/v1/verify/bnet/start": () => Promise.resolve(undefined),
};

/** H-07b: who signs a route's fixture when it is not the owner (a self-forget must not forget the owner the other tests use). */
const SIGNERS: Record<string, () => Promise<TestMember>> = {
  "/v1/me/forget": () => addMember(hub, g.guildId),
};
/**
 * Routes whose accepted request also runs guardFirst's probe [guard, tombstoneAdd K, tombstoneAdd K] (it always rolls
 * back): Kitguide Lead option B lets replay and the guard answer before the forget_log `requested` append (ADR 0001,
 * "Forget"): the consent revoke (H-07a) and the two full-member forget routes (H-07b).
 */
const PROBED = ["/v1/consent/revoke", "/v1/me/forget", "/v1/admin/members/remove"];

describe("W1: one state-changing batch per signed write; only declared replay-class statements precede the guard", () => {
  it("every mounted signed route has a fixture here", () => {
    expect(Object.keys(FIXTURES).sort()).toEqual(Object.keys(SIGNED_ROUTES).sort());
  });

  it.each(Object.keys(SIGNED_ROUTES))("%s: one batch [declared replay statements, requestNonceInsert, …, requestNonceTrim]; only SELECTs outside it", async (path) => {
    const fixture = FIXTURES[path];
    if (!fixture) throw new Error("no fixture");
    const [method] = SIGNED_ROUTES[path] ?? [];
    const signer = (await SIGNERS[path]?.()) ?? g.owner;
    const body = await fixture();
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(await hub.sign(signer.device, g.guildId, method ?? "POST", path, body), rec.db);
    expect(res.status).toBeLessThan(300);
    const ids = [...new Set(rec.log.map((r) => r.batch).filter((b) => b !== null))];
    // A batch that never committed carries no meta. The only one allowed on an accepted request is guardFirst's probe
    // [guard, tombstoneAdd K, tombstoneAdd K] (it always rolls back), and only on the PROBED routes.
    const committed = ids.filter((b) => rec.log.some((r) => r.batch === b && r.meta !== undefined));
    const probes = ids.filter((b) => !committed.includes(b)).map((b) => rec.log.filter((r) => r.batch === b).map((r) => r.sql));
    expect(committed.length).toBe(1);
    expect(probes).toEqual(PROBED.includes(path) ? [[QUERIES.requestNonceInsert.sql, QUERIES.tombstoneAdd.sql, QUERIES.tombstoneAdd.sql]] : []);
    const batch = rec.log.filter((r) => r.batch === committed[0]);
    // Only declared replay-class statements may precede the guard (fixup 2; Lead ruling 10:33 AM CT #1): the upload's
    // device mark, so a below-mark replay answers auth_replayed before the guard's codes. Every other route: none.
    const guard = batch.findIndex((r) => r.sql === QUERIES.requestNonceInsert.sql);
    const prefix = batch.slice(0, guard).map((r) => r.sql);
    expect(prefix).toEqual(path === "/v1/upload" ? [QUERIES.deviceUploadMark.sql] : []);
    for (const sql of prefix) expect(REPLAY_STATEMENTS.map((n) => QUERIES[n].sql)).toContain(sql);
    expect(batch.at(-1)?.sql).toBe(QUERIES.requestNonceTrim.sql);
    // The Battle.net start alone writes nothing of its own: [guard, trim] exactly (Lead E5); every other route writes more.
    if (path === "/v1/verify/bnet/start") expect(batch.length).toBe(guard + 2);
    else expect(batch.length).toBeGreaterThan(guard + 2);
    for (const r of rec.log.filter((x) => x.batch === null)) expect(r.sql).toMatch(/^SELECT /);
  });

  it("a freeze refusal: the aborted guarded batch, then one bounded audit batch [tombstoneAdd, auditInsert]", async () => {
    const frozen = await seedGuild(hub, "frozen");
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(await hub.sign(frozen.owner.device, frozen.guildId, "POST", "/v1/admin/invites", {}), rec.db);
    expect(res.status).toBe(403);
    const byBatch = [0, 1].map((n) => rec.log.filter((r) => r.batch === n).map((r) => r.sql));
    expect(byBatch[0]?.[0]).toBe(QUERIES.requestNonceInsert.sql);
    expect(byBatch[1]).toEqual([QUERIES.tombstoneAdd.sql, QUERIES.auditInsert.sql]);
    expect(rec.log.filter((r) => r.batch !== null && r.batch > 1)).toEqual([]);
  });
});

describe("/v1 router", () => {
  it.each(Object.entries(SIGNED_ROUTES))("%s refuses other methods with 405", async (path, [method]) => {
    const res = await hub.call(new Request(`${HOST}${path}`, { method: "GET" }));
    expect([res.status, res.headers.get("Allow")]).toEqual([405, method]);
  });

  it("an unknown /v1 path is 404", async () => {
    expect((await hub.call(new Request(`${HOST}/v1/admin/nope`, { method: "POST" }))).status).toBe(404);
  });

  it("route responses carry the security headers", async () => {
    const res = await hub.signed(g.owner.device, g.guildId, "POST", "/v1/admin/invites", {});
    expect(res.status).toBe(201);
    for (const [h, v] of Object.entries({ "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY" })) {
      expect([h, res.headers.get(h)]).toEqual([h, v]);
    }
  });

  it("fails closed with 503 hub_not_configured when the Worker has no binding or keys, before reading anything", async () => {
    const req = await hub.sign(g.owner.device, g.guildId, "POST", "/v1/admin/invites", {});
    expect(await (await worker.fetch(req.clone())).json()).toEqual({ ok: false, error: "hub_not_configured" });
    expect(await (await handle(req.clone())).json()).toEqual({ ok: false, error: "hub_not_configured" });
    const noLookupKey = { members: hub.d1.members, HUB_DATA_KEY: hub.secrets.HUB_DATA_KEY };
    const res = await (worker.fetch as (r: Request, e: unknown) => Promise<Response>)(req.clone(), noLookupKey);
    expect([res.status, await res.json()]).toEqual([503, { ok: false, error: "hub_not_configured" }]);
  });

  it("an unexpected error is a bare 500 internal_error", async () => {
    const broken = recordingD1(hub.d1.members, () => Promise.reject(new Error("database detail that must not leak")));
    const res = await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", "/v1/admin/invites", {}), broken.db);
    expect([res.status, await res.text()]).toEqual([500, '{"ok":false,"error":"internal_error"}']);
  });
});
