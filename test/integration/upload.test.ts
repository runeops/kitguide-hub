// H-05b2 acceptance: POST /v1/upload, mounted over H-05b1's commitUpload. Signed (KG-SIG-V1); body cap = the catalog's
// max_bytes (every other signed route keeps 4,096); the replay probe (guardPrecheck / guardFirst, ported from the
// closed H-05a at 2de0aee) so replays answer auth_replayed before anything else is written or audited; the pinned check
// order (replay -> guard codes -> document -> stamps -> consent -> throttle); every H-02 fixture refusal at the route
// (the fixture files are sent byte for byte); both stamp fields at -1 ns / exact / +1 ns on the request's one clock
// read; 429 with Retry-After; the receipt equals a following read; signer isolation; and the refused-upload freeze
// audit bound (Kitguide Lead ruling 2026-12-04 9:32 AM CT: one audit per device per 15-minute window of the hub clock,
// the marker the heartbeat uses). All data is synthetic; every key is made at run time.
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { buildBnetAuthorizeUrl } from "../../src/auth/bnet.ts";
import { guardRefusal, NONCE_TRIM_CAP, SIGNED_ACTIONS, SIGNED_BODY_LIMIT } from "../../src/auth/device-key.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { PAIR_ROUTES, SIGNED_ROUTES } from "../../src/index.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import { MIN_NOW_MS } from "../../src/time.ts";
import { REASON_CODES } from "../../src/validate/envelope.ts";
import { MAX_SHARE_BYTES } from "../../src/validate/size.ts";
import { FUTURE_SKEW_MS } from "../../src/validate/stamp.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";

const UPLOAD = "/v1/upload";
const KIND = "addons.inventory";
const FIX = join(ROOT, "formats/guildhub/v1/fixtures");
const EXPECTED = (JSON.parse(readFileSync(join(FIX, "EXPECTED.json"), "utf8")) as { fixtures: Record<string, { ok: boolean; reasons?: { code: string; path: string }[] }> }).fixtures;
const VALID = JSON.parse(readFileSync(join(FIX, "valid/share.json"), "utf8")) as Doc;

interface Entry { family: string; version: string | null; [k: string]: unknown }
interface Doc { format: string; schema_version: number; generated_by: string; generated_at: string; sections: { kind: string; observed_at: string; entries: Entry[]; [k: string]: unknown }[]; [k: string]: unknown }

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
  const base = hub.deps.bind(hub); // hub-v-bnet-start-begin: a fake Battle.net IdP (pure authorize URL; no network), so the start is configured
  hub.deps = async (db, log) => ({ ...(await base(db, log)), bnet: () => ({ authorizeUrl: (s) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: `https://hub.invalid/v1/verify/bnet/callback` }, s), listCharacters: () => Promise.reject(new Error("unused")) }) });
});
afterAll(() => hub.dispose());
// Every test seeds its own guild; T0 starts a 15-minute window of the hub clock (the freeze marker's window).
beforeEach(() => {
  hub.now = T0;
});

/** A catalog stamp at epoch ms + ns past it, with nine fractional digits. */
const stampAt = (ms: number, ns = 0): string => `${new Date(ms).toISOString().slice(0, 23)}${String(ns).padStart(6, "0")}Z`;
/** The valid fixture with its stamps set (default: the hub clock) and, optionally, its families renamed. */
function share(o: { observed?: number | string; generated?: number | string; tag?: string } = {}): Doc {
  const d = structuredClone(VALID);
  const at = (v: number | string | undefined) => (typeof v === "string" ? v : stampAt(v ?? hub.now));
  d.generated_at = at(o.generated ?? o.observed);
  const s = d.sections[0];
  if (!s) throw new Error("fixture has a section");
  s.observed_at = at(o.observed);
  if (o.tag) for (const e of s.entries) e.family = `${o.tag}-${e.family}`;
  return d;
}
const bad = (o: Parameters<typeof share>[0] = {}) => ({ ...share(o), extra: 1 });

const grant = (g: string, m: string, o: { cv?: number; sv?: number } = {}) =>
  hub.tenant.query({ guildId: g, memberId: m }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: o.cv ?? 1, section_version: o.sv ?? 1, granted_at: hub.now });
const revoke = (g: string, m: string) => hub.tenant.query({ guildId: g, memberId: m }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });

/** A member of `g` with one device and (by default) an active consent for addons.inventory at catalog/section v1. */
async function member(g: Seeded, status: Status = "active", consent = true): Promise<TestMember> {
  const m = await addMember(hub, g.guildId, "member", status);
  if (consent) await grant(g.guildId, m.memberId);
  return m;
}

const up = (m: TestMember, g: Seeded, doc: unknown, opts = {}) => hub.signed(m.device, g.guildId, "POST", UPLOAD, doc, opts);
const out = async (res: Response) => [res.status, await res.json()] as const;
const ok = (results: string[] = ["stored"], at = hub.now) => ({ ok: true, received_at: at, sections: results.map((result) => ({ kind: KIND, result, expires_at: at + RETENTION_MS })) });
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const freeze = (g: Seeded) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);

interface SectionRow { member_id: string; kind: string; section_version: number; catalog_version: number; consent_group: string; observed_at: number; observed_sub_ns: number; received_at: number; refreshed_at: number; expires_at: number; content_hash: number[] | ArrayBuffer; body: string }
const sectionRows = async (guildId: string, memberId?: string): Promise<SectionRow[]> =>
  (await hub.d1.members.prepare(`SELECT * FROM section WHERE guild_id = ?${memberId ? " AND member_id = ?" : ""} ORDER BY member_id`).bind(...(memberId ? [guildId, memberId] : [guildId])).all<SectionRow>()).results;
/** Everything an upload can write in a guild: sections, replay rows, member slot/stamp, device marks, audit rows, tombstones. */
const footprint = async (g: string) => ({
  sections: await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g),
  nonces: await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g),
  stamped: await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND (last_upload_at IS NOT NULL OR upload_slot_end <> 0)", g),
  marks: await hub.count("SELECT count(*) AS n FROM device WHERE guild_id = ? AND upload_ts IS NOT NULL", g),
  audit: await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g),
  tombstones: await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ?", g),
});
const NOTHING = { sections: 0, nonces: 0, stamped: 0, marks: 0, audit: 0, tombstones: 0 };
const hex = (v: number[] | ArrayBuffer) => Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : v).toString("hex");
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const ts = (req: Request) => Number(req.headers.get("Kitguide-Timestamp"));
/** Rows written by every statement a recorded request ran (an aborted batch reports no meta: 0). */
const written = (rec: ReturnType<typeof recordingD1>): number => rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0);
/** One signed request on a recording D1: [status, error code or "ok", rows written]. */
async function measured(req: Request): Promise<[number, string, number]> {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(req, rec.db);
  const body = (await res.json()) as { ok: boolean; error?: string };
  return [res.status, body.error ?? "ok", written(rec)];
}

describe("POST /v1/upload: mounted, success shape, the stored row", () => {
  it("is mounted as a signed write with the `upload` action (an active member, refused when frozen)", () => {
    expect(SIGNED_ROUTES[UPLOAD]?.[0]).toBe("POST");
    expect(SIGNED_ACTIONS.upload).toEqual({ minRole: "member", memberStatuses: "active", onFreeze: "refuse" });
  });

  it("200 {ok, received_at, sections:[{kind, result, expires_at}]}; stores the validator's re-serialized section (never the request bytes), its exact stamp and hash; expires_at equals a following read", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const doc = share({ observed: stampAt(hub.now - 5 * MIN, 123_456), generated: hub.now - 4 * MIN });
    const raw = JSON.stringify(doc, null, 2); // pretty-printed bytes on the wire
    const res = await up(m, g, undefined, { rawBody: raw });
    const text = await res.text();
    expect([res.status, text]).toEqual([200, `{"ok":true,"received_at":${String(hub.now)},"sections":[{"kind":"addons.inventory","result":"stored","expires_at":${String(hub.now + RETENTION_MS)}}]}`]);
    const [row, ...rest] = await sectionRows(g.guildId);
    expect(rest).toEqual([]);
    const body = JSON.stringify(doc.sections[0]);
    expect(row).toMatchObject({ member_id: m.memberId, kind: KIND, section_version: 1, catalog_version: 1, consent_group: KIND, observed_at: hub.now - 5 * MIN, observed_sub_ns: 123_456, received_at: hub.now, refreshed_at: hub.now, body });
    expect((JSON.parse(text) as { sections: { expires_at: number }[] }).sections[0]?.expires_at).toBe(row?.expires_at);
    expect(raw.includes(body)).toBe(false);
    expect(hex(row?.content_hash ?? [])).toBe(sha(body));
  });

  it("latest only (D-024): an older stamp is kept_newer (the stored row's body, stamp and received_at unchanged; the receipt's expires_at is the true refreshed expiry); an equal stamp replaces; a newer one replaces", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const t1 = hub.now - 2 * MIN;
    expect(await out(await up(m, g, share({ observed: t1, tag: "first" })))).toEqual([200, ok()]);
    const first = await sectionRows(g.guildId);
    hub.now += UPLOAD_SLOT_MS + MIN;
    expect(await out(await up(m, g, share({ observed: t1 - MIN, tag: "older" })))).toEqual([200, ok(["kept_newer"])]);
    const kept = await sectionRows(g.guildId);
    expect(kept.map((r) => ({ ...r, expires_at: 0, refreshed_at: 0 }))).toEqual(first.map((r) => ({ ...r, expires_at: 0, refreshed_at: 0 })));
    expect(kept.map((r) => r.expires_at)).toEqual([hub.now + RETENTION_MS]); // the receipt's expiry, read back
    hub.now += UPLOAD_SLOT_MS;
    expect(await out(await up(m, g, share({ observed: t1, tag: "equal" })))).toEqual([200, ok()]);
    expect((await sectionRows(g.guildId)).map((r) => [r.observed_at, r.received_at, r.body.includes("equal-sample")])).toEqual([[t1, hub.now, true]]);
    hub.now += UPLOAD_SLOT_MS;
    expect(await out(await up(m, g, share({ observed: t1 + MIN, tag: "newer" })))).toEqual([200, ok()]);
    expect((await sectionRows(g.guildId)).map((r) => [r.observed_at, r.body.includes("newer-sample")])).toEqual([[t1 + MIN, true]]);
  });

  it("one clock read per upload: with a clock that moves on every read, the stored times, the guard row and the response are one value", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share({ observed: hub.now - MIN }));
    const saved = hub.now;
    let t = saved;
    let reads = 0;
    Object.defineProperty(hub, "now", { configurable: true, enumerable: true, get: () => (reads++, (t += 1000)), set: (v: number) => (t = v) });
    let res: Response;
    try {
      res = await hub.call(req);
    } finally {
      Object.defineProperty(hub, "now", { configurable: true, enumerable: true, writable: true, value: saved });
    }
    const body = (await res.json()) as { received_at: number; sections: { expires_at: number }[] };
    expect([res.status, reads]).toEqual([200, 1]);
    const [row] = await sectionRows(g.guildId);
    expect(row && [row.received_at, row.refreshed_at, row.expires_at - row.received_at, row.expires_at]).toEqual([body.received_at, body.received_at, RETENTION_MS, body.sections[0]?.expires_at]);
    const member_ = (await hub.d1.members.prepare("SELECT last_upload_at, upload_slot_end FROM member WHERE guild_id = ? AND member_id = ?").bind(g.guildId, m.memberId).all()).results;
    expect(member_).toEqual([{ last_upload_at: body.received_at, upload_slot_end: body.received_at + UPLOAD_SLOT_MS }]);
    const guardRow = await hub.d1.members.prepare("SELECT created_at FROM request_nonce WHERE guild_id = ?").bind(g.guildId).all<{ created_at: number }>();
    expect(guardRow.results.map((r) => r.created_at)).toEqual([body.received_at]);
  });

  it("an expired stored row does not count for newest-wins", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await up(m, g, share({ observed: hub.now }))).status).toBe(200);
    hub.now += RETENTION_MS + MIN;
    expect(await out(await up(m, g, share({ observed: T0 - MIN, tag: "after-expiry" })))).toEqual([200, ok()]);
    expect((await sectionRows(g.guildId)).map((r) => [r.observed_at, r.expires_at])).toEqual([[T0 - MIN, hub.now + RETENTION_MS]]);
  });
});

describe("contract: docs/device-auth.md", () => {
  it('has an "Upload (H-05b2)" section with the success shape, both results, the check order, every refusal code (each in the error table) and Retry-After', () => {
    const doc = readFileSync(join(ROOT, "docs/device-auth.md"), "utf8");
    const section = doc.slice(doc.indexOf("## Upload (H-05b2)"), doc.indexOf("## Enrollment end to end"));
    expect(section.length).toBeGreaterThan(500);
    expect(section).toContain('{"ok":true,"received_at":1800000000000,"sections":[{"kind":"addons.inventory","result":"stored","expires_at":1802592000000}]}');
    expect(T0 + RETENTION_MS).toBe(1_802_592_000_000);
    for (const r of ["stored", "kept_newer"]) expect(section).toContain(`\`${r}\``);
    expect(section).not.toContain("consent_withdrawn");
    expect(section).toContain("Retry-After");
    expect(section).toContain("262,144");
    const table = doc.slice(doc.indexOf("## Error codes"));
    for (const [status, code] of [[422, "invalid_share"], [422, "future_stamp"], [422, "implausible_stamp"], [403, "consent_required"], [429, "upload_throttled"], [413, "body_too_large"], [401, "auth_replayed"], [403, "guild_frozen"], [403, "guild_closed"], [403, "member_pending"], [403, "member_suspended"], [400, "bad_request"]] as const) {
      expect([code, section.includes(code)]).toEqual([code, true]);
      expect([code, table.includes(`| ${String(status)} | \`${code}\` |`)]).toEqual([code, true]);
    }
    // The pinned order, as written in the contract.
    const order = ["auth_replayed", "guild_closed", "guild_frozen", "member_pending", "member_suspended", "invalid_share", "implausible_stamp", "consent_required", "upload_throttled"];
    const orderLine = section.slice(section.indexOf("**Check order"));
    const at = order.map((c) => orderLine.indexOf(c));
    expect(at.every((i) => i >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
  });
});

describe("body cap: the catalog's max_bytes on this route only", () => {
  it("accepts exactly 262,144 bytes and refuses 262,145 with 413 body_too_large, before parsing; nothing written", async () => {
    expect(MAX_SHARE_BYTES).toBe(262_144);
    const g = await seedGuild(hub);
    const m = await member(g);
    const text = JSON.stringify(share());
    const atCap = text + " ".repeat(MAX_SHARE_BYTES - text.length);
    const before = await footprint(g.guildId);
    expect(await out(await up(m, g, undefined, { rawBody: `${atCap} ` }))).toEqual(fail(413, "body_too_large"));
    expect(await out(await up(m, g, undefined, { rawBody: "{".repeat(MAX_SHARE_BYTES + 1) }))).toEqual(fail(413, "body_too_large"));
    expect(await footprint(g.guildId)).toEqual(before);
    expect(await out(await up(m, g, undefined, { rawBody: atCap }))).toEqual([200, ok()]);
  });

  it("every other signed route keeps SIGNED_BODY_LIMIT (4,096): 4,097 bytes is 413 there, 4,096 is not", async () => {
    expect(SIGNED_BODY_LIMIT).toBe(4096);
    const g = await seedGuild(hub);
    const others = Object.entries({ ...SIGNED_ROUTES, ...PAIR_ROUTES }).filter(([p]) => p !== UPLOAD);
    expect(others.map(([p]) => p).sort()).toEqual(["/v1/admin/approve", "/v1/admin/characters/decide", "/v1/admin/freeze", "/v1/admin/invites", "/v1/admin/members/remove", "/v1/admin/unfreeze", "/v1/consent/grant", "/v1/consent/revoke", "/v1/devices/pair", "/v1/heartbeat", "/v1/me/forget", "/v1/verify/bnet/claim", "/v1/verify/bnet/start", "/v1/verify/bnet/unlink"]);
    for (const [path, [method]] of others) {
      const res = await hub.signed(g.owner.device, g.guildId, method, path, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT + 1) });
      expect([path, ...(await out(res))]).toEqual([path, 413, { ok: false, error: "body_too_large" }]);
      const atLimit = await hub.signed(g.owner.device, g.guildId, method, path, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT) });
      expect([path, atLimit.status]).not.toEqual([path, 413]);
    }
  });
});

describe("every H-02 refusal fires at the route (fixture files sent byte for byte)", () => {
  const files = ["invalid", "canary", "refuse-family"].flatMap((dir) => readdirSync(join(FIX, dir)).filter((f) => f.endsWith(".json")).map((f) => `${dir}/${f}`));

  it("covers every refusal fixture in EXPECTED.json", () => {
    expect([...files].sort()).toEqual(Object.keys(EXPECTED).filter((k) => !k.startsWith("valid/")).sort());
    expect(files.filter((f) => f.includes("_core_"))).toHaveLength(4);
    expect(files.filter((f) => f.startsWith("refuse-family/"))).toHaveLength(4);
    expect(files.filter((f) => f.startsWith("canary/")).length).toBeGreaterThan(20);
  });

  // Every fixture file through the route (~4 s alone): an explicit timeout so a loaded full suite does not flake it.
  it("422 invalid_share with exactly the validator's {code, path} reasons, never a value (too_large: 413 at the cap); nothing written", { timeout: 60_000 }, async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const before = await footprint(g.guildId);
    for (const f of files) {
      const raw = new Uint8Array(readFileSync(join(FIX, f)));
      const res = await up(m, g, undefined, { rawBody: raw });
      const text = await res.text();
      if (f === "invalid/too_large.json") {
        expect([f, res.status, text]).toEqual([f, 413, '{"ok":false,"error":"body_too_large"}']);
        continue;
      }
      expect([f, res.status, JSON.parse(text)]).toEqual([f, 422, { ok: false, error: "invalid_share", reasons: EXPECTED[f]?.reasons }]);
      for (const r of (JSON.parse(text) as { reasons: { code: string; path: string }[] }).reasons) {
        expect(Object.keys(r).sort()).toEqual(["code", "path"]);
        expect(REASON_CODES).toContain(r.code);
        expect(r.path).toMatch(/^(\/([a-z_]+|[0-9]+))*$/);
      }
    }
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("the Waypoint exchange family is refused as wrong_family", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    for (const f of readdirSync(join(FIX, "refuse-family")).filter((x) => x.endsWith(".json"))) {
      const res = await up(m, g, undefined, { rawBody: new Uint8Array(readFileSync(join(FIX, "refuse-family", f))) });
      expect([f, ...(await out(res))]).toEqual([f, 422, { ok: false, error: "invalid_share", reasons: [{ code: "wrong_family", path: "/format" }] }]);
    }
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });
});

describe("stamps: both fields through stampRefusal on the request's one clock read, at -1 ns / exact / +1 ns", () => {
  const limit = () => hub.now + FUTURE_SKEW_MS;
  const cases: [string, () => string, string | null][] = [
    ["future limit - 1 ns", () => stampAt(limit() - 1, 999_999), null],
    ["future limit exactly", () => stampAt(limit()), null],
    ["future limit + 1 ns", () => stampAt(limit(), 1), "future_stamp"],
    ["2026 floor - 1 ns", () => stampAt(MIN_NOW_MS - 1, 999_999), "implausible_stamp"],
    ["2026 floor exactly", () => stampAt(MIN_NOW_MS), null],
    ["not a real date", () => "2027-02-29T00:00:00Z", "invalid_share"],
  ];
  for (const field of ["generated_at", "observed_at"] as const) {
    it.each(cases)(`${field}: %s`, async (_name, stamp, want) => {
      const g = await seedGuild(hub);
      const m = await member(g);
      const s = stamp();
      const doc = field === "generated_at" ? share({ generated: s, observed: hub.now }) : share({ generated: hub.now, observed: s });
      const res = await out(await up(m, g, doc));
      if (want === null) {
        expect(res[0]).toBe(200);
        return;
      }
      if (want === "invalid_share") expect(res).toEqual([422, { ok: false, error: "invalid_share", reasons: [{ code: "pattern_mismatch", path: field === "generated_at" ? "/generated_at" : "/sections/0/observed_at" }] }]);
      else expect(res).toEqual(fail(422, want));
      expect(await footprint(g.guildId)).toEqual(NOTHING);
    });
  }
});

describe("consent and throttle (decided inside commitUpload's batch)", () => {
  it("missing, revoked, other catalog version or other section version: 403 consent_required, nothing written", async () => {
    const g = await seedGuild(hub);
    const cases: [string, (m: TestMember) => Promise<unknown>][] = [
      ["missing", () => Promise.resolve()],
      ["revoked", async (m) => { await grant(g.guildId, m.memberId); await revoke(g.guildId, m.memberId); }],
      ["catalog_version 2", (m) => grant(g.guildId, m.memberId, { cv: 2 })],
      ["section_version 2", (m) => grant(g.guildId, m.memberId, { sv: 2 })],
    ];
    for (const [name, setup] of cases) {
      const m = await member(g, "active", false);
      await setup(m);
      const before = await footprint(g.guildId);
      expect([name, ...(await out(await up(m, g, share())))]).toEqual([name, ...fail(403, "consent_required")]);
      expect([name, await footprint(g.guildId)]).toEqual([name, before]);
    }
  });

  it("F1 core.confirmation: without its own consent the whole upload (addons.inventory with it) is 403 consent_required, nothing written; with it both are stored", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const doc = JSON.parse(readFileSync(join(FIX, "valid/core_observed.json"), "utf8")) as { generated_at: string; sections: { kind: string; observed_at: string }[] };
    doc.generated_at = stampAt(hub.now);
    for (const s of doc.sections) s.observed_at = doc.generated_at;
    const before = await footprint(g.guildId);
    expect(await out(await up(m, g, doc))).toEqual(fail(403, "consent_required"));
    expect(await footprint(g.guildId)).toEqual(before);
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentGrant", { consent_group: "core.confirmation", audience: "self", catalog_version: 1, section_version: 1, granted_at: hub.now });
    const at = hub.now;
    expect(await out(await up(m, g, doc))).toEqual([200, { ok: true, received_at: at, sections: ["addons.inventory", "core.confirmation"].map((kind) => ({ kind, result: "stored", expires_at: at + RETENTION_MS })) }]);
    const rows = (await sectionRows(g.guildId, m.memberId)).map((r) => [r.kind, r.consent_group, r.catalog_version, JSON.parse(r.body) as unknown]);
    expect(rows.sort()).toEqual([["addons.inventory", "addons.inventory", 1, doc.sections[0]], ["core.confirmation", "core.confirmation", 1, doc.sections[1]]]);
  });

  it("429 upload_throttled with Retry-After = the seconds left (an integer, >= 1); nothing written; exactly 15 minutes admits", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await up(m, g, share())).status).toBe(200);
    const before = await footprint(g.guildId);
    for (const [offset, retry] of [[1, "900"], [5 * MIN, "600"], [5 * MIN + 500, "600"], [UPLOAD_SLOT_MS - 1001, "2"], [UPLOAD_SLOT_MS - 1000, "1"], [UPLOAD_SLOT_MS - 1, "1"]] as const) {
      hub.now = T0 + offset;
      const res = await up(m, g, share());
      expect([offset, res.status, res.headers.get("Retry-After"), await res.json()]).toEqual([offset, 429, retry, { ok: false, error: "upload_throttled" }]);
    }
    expect(await footprint(g.guildId)).toEqual(before);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await out(await up(m, g, share()))).toEqual([200, ok()]);
  });

  it("a throttled request is not consumed: the same bytes get 429 again, then are accepted once the slot ends (inside their clock window), then replay", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await up(m, g, share({ observed: T0 - MIN }))).status).toBe(200);
    hub.now = T0 + UPLOAD_SLOT_MS - 2 * MIN;
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
    expect((await hub.call(req.clone())).status).toBe(429);
    expect((await hub.call(req.clone())).status).toBe(429);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect((await hub.call(req.clone())).status).toBe(200);
    expect(await out(await hub.call(req))).toEqual(fail(401, "auth_replayed"));
  });
});

describe("rows ceiling: one request's nonce trim is bounded and index-ordered (review 1 F2; fixup 2, Lead ruling 10:33 AM CT #2)", () => {
  /**
   * `n` expired replay rows of the member's device (accepted 20+ minutes ago, oldest last), as a burst of signed writes
   * leaves them. Request hashes are random, as real ones are (a keyed hash), so where they sort in the primary key varies.
   */
  async function expiredNonces(g: Seeded, m: TestMember, n: number): Promise<void> {
    for (let i = 0; i < n; i++) {
      const at = hub.now - 20 * MIN - i;
      await hub.raw(
        "INSERT INTO request_nonce (guild_id, member_id, device_id, request_hash, request_ts, action, min_role, member_statuses, on_freeze, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'self_forget', 'member', 'active_pending_suspended', 'allow', ?, ?)",
        g.guildId, m.memberId, m.device.deviceId, new Uint8Array(randomBytes(32)), at, at, at + 15 * MIN,
      );
    }
  }
  const expired = (g: Seeded) => hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND expires_at < ?", g.guildId, hub.now);
  const oldest = (g: Seeded) => hub.count("SELECT min(request_ts) AS n FROM request_nonce WHERE guild_id = ?", g.guildId);

  it(`20 expired nonces before a replace upload: writes the pinned worst, 9 rows (<= 10), trims ${String(NONCE_TRIM_CAP)} (the oldest); the backlog rotates, it does not shrink`, async () => {
    expect(NONCE_TRIM_CAP).toBe(1);
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await up(m, g, share())).status).toBe(200);
    hub.now += 16 * MIN; // the slot is free and the first upload's own nonce has expired too
    await expiredNonces(g, m, 20);
    expect(await expired(g)).toBe(21);
    const first = await oldest(g);
    const [status, code, rows] = await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()));
    expect([status, code, rows]).toEqual([200, "ok", 9]); // replace: the stored older row is deleted and re-inserted
    expect(rows).toBeLessThanOrEqual(10);
    expect(await expired(g)).toBe(20);
    expect(await oldest(g)).toBe(first + 1); // oldest first
    // A leftover expired row is never read as live (a replay key it holds is outside every clock window). At cap 1 each
    // signed write adds one row and trims one, so under sustained writes the backlog rotates oldest-first and holds its
    // size; its purge is handed to H-10 (ADR 0002, "Replay").
    hub.now += 16 * MIN;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()))).toEqual([200, "ok", 9]);
    expect(await expired(g)).toBe(20); // 20 - 1 trimmed + the previous upload's nonce, now expired: rotated, not shrunk
    expect(await oldest(g)).toBe(first + 2);
  });

  it("rows read by a replace upload are flat in the backlog: identical at 1, 20 and 200 expired nonces, over two runs with random hashes; rows written stay 9", { timeout: 300_000 }, async () => {
    /**
     * A fresh member's replace upload over `n` expired nonces of its device (the first upload's own one included), on
     * a fresh local D1: other guilds' rows next to this member's in a shared index move a range scan's one-past-the-end
     * read (memberUploadSlot's refresh and sectionReceipt read 1 more row, whatever the backlog), so each measurement
     * gets a database of its own.
     */
    async function replaceOver(n: number): Promise<{ n: number; rows_read: number; trim_rows_read: number; rows_written: number }> {
      hub.now = T0;
      const g = await seedGuild(hub);
      const m = await member(g);
      expect((await up(m, g, share())).status).toBe(200);
      hub.now += 16 * MIN;
      await expiredNonces(g, m, n - 1);
      expect(await expired(g)).toBe(n);
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()), rec.db)).status).toBe(200);
      const trim = rec.log.filter((r) => r.sql === QUERIES.requestNonceTrim.sql);
      expect(trim.map((r) => r.meta?.changes)).toEqual([1]);
      return { n, rows_read: rec.log.reduce((s, r) => s + (r.meta?.rows_read ?? 0), 0), trim_rows_read: trim[0]?.meta?.rows_read ?? -1, rows_written: written(rec) };
    }
    const shared = hub;
    const runs = [];
    try {
      for (let run = 0; run < 2; run++) {
        for (const n of [1, 20, 200]) {
          hub = await openHub();
          try {
            runs.push(await replaceOver(n));
          } finally {
            await hub.dispose();
          }
        }
      }
    } finally {
      hub = shared;
    }
    const [first] = runs;
    expect(runs).toEqual(runs.map((r) => ({ n: r.n, rows_read: first?.rows_read, trim_rows_read: first?.trim_rows_read, rows_written: 9 })));
  });
});

describe("check order (pinned): replay -> guard codes -> document -> stamps -> consent -> throttle; each refusal writes nothing", () => {
  it("replay outranks everything: an accepted upload's bytes, and its device timestamp with other (even invalid) bytes, after a freeze and a revoke", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
    const copy = req.clone();
    expect((await hub.call(req)).status).toBe(200);
    await revoke(g.guildId, m.memberId);
    await freeze(g);
    hub.now += MIN;
    const before = await footprint(g.guildId);
    expect(await measured(copy.clone())).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, bad({ observed: hub.now + FUTURE_SKEW_MS + 1 }), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    await hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", g.guildId);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, bad(), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share({ observed: hub.now + FUTURE_SKEW_MS + 1 }), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    expect(await measured(copy)).toEqual([401, "auth_replayed", 0]); // consent revoked and slot used: still a replay
    expect(await footprint(g.guildId)).toEqual({ ...before, sections: 0 });
    expect(before.audit).toBe(0);
  });

  it("the device's upload mark (ruling R2) is checked by the probe too: a fresh timestamp below the last accepted one is auth_replayed even with an invalid document", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    // The device's clock ran 4 minutes ahead when it uploaded; it has since been set back.
    expect((await up(m, g, share(), { timestamp: hub.now + 4 * MIN })).status).toBe(200);
    hub.now += MIN;
    const before = await footprint(g.guildId);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, bad(), { timestamp: hub.now }))).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share({ generated: hub.now + FUTURE_SKEW_MS + 1 }), { timestamp: hub.now + 1 }))).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share(), { timestamp: hub.now + 2 }))).toEqual([401, "auth_replayed", 0]);
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("the device mark is a replay, so it comes before the guard's codes (review 1 F1): a below-mark timestamp in a frozen guild is auth_replayed, writes nothing and is never audited", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    expect((await up(m, g, share(), { timestamp: hub.now + 4 * MIN })).status).toBe(200);
    await freeze(g);
    hub.now += MIN;
    const before = await footprint(g.guildId);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share(), { timestamp: hub.now }))).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, bad(), { timestamp: hub.now + 1 }))).toEqual([401, "auth_replayed", 0]);
    expect(await footprint(g.guildId)).toEqual(before);
    expect(before.audit + before.tombstones).toBe(0);
    // Above the mark, the same frozen guild answers its own code, audited once for the window.
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share(), { timestamp: hub.now + 4 * MIN }))).toEqual([403, "guild_frozen", 4]);
  });

  describe("replay first inside the batch too (fixup 2; Lead ruling 10:33 AM CT #1: [deviceUploadMark, guard, ...]): a guard change in flight, after the pre-read passed", () => {
    /** A fresh guild and member whose device mark is 4 minutes ahead (its clock ran fast), the hub clock then 1 minute on. */
    async function marked(): Promise<{ g: Seeded; m: TestMember; mark: number }> {
      hub.now = T0;
      const g = await seedGuild(hub);
      const m = await member(g);
      const mark = hub.now + 4 * MIN;
      expect((await up(m, g, share(), { timestamp: mark })).status).toBe(200);
      hub.now += MIN;
      return { g, m, mark };
    }
    /** One upload whose guild or member changes after the pre-read passed, just before its batch runs: [status, code, rows written]. */
    async function inFlight(g: Seeded, m: TestMember, timestamp: number, change: () => Promise<unknown>): Promise<[number, string, number]> {
      const seam = recordingD1(hub.d1.members, async (sqls) => {
        if (sqls.includes(QUERIES.sectionStore.sql)) await change();
      });
      const res = await hub.call(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share(), { timestamp }), seam.db);
      const body = (await res.json()) as { error?: string };
      // The pre-read saw nothing to refuse: no probe ran, so the first batch is the upload batch, and it decided alone.
      expect(seam.log.filter((r) => r.batch === 0).map((r) => r.sql)).toContain(QUERIES.sectionStore.sql);
      return [res.status, body.error ?? "ok", written(seam)];
    }
    const CHANGES: [string, (g: Seeded, m: TestMember) => Promise<unknown>][] = [
      ["frozen", (g) => freeze(g)],
      ["closed", (g) => hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId)],
      ["pending", (g, m) => hub.raw("UPDATE member SET status = 'pending' WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)],
      ["suspended", (g, m) => hub.raw("UPDATE member SET status = 'suspended' WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)],
    ];

    it.each(CHANGES)("a below-mark upload whose guild/member turns %s in flight: 401 auth_replayed, 0 rows written, no audit, no tombstone", async (_c, change) => {
      const { g, m } = await marked();
      const before = await footprint(g.guildId);
      expect(await inFlight(g, m, hub.now, () => change(g, m))).toEqual([401, "auth_replayed", 0]);
      expect(await footprint(g.guildId)).toEqual(before);
      expect(before.audit + before.tombstones).toBe(0);
    });

    it("an above-mark upload frozen in flight is still guild_frozen, audited once per window (4 rows, then 0)", async () => {
      const { g, m, mark } = await marked();
      const before = await footprint(g.guildId);
      const unfreeze = () => hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", g.guildId);
      expect(await inFlight(g, m, mark + 1, () => freeze(g))).toEqual([403, "guild_frozen", 4]);
      await unfreeze();
      hub.now += MIN; // the same 15-minute window of the hub clock
      expect(await inFlight(g, m, mark + 2, () => freeze(g))).toEqual([403, "guild_frozen", 0]);
      expect(await footprint(g.guildId)).toEqual({ ...before, audit: 1, tombstones: 1 });
    });

    it("a device revoked in flight is still auth_invalid, below the mark and above it; nothing written", async () => {
      const { g, m, mark } = await marked();
      const before = await footprint(g.guildId);
      const revokeDevice = () => hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
      expect(await inFlight(g, m, hub.now, revokeDevice)).toEqual([401, "auth_invalid", 0]);
      await hub.raw("UPDATE device SET revoked_at = NULL WHERE guild_id = ? AND device_id = ?", g.guildId, m.device.deviceId);
      expect(await inFlight(g, m, mark + 1, revokeDevice)).toEqual([401, "auth_invalid", 0]);
      expect(await footprint(g.guildId)).toEqual(before);
    });
  });

  it("guard codes outrank the document, stamps and consent: closed + invalid, frozen + invalid (audited), pending + invalid, suspended + future stamp + no consent", async () => {
    const closed = await seedGuild(hub, "closed");
    expect(await measured(await hub.sign((await member(closed)).device, closed.guildId, "POST", UPLOAD, bad()))).toEqual([403, "guild_closed", 0]);
    expect(await footprint(closed.guildId)).toEqual(NOTHING);
    const frozen = await seedGuild(hub, "frozen");
    const fm = await member(frozen, "active", false);
    expect(await measured(await hub.sign(fm.device, frozen.guildId, "POST", UPLOAD, bad({ observed: hub.now + FUTURE_SKEW_MS + 1 })))).toEqual([403, "guild_frozen", 4]);
    expect(await footprint(frozen.guildId)).toEqual({ ...NOTHING, audit: 1, tombstones: 1 });
    const g = await seedGuild(hub);
    const pending = await member(g, "pending");
    const suspended = await member(g, "suspended", false);
    expect(await measured(await hub.sign(pending.device, g.guildId, "POST", UPLOAD, bad()))).toEqual([403, "member_pending", 0]);
    expect(await measured(await hub.sign(suspended.device, g.guildId, "POST", UPLOAD, share({ observed: hub.now + FUTURE_SKEW_MS + 1 })))).toEqual([403, "member_suspended", 0]);
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });

  it("the document outranks stamps and consent; stamps outrank consent; consent outranks the throttle", async () => {
    const g = await seedGuild(hub);
    const none = await member(g, "active", false);
    expect(await measured(await hub.sign(none.device, g.guildId, "POST", UPLOAD, bad({ observed: hub.now + FUTURE_SKEW_MS + 1 })))).toEqual([422, "invalid_share", 0]);
    expect(await measured(await hub.sign(none.device, g.guildId, "POST", UPLOAD, share({ observed: hub.now + FUTURE_SKEW_MS + 1 })))).toEqual([422, "future_stamp", 0]);
    expect(await measured(await hub.sign(none.device, g.guildId, "POST", UPLOAD, share({ generated: "2025-12-31T23:59:59.999999999Z" })))).toEqual([422, "implausible_stamp", 0]);
    const m = await member(g);
    expect((await up(m, g, share())).status).toBe(200);
    const before = await footprint(g.guildId);
    hub.now += MIN;
    await revoke(g.guildId, m.memberId); // also removes the stored section (migration 0002)
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()))).toEqual([403, "consent_required", 0]);
    await grant(g.guildId, m.memberId);
    const res = await up(m, g, share());
    expect([res.status, res.headers.get("Retry-After")]).toEqual([429, "840"]);
    expect(await footprint(g.guildId)).toEqual({ ...before, sections: 0 });
  });

  it("guardRefusal (pure) follows migration 0003's order: closed, frozen, pending, status, role", () => {
    const active = { status: "active", role: "member" };
    expect(guardRefusal("closed", { status: "pending", role: "member" }, "upload")?.code).toBe("guild_closed");
    expect(guardRefusal(undefined, active, "upload")?.code).toBe("guild_closed");
    expect(guardRefusal("frozen", { status: "suspended", role: "member" }, "upload")?.code).toBe("guild_frozen");
    expect(guardRefusal("frozen", active, "self_forget")).toBeNull();
    expect(guardRefusal("active", { status: "pending", role: "member" }, "upload")?.code).toBe("member_pending");
    expect(guardRefusal("active", { status: "suspended", role: "member" }, "upload")?.code).toBe("member_suspended");
    expect(guardRefusal("active", undefined, "upload")?.code).toBe("member_suspended");
    expect(guardRefusal("active", active, "member_approve")?.code).toBe("forbidden_role");
    expect(guardRefusal("active", { status: "active", role: "owner" }, "invite_officer")).toBeNull();
    expect(guardRefusal("active", active, "upload")).toBeNull();
  });

  it("the probe writes nothing: a guild unfrozen between the pre-read and the probe lets the upload through, unaudited", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await member(g);
    const seam = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls.includes(QUERIES.requestNonceInsert.sql) && !sqls.includes(QUERIES.sectionStore.sql)) await hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", g.guildId);
    });
    expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()), seam.db))).toEqual([200, ok()]);
    expect(await footprint(g.guildId)).toEqual({ ...NOTHING, sections: 1, nonces: 1, stamped: 1, marks: 1 });
  });

  it("the in-batch guard stays the authority: a guild frozen after the pre-check aborts the batch, audited once, nothing stored", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const seam = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls.includes(QUERIES.sectionStore.sql)) await freeze(g);
    });
    expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()), seam.db))).toEqual(fail(403, "guild_frozen"));
    expect(await footprint(g.guildId)).toEqual({ ...NOTHING, audit: 1, tombstones: 1 });
  });

  it("pending and suspended members, revoked, unknown and replaced devices, a device revoked in flight: the existing codes, nothing written", async () => {
    const g = await seedGuild(hub);
    const pending = await member(g, "pending");
    const suspended = await member(g, "suspended");
    const revoked = await member(g);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, revoked.device.deviceId);
    const active = await member(g);
    const unknown: TestMember = { memberId: active.memberId, device: await TestDevice.create() };
    expect(await out(await up(pending, g, share()))).toEqual(fail(403, "member_pending"));
    expect(await out(await up(suspended, g, share()))).toEqual(fail(403, "member_suspended"));
    expect(await out(await up(revoked, g, share()))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await up(unknown, g, share()))).toEqual(fail(401, "auth_invalid"));
    const seam = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls.includes(QUERIES.sectionStore.sql)) await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, active.device.deviceId);
    });
    expect(await out(await hub.call(await hub.sign(active.device, g.guildId, "POST", UPLOAD, share()), seam.db))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(g.guildId)).toEqual(NOTHING);
  });
});

describe("a frozen guild's refused uploads are audited at most once per device per 15-minute window (Kitguide Lead ruling 2026-12-04 9:32 AM CT)", () => {
  const audits = (g: Seeded) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g.guildId);
  const refuse = async (m: TestMember, g: Seeded, doc: unknown = share()) => measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, doc));

  it("T0 starts a window of the hub clock", () => {
    expect(T0 % UPLOAD_SLOT_MS).toBe(0);
  });

  it("6 refused uploads, one device, one window: the first writes its marker and one audit (4 rows), the other 5 write 0; the next window audits once again", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await member(g);
    const rows = [];
    for (const [i, t] of [T0, T0 + 1, T0 + 3 * MIN, T0 + 7 * MIN, T0 + 11 * MIN, T0 + UPLOAD_SLOT_MS - 1].entries()) {
      hub.now = t;
      // Valid and invalid documents alike: the guard answers first.
      rows.push(await refuse(m, g, i % 2 ? bad() : share()));
    }
    expect(rows).toEqual([[403, "guild_frozen", 4], ...Array.from({ length: 5 }, () => [403, "guild_frozen", 0])]);
    expect(await audits(g)).toBe(1);
    expect(await hub.d1.members.prepare("SELECT kind, created_at, expires_at FROM tombstone WHERE guild_id = ?").bind(g.guildId).all()).toMatchObject({ results: [{ kind: "refused_request", created_at: T0, expires_at: T0 + UPLOAD_SLOT_MS }] });
    expect({ ...(await footprint(g.guildId)), audit: 0, tombstones: 0 }).toEqual(NOTHING);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await refuse(m, g)).toEqual([403, "guild_frozen", 4]);
    hub.now += 14 * MIN;
    expect(await refuse(m, g)).toEqual([403, "guild_frozen", 0]);
    expect(await audits(g)).toBe(2);
  });

  it("another device gets its own one audit (another member's, and the member's replacement device)", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await member(g);
    const m2 = await member(g);
    expect([await refuse(m, g), await refuse(m, g)]).toEqual([[403, "guild_frozen", 4], [403, "guild_frozen", 0]]);
    expect([await refuse(m2, g), await refuse(m2, g)]).toEqual([[403, "guild_frozen", 4], [403, "guild_frozen", 0]]);
    const second = await TestDevice.create();
    await hub.tenant.batch({ guildId: g.guildId, memberId: m.memberId }, [
      ["deviceRevokeAll", {}],
      ["deviceInsert", { device_id: second.deviceId, key_alg: "ed25519", public_key: second.publicKey, created_at: hub.now }],
    ]);
    const replaced: TestMember = { memberId: m.memberId, device: second };
    expect([await refuse(replaced, g), await refuse(replaced, g)]).toEqual([[403, "guild_frozen", 4], [403, "guild_frozen", 0]]);
    expect(await audits(g)).toBe(3);
  });

  it("the pre-check's probe and the in-batch guard share the marker: frozen in flight writes the window's audit, a later refusal writes 0", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const seam = recordingD1(hub.d1.members, async (sqls) => {
      if (sqls.includes(QUERIES.sectionStore.sql)) await freeze(g);
    });
    expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()), seam.db))).toEqual(fail(403, "guild_frozen"));
    hub.now += 2 * MIN;
    expect(await refuse(m, g, bad())).toEqual([403, "guild_frozen", 0]);
    expect(await audits(g)).toBe(1);
  });

  it("replays answer auth_replayed under a freeze and write nothing (no audit)", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
    const copy = req.clone();
    expect((await hub.call(req)).status).toBe(200);
    await freeze(g);
    hub.now += 2 * MIN;
    expect(await measured(copy)).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, bad(), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    expect(await audits(g)).toBe(0);
    expect(await refuse(m, g)).toEqual([403, "guild_frozen", 4]);
  });
});

describe("tenant: the member and guild come only from the verified signer", () => {
  it("a member cannot write another member's rows; a query string is 400 bad_request and is never read", async () => {
    const g = await seedGuild(hub);
    const a = await member(g);
    const b = await member(g);
    expect((await up(a, g, share({ tag: "member-a" }))).status).toBe(200);
    const aRows = await sectionRows(g.guildId, a.memberId);
    // B signs with its own key but names A's device: the signature does not verify against A's key.
    expect(await out(await up(b, g, share({ tag: "member-b" }), { headerDeviceId: a.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    // Nothing in the body or the path can name a member or a guild.
    expect(await out(await up(b, g, { ...share(), member_id: a.memberId, guild_id: g.guildId }))).toEqual([422, { ok: false, error: "invalid_share", reasons: [{ code: "unknown_field", path: "" }] }]);
    for (const q of [`?member_id=${a.memberId}`, `?guild_id=${g.guildId}`, "?x"]) {
      expect(await out(await hub.signed(b.device, g.guildId, "POST", `${UPLOAD}${q}`, share()))).toEqual(fail(400, "bad_request"));
    }
    expect(await out(await hub.signed(b.device, g.guildId, "POST", UPLOAD, share(), { sendPath: `${UPLOAD}?` }))).toEqual(fail(400, "bad_request"));
    // B's own upload lands on B's row only.
    expect((await up(b, g, share({ tag: "member-b" }))).status).toBe(200);
    expect(await sectionRows(g.guildId, a.memberId)).toEqual(aRows);
    expect((await sectionRows(g.guildId, b.memberId)).map((r) => r.body.includes("member-b-sample"))).toEqual([true]);
  });

  it("a device of guild A cannot write into guild B", async () => {
    const A = await seedGuild(hub);
    const B = await seedGuild(hub);
    const a = await member(A);
    expect(await out(await up(a, B, share()))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await up(a, A, share(), { headerGuildId: B.guildId }))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(B.guildId)).toEqual(NOTHING);
    expect(await footprint(A.guildId)).toEqual(NOTHING);
  });
});
