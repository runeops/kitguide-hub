// H-05b1 acceptance on local D1 (miniflare): one atomic upload decision (member migration 0007), driven through
// signedBatch by the unmounted commitUpload / commitHeartbeat (Kitguide Lead ruling R1; nothing is routed).
// Signers are built directly (a verified signer's fields), so a test can pick any Kitguide-Timestamp: the ±5-minute
// window is requireSigner's (H-05b2 mounts the route), and the device high-water mark (R2) must hold without it.
// Multi-section uploads use synthetic kinds ("synth.k1".., each its own consent group) at the query layer: commitUpload
// takes already-validated sections, and catalog v1 has one kind.
import { randomBytes } from "node:crypto";
import { cpSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { applyMigrations, MIGRATION_DIRS, splitSql } from "../../scripts/apply-migrations.mjs";
import { signedBatch, type Signer } from "../../src/auth/device-key.ts";
import { importHubKeys, type HubKeys } from "../../src/crypto/at-rest.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { Tenant } from "../../src/db/tenant.ts";
import { HttpError } from "../../src/http.ts";
import { commitHeartbeat, commitUpload, UPLOAD_SLOT_MS, UploadThrottled, type UploadSection } from "../../src/routes/upload.ts";
import { compareStamps, parseStamp } from "../../src/validate/stamp.ts";
import { localD1s, newId, sqlError } from "../helpers-d1.ts";
import { ROOT, tempDir } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type TestMember } from "../helpers-hub.ts";

let hub: Hub;
let keys: HubKeys;
beforeAll(async () => {
  hub = await openHub();
  keys = await importHubKeys(hub.secrets);
});
afterAll(() => hub.dispose());

const clock = { now: () => hub.now };
const deps = () => ({ tenant: hub.tenant, clock, keys });
const KIND = "addons.inventory";

/** A verified signer of `m` (a fresh request hash: a distinct signed request; by default the App's next timestamp). */
const signer = (g: string, m: TestMember, timestamp = m.device.nextTimestamp(hub.now), deviceId = m.device.deviceId): Signer => ({
  guildId: g, memberId: m.memberId, deviceId, timestamp, body: new Uint8Array(), requestHash: new Uint8Array(randomBytes(32)),
});
/** A catalog stamp at epoch ms + ns, with nine fractional digits. */
const stampAt = (ms: number, ns = 0): string => `${new Date(ms).toISOString().slice(0, 23)}${String(ns).padStart(6, "0")}Z`;
const section = (kind: string, observedAt: string, body = { kind, v: randomBytes(4).toString("hex") }): UploadSection => ({
  kind, consentGroup: kind, catalogVersion: 1, sectionVersion: 1, observedAt, contentHash: new Uint8Array(randomBytes(32)), body: JSON.stringify(body),
});
const grant = (g: string, m: TestMember, group = KIND, sectionVersion = 1) =>
  hub.tenant.query({ guildId: g, memberId: m.memberId }, "consentGrant", { consent_group: group, audience: "guild", catalog_version: 1, section_version: sectionVersion, granted_at: T0 });
const revoke = (g: string, m: TestMember, group = KIND) => hub.tenant.query({ guildId: g, memberId: m.memberId }, "consentRevoke", { consent_group: group, revoked_at: hub.now });
const code = (p: Promise<unknown>): Promise<string> => p.then(() => "ok", (e: unknown) => (e instanceof HttpError ? e.code : `threw: ${String(e)}`));

interface Row { kind: string; observed_at: number; observed_sub_ns: number; received_at: number; refreshed_at: number; expires_at: number; body: string; content_hash: Uint8Array }
const rows = async (g: string, m: TestMember): Promise<Row[]> =>
  (await hub.d1.members.prepare("SELECT kind, observed_at, observed_sub_ns, received_at, refreshed_at, expires_at, body, content_hash FROM section WHERE guild_id = ? AND member_id = ? ORDER BY kind").bind(g, m.memberId).all<Row>()).results.map((r) => ({ ...r, content_hash: new Uint8Array(r.content_hash) }));
/** Everything an upload may change for `m`: nonces, device marks, member slot, sections, claims. */
const state = async (g: string, m: TestMember) => ({
  nonces: await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND member_id = ?", g, m.memberId),
  claims: await hub.count("SELECT count(*) AS n FROM upload_claim"),
  member: (await hub.d1.members.prepare("SELECT last_upload_at, upload_slot_end, updated_at FROM member WHERE guild_id = ? AND member_id = ?").bind(g, m.memberId).all()).results,
  devices: (await hub.d1.members.prepare("SELECT device_id, upload_ts FROM device WHERE guild_id = ? AND member_id = ? ORDER BY device_id").bind(g, m.memberId).all()).results,
  sections: await rows(g, m),
});
/** state() plus the guild's audit rows and tombstones (a freeze refusal's audit and its marker). */
const fullState = async (g: string, m: TestMember) => ({
  ...(await state(g, m)),
  audits: await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g),
  tombstones: await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ?", g),
});
/** Rows written by every statement a recorded call ran (an aborted batch reports no meta: 0). */
const written = (rec: ReturnType<typeof recordingD1>): number => rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0);

/** A fresh active guild and an active member with consent for KIND (and any extra groups). */
async function member(groups: readonly string[] = [KIND]): Promise<{ g: string; m: TestMember }> {
  hub.now = T0;
  const { guildId: g } = await seedGuild(hub);
  const m = await addMember(hub, g);
  for (const group of groups) await grant(g, m, group);
  return { g, m };
}

describe("stamps: the integer pair orders exactly as compareStamps (H-05a)", () => {
  // The H-05a generated set (test/unit/validate-stamp.test.ts "key order equals compare() order"), plus the reviewed pair.
  let x = 0x9e3779b9;
  const next = (n: number): number => ((x = (Math.imul(x, 1664525) + 1013904223) >>> 0), x % n);
  const pad = (v: number, w: number): string => String(v).padStart(w, "0");
  const SET: string[] = ["2026-12-03T10:00:00.123000001Z", "2026-12-03T10:00:00.123999999Z", "2026-12-03T10:00:00.123Z", "2026-12-03T10:00:00.124Z"];
  for (let i = 0; i < 600; i++) {
    const year = [1999, 2026, 2027, 2100][next(4)] ?? 2026;
    const sec = `${year}-${pad(1 + next(12), 2)}-${pad(1 + next(28), 2)}T${pad(next(2) * 23, 2)}:${pad(next(2) * 59, 2)}:${pad(next(2) * 59, 2)}`;
    const len = next(10);
    const digits = Array.from({ length: len }, () => ["0", "1", "9"][next(3)]).join("");
    SET.push(len === 0 ? `${sec}Z` : `${sec}.${digits}Z`);
  }

  // 604 stamps and a 604 x 604 self-join: about 2 s alone, over vitest's 5 s default under a loaded full run.
  it("ORDER BY (observed_at, observed_sub_ns) and the claim trigger's not-newer predicate both agree with compareStamps", { timeout: 60_000 }, async () => {
    const { g, m } = await member();
    const parsed = SET.map((s) => parseStamp(s) ?? (() => { throw new Error("unparsed"); })());
    const ins = "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, observed_sub_ns, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?, ?, '{}')";
    await hub.d1.members.batch(parsed.map((p, i) => hub.d1.members.prepare(ins).bind(g, m.memberId, `s.k${i}`, KIND, p.ms, p.subMsNs, T0, T0, T0 + 1000, new Uint8Array(32))));
    const sqlOrder = (await hub.d1.members.prepare("SELECT kind FROM section WHERE guild_id = ? AND member_id = ? ORDER BY observed_at, observed_sub_ns, kind").bind(g, m.memberId).all<{ kind: string }>()).results.map((r) => r.kind);
    const jsOrder = parsed.map((p, i) => ({ p, k: `s.k${i}` })).sort((a, b) => compareStamps(a.p, b.p) || (a.k < b.k ? -1 : a.k > b.k ? 1 : 0)).map((e) => e.k);
    expect(sqlOrder).toEqual(jsOrder);
    // upload_claim_guard_v1's predicate (migration 0007), stored row s against incoming row n: s goes when not newer.
    // Over every ordered pair of the set (SQL counts, per stored row, the incoming rows that replace it).
    const replacedBy = (await hub.d1.members.prepare("SELECT s.kind AS s, sum(s.observed_at < n.observed_at OR (s.observed_at = n.observed_at AND s.observed_sub_ns <= n.observed_sub_ns)) AS n FROM section s, section n WHERE s.guild_id = ? AND s.member_id = ? AND n.guild_id = s.guild_id AND n.member_id = s.member_id GROUP BY s.kind").bind(g, m.memberId).all<{ s: string; n: number }>()).results;
    const expected = parsed.map((p, i) => ({ s: `s.k${i}`, n: parsed.filter((q) => compareStamps(p, q) <= 0).length }));
    const byKind = (a: { s: string }, b: { s: string }) => (a.s < b.s ? -1 : a.s > b.s ? 1 : 0);
    expect(replacedBy.sort(byKind)).toEqual(expected.sort(byKind));
    // And pair by pair for the reviewed stamps (both ways) and their neighbours.
    const pair = async (a: number, b: number) => (await hub.d1.members.prepare("SELECT (s.observed_at < n.observed_at OR (s.observed_at = n.observed_at AND s.observed_sub_ns <= n.observed_sub_ns)) AS r FROM section s, section n WHERE s.guild_id = ? AND s.member_id = ? AND s.kind = ? AND n.guild_id = s.guild_id AND n.member_id = s.member_id AND n.kind = ?").bind(g, m.memberId, `s.k${a}`, `s.k${b}`).all<{ r: number }>()).results[0]?.r;
    for (const [a, b] of [[0, 1], [1, 0], [0, 2], [2, 0], [1, 3], [3, 1], [0, 0]] as const) {
      const [pa, pb] = [parsed[a], parsed[b]];
      if (!pa || !pb) throw new Error("no such stamp");
      expect([a, b, await pair(a, b)]).toEqual([a, b, compareStamps(pa, pb) <= 0 ? 1 : 0]);
    }
  });

  it.each([
    ["the later fraction replaces the earlier", "2026-12-03T10:00:00.123000001Z", "2026-12-03T10:00:00.123999999Z", "stored"],
    ["the earlier fraction is kept_newer by the later", "2026-12-03T10:00:00.123999999Z", "2026-12-03T10:00:00.123000001Z", "kept_newer"],
  ])("reviewed pair through the trigger: %s", async (_c, first, second, result) => {
    const { g, m } = await member();
    expect(await commitUpload(deps(), signer(g, m), [section(KIND, first)])).toMatchObject([{ result: "stored" }]);
    hub.now += UPLOAD_SLOT_MS;
    expect(await commitUpload(deps(), signer(g, m), [section(KIND, second)])).toMatchObject([{ result }]);
    const [r] = await rows(g, m);
    const kept = parseStamp(result === "stored" ? second : first);
    expect([r?.observed_at, r?.observed_sub_ns]).toEqual([kept?.ms, kept?.subMsNs]);
  });
});

describe("newest wins, latest only (D-024; rulings of 2026-12-03 11:57 PM CT)", () => {
  it("stores, then an equal stamp replaces body, hash and received_at; the receipt is the stored expiry", async () => {
    const { g, m } = await member();
    const s1 = section(KIND, stampAt(T0, 5));
    expect(await commitUpload(deps(), signer(g, m), [s1])).toEqual([{ kind: KIND, result: "stored", expiresAt: T0 + RETENTION_MS }]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const s2 = section(KIND, stampAt(T0, 5));
    expect(await commitUpload(deps(), signer(g, m), [s2])).toEqual([{ kind: KIND, result: "stored", expiresAt: hub.now + RETENTION_MS }]);
    expect(await rows(g, m)).toEqual([{ kind: KIND, observed_at: T0, observed_sub_ns: 5, received_at: hub.now, refreshed_at: hub.now, expires_at: hub.now + RETENTION_MS, body: s2.body, content_hash: s2.contentHash }]);
    expect(await hub.count("SELECT count(*) AS n FROM upload_claim")).toBe(0);
  });

  it("an older stamp keeps body, hash, stamp and received_at, and refreshes only the expiry (kept_newer, still consented)", async () => {
    const { g, m } = await member();
    const newer = section(KIND, stampAt(T0, 900));
    await commitUpload(deps(), signer(g, m), [newer]);
    const [before] = await rows(g, m);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const receipt = await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0, 899))]);
    const [after] = await rows(g, m);
    expect(receipt).toEqual([{ kind: KIND, result: "kept_newer", expiresAt: hub.now + RETENTION_MS }]);
    expect(after).toEqual({ ...before, refreshed_at: hub.now, expires_at: hub.now + RETENTION_MS });
    expect(receipt[0]?.expiresAt).toBe(after?.expires_at);
  });

  it("an expired stored row never blocks, even when its stamp is newer", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 60_000))]);
    hub.now = T0 + RETENTION_MS; // expires_at <= now: expired
    const older = section(KIND, stampAt(T0));
    expect(await commitUpload(deps(), signer(g, m), [older])).toMatchObject([{ result: "stored", expiresAt: hub.now + RETENTION_MS }]);
    expect((await rows(g, m))[0]).toMatchObject({ observed_at: T0, body: older.body, received_at: hub.now });
  });
});

describe("consent: lost consent refuses the whole upload, nothing written (ruling 2026-12-03 #2)", () => {
  /** A tenant on a D1 that runs `change` once, just before the upload batch (after any pre-read: there is none). */
  const racing = (change: () => Promise<unknown>) => {
    let armed = true;
    const rec = recordingD1(hub.d1.members, async () => {
      if (armed) {
        armed = false;
        await change();
      }
    });
    return { tenant: new Tenant(rec.db, clock), clock };
  };

  it("revoke first, then the upload: 403 consent_required, zero rows changed (nonce, device mark, slot and sections included)", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    await grant(g, m, "synth.other");
    const before = await state(g, m);
    // The other group's section is kept; KIND is revoked between "the App sent it" and the batch.
    const d = racing(() => revoke(g, m));
    expect(await code(commitUpload(d, signer(g, m), [section(KIND, stampAt(T0 + 1))]))).toBe("consent_required");
    const after = await state(g, m);
    expect({ ...after, sections: [] }).toEqual({ ...before, sections: [] });
    expect(after.sections).toEqual([]); // the revoke itself removed the stored row (migration 0002), not the upload
  });

  it("upload first, then revoke: the stored section is removed by migration 0002's trigger", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]);
    expect(await rows(g, m)).toHaveLength(1);
    await revoke(g, m);
    expect(await rows(g, m)).toEqual([]);
  });

  it("revoke then regrant before the batch: stores", async () => {
    const { g, m } = await member();
    const d = racing(async () => {
      await revoke(g, m);
      await grant(g, m);
    });
    expect(await commitUpload(d, signer(g, m), [section(KIND, stampAt(T0))])).toMatchObject([{ result: "stored" }]);
  });

  it("one of 8 sections uncovered refuses all 8 (and leaves a stored row of a covered kind untouched)", async () => {
    const kinds = Array.from({ length: 8 }, (_, i) => `synth.k${i + 1}`);
    const { g, m } = await member(kinds.slice(0, 7));
    await commitUpload(deps(), signer(g, m), [section("synth.k1", stampAt(T0))]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const before = await state(g, m);
    const eight = kinds.map((k) => section(k, stampAt(T0 + 5)));
    expect(await code(commitUpload(deps(), signer(g, m), eight))).toBe("consent_required");
    expect(await state(g, m)).toEqual(before);
    await grant(g, m, "synth.k8");
    const receipt = await commitUpload(deps(), signer(g, m), eight);
    expect(receipt.map((r) => r.result)).toEqual(Array(8).fill("stored"));
    expect((await rows(g, m)).map((r) => r.kind)).toEqual(kinds);
  });

  it("a consent at other versions, or another member's consent, does not cover", async () => {
    const { g, m } = await member([]);
    await grant(g, m, KIND, 2);
    expect(await code(commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]))).toBe("consent_required");
    const other = await addMember(hub, g);
    await grant(g, other);
    expect(await code(commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]))).toBe("consent_required");
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g)).toBe(0);
  });
});

describe("the 15-minute slot (MODULE rule 7; ruling R4) and parallel uploads", () => {
  it("15 minutes - 1 ms is refused (upload_throttled, seconds left exposed, nothing written); exactly 15 minutes admits", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]);
    hub.now = T0 + 5 * MIN;
    const early = await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 1))]).catch((e: unknown) => e);
    expect(early).toBeInstanceOf(UploadThrottled);
    expect(early).toMatchObject({ status: 429, code: "upload_throttled", retryAfterSeconds: 600 });
    hub.now = T0 + UPLOAD_SLOT_MS - 1;
    const before = await state(g, m);
    expect(await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 1))]).catch((e: unknown) => e)).toMatchObject({ code: "upload_throttled", retryAfterSeconds: 1 });
    expect(await state(g, m)).toEqual(before);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 1))])).toMatchObject([{ result: "stored" }]);
    expect((await state(g, m)).member).toEqual([{ last_upload_at: hub.now, upload_slot_end: hub.now + UPLOAD_SLOT_MS, updated_at: hub.now }]);
  });

  it("two parallel eligible uploads commit exactly one", async () => {
    const { g, m } = await member();
    const a = section(KIND, stampAt(T0, 1));
    const b = section(KIND, stampAt(T0, 2));
    const out = await Promise.allSettled([commitUpload(deps(), signer(g, m, T0), [a]), commitUpload(deps(), signer(g, m, T0 + 1), [b])]);
    expect(out.filter((o) => o.status === "fulfilled")).toHaveLength(1);
    const refused = out.find((o) => o.status === "rejected");
    // Whichever ran second: the slot is taken (upload_throttled), or its timestamp is below the mark (auth_replayed).
    expect(["upload_throttled", "auth_replayed"]).toContain((refused?.reason as HttpError).code);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g)).toBe(1);
    expect(await rows(g, m)).toHaveLength(1);
  });

  it("an accepted upload is its slot's heartbeat: it refreshes the member's other live, covered sections", async () => {
    const { g, m } = await member([KIND, "synth.b"]);
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0)), section("synth.b", stampAt(T0))]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 1))]);
    expect((await rows(g, m)).map((r) => [r.kind, r.refreshed_at, r.expires_at])).toEqual([[KIND, hub.now, hub.now + RETENTION_MS], ["synth.b", hub.now, hub.now + RETENTION_MS]]);
  });
});

describe("heartbeat (ruling R4; commitHeartbeat, mounted by H-05c)", () => {
  it("in a used slot: five fresh heartbeats (slot start .. 15 min - 1 ms) each answer false and write ZERO rows, the replay row included (rulings F1/F2); in a free slot: refreshes only live, covered rows", async () => {
    const { g, m } = await member([KIND, "synth.b"]);
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0)), section("synth.b", stampAt(T0))]);
    // An uncovered live row (versions no consent covers; only a direct insert can make one) and an expired row.
    await hub.raw("INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, 'synth.uncovered', 2, 1, 'synth.b', ?, ?, ?, ?, ?, '{}')", g, m.memberId, T0, T0, T0, T0 + RETENTION_MS, new Uint8Array(32));
    await hub.raw("UPDATE section SET expires_at = ? WHERE guild_id = ? AND member_id = ? AND kind = 'synth.b'", T0 + 10 * MIN, g, m.memberId);
    const start = await fullState(g, m);
    expect(start.nonces).toBe(1); // the upload's
    for (const t of [T0, T0 + 1, T0 + 5 * MIN, T0 + 10 * MIN, T0 + UPLOAD_SLOT_MS - 1]) {
      hub.now = t;
      const rec = recordingD1(hub.d1.members);
      expect(await commitHeartbeat({ tenant: new Tenant(rec.db, clock), clock, keys }, signer(g, m))).toBe(false);
      // One batch, refused and rolled back: no statement reports a written row, and no audit batch follows.
      expect(new Set(rec.log.map((r) => r.batch)).size).toBe(1);
      expect(rec.log.some((r) => r.sql.startsWith("UPDATE member SET upload_slot_end"))).toBe(true);
      expect(written(rec)).toBe(0);
      expect(await fullState(g, m)).toEqual(start); // the nonce count unmasked
    }
    hub.now = T0 + UPLOAD_SLOT_MS;
    const before = await rows(g, m);
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true);
    const after = await rows(g, m);
    expect(after.map((r) => [r.kind, r.refreshed_at, r.expires_at])).toEqual([
      [KIND, hub.now, hub.now + RETENTION_MS],
      ["synth.b", T0, T0 + 10 * MIN], // expired: never revived
      ["synth.uncovered", T0, T0 + RETENTION_MS], // not covered: never extended
    ]);
    expect(after.map((r) => [r.body, r.observed_at, r.received_at])).toEqual(before.map((r) => [r.body, r.observed_at, r.received_at]));
    // The heartbeat took the slot: an upload in it is throttled, a second heartbeat is a no-op.
    hub.now += 5 * MIN;
    expect(await code(commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0 + 1))]))).toBe("upload_throttled");
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(false);
  });

  it("a member who never uploaded (slot end 0, never taken) has a FREE slot: the heartbeat takes it and refreshes only live, covered rows", async () => {
    // Rows carried forward from before 0007 (only a direct insert can make them now): the member's slot was never taken.
    const { g, m } = await member([KIND, "synth.b"]);
    const ins = "INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, '{}')";
    await hub.raw(ins, g, m.memberId, KIND, 1, KIND, T0 - MIN, T0 - MIN, T0 - MIN, T0 - MIN + RETENTION_MS, new Uint8Array(32)); // live, covered
    await hub.raw(ins, g, m.memberId, "synth.b", 1, "synth.b", T0 - 2 * MIN, T0 - 2 * MIN, T0 - 2 * MIN, T0 + 10 * MIN, new Uint8Array(32)); // expires before the heartbeat
    await hub.raw(ins, g, m.memberId, "synth.uncovered", 2, "synth.b", T0 - MIN, T0 - MIN, T0 - MIN, T0 - MIN + RETENTION_MS, new Uint8Array(32)); // no consent covers v2
    expect((await state(g, m)).member).toEqual([{ last_upload_at: null, upload_slot_end: 0, updated_at: T0 }]);
    hub.now = T0 + 20 * MIN;
    const before = await rows(g, m);
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true);
    const after = await rows(g, m);
    expect(after.map((r) => [r.kind, r.refreshed_at, r.expires_at])).toEqual([
      [KIND, hub.now, hub.now + RETENTION_MS],
      ["synth.b", T0 - 2 * MIN, T0 + 10 * MIN], // expired: never revived
      ["synth.uncovered", T0 - MIN, T0 - MIN + RETENTION_MS], // not covered: never extended
    ]);
    expect(after.map((r) => [r.body, r.observed_at, r.received_at])).toEqual(before.map((r) => [r.body, r.observed_at, r.received_at]));
    // A heartbeat never writes last_upload_at; it took the slot, so a second heartbeat in it is a no-op success.
    expect((await state(g, m)).member).toEqual([{ last_upload_at: null, upload_slot_end: hub.now + UPLOAD_SLOT_MS, updated_at: hub.now }]);
    hub.now += 5 * MIN;
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(false);
  });

  it("a member who never uploaded and has no rows: the heartbeat takes the free slot and changes nothing else", async () => {
    const { g, m } = await member();
    hub.now = T0 + MIN;
    const before = await state(g, m);
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true);
    const after = await state(g, m);
    expect(after.sections).toEqual([]);
    expect(after.claims).toBe(0);
    expect(after.devices).toEqual(before.devices);
    expect(after.member).toEqual([{ last_upload_at: null, upload_slot_end: hub.now + UPLOAD_SLOT_MS, updated_at: hub.now }]);
  });

  it("race: 8 parallel fresh heartbeats in a free slot give exactly one true and seven false, one new request_nonce row and one member update", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const before = await fullState(g, m);
    const rec = recordingD1(hub.d1.members);
    const d = { tenant: new Tenant(rec.db, clock), clock, keys };
    const signers = Array.from({ length: 8 }, () => signer(g, m));
    const results = await Promise.all(signers.map((s) => commitHeartbeat(d, s)));
    expect(results.filter((r) => r)).toHaveLength(1);
    expect(results.filter((r) => !r)).toHaveLength(7);
    // One new nonce row: the winner's (the upload's own expired at this instant and was trimmed by the winner).
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND member_id = ? AND created_at = ?", g, m.memberId, hub.now)).toBe(1);
    const winner = signers[results.indexOf(true)];
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND request_ts = ?", g, winner?.timestamp ?? -1)).toBe(1);
    // One member update: only the winner's slot statement committed (the seven aborted batches report no meta).
    expect(rec.log.filter((r) => r.sql.startsWith("UPDATE member SET upload_slot_end") && (r.meta?.changes ?? 0) > 0)).toHaveLength(1);
    const after = await fullState(g, m);
    expect(after.member).toEqual([{ last_upload_at: T0, upload_slot_end: hub.now + UPLOAD_SLOT_MS, updated_at: hub.now }]);
    expect({ ...after, nonces: 0, member: [], sections: [] }).toEqual({ ...before, nonces: 0, member: [], sections: [] });
    expect(after.sections.map((r) => [r.refreshed_at, r.expires_at])).toEqual([[hub.now, hub.now + RETENTION_MS]]);
  });

  it("precedence in a used slot: a replay of an accepted heartbeat (same hash, or same device timestamp) is auth_replayed and writes nothing", async () => {
    const { g, m } = await member();
    hub.now = T0 + MIN;
    const accepted = signer(g, m);
    expect(await commitHeartbeat(deps(), accepted)).toBe(true);
    hub.now = T0 + 6 * MIN; // the slot it took is used until T0 + 16 min; its nonce row is live
    const before = await fullState(g, m);
    for (const replay of [accepted, signer(g, m, accepted.timestamp)]) {
      const rec = recordingD1(hub.d1.members);
      expect(await code(commitHeartbeat({ tenant: new Tenant(rec.db, clock), clock, keys }, replay))).toBe("auth_replayed");
      expect(written(rec)).toBe(0);
      expect(await fullState(g, m)).toEqual(before);
    }
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(false); // a fresh one in the same slot: the no-op
    expect(await fullState(g, m)).toEqual(before);
  });

  it.each([
    ["frozen guild", "guild", "frozen", "guild_frozen", 1],
    ["closed guild", "guild", "closed", "guild_closed", 0],
    ["pending member", "member", "pending", "member_pending", 0],
    ["suspended member", "member", "suspended", "member_suspended", 0],
  ])("precedence in a used slot: %s answers the guard's code (%s %s → %s), not the no-op; nonce, slot and sections unchanged", async (_c, what, status, expected, audits) => {
    const { g, m } = await member();
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true);
    hub.now = T0 + 5 * MIN;
    if (what === "guild") await hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g);
    else await hub.raw("UPDATE member SET status = ? WHERE guild_id = ? AND member_id = ?", status, g, m.memberId);
    const before = await fullState(g, m);
    expect(await code(commitHeartbeat(deps(), signer(g, m)))).toBe(expected);
    expect(await fullState(g, m)).toEqual({ ...before, audits: before.audits + audits, tombstones: before.tombstones + audits });
  });

  it("precedence in a used slot: a revoked device is auth_invalid", async () => {
    const { g, m } = await member();
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true);
    hub.now = T0 + 5 * MIN;
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g, m.device.deviceId);
    const before = await fullState(g, m);
    expect(await code(commitHeartbeat(deps(), signer(g, m)))).toBe("auth_invalid");
    expect(await fullState(g, m)).toEqual(before);
  });

  it("a no-op heartbeat is not consumed (ruling F3): the same request gets the same no-op while the slot lasts, takes the slot once it frees, then replays as auth_replayed", async () => {
    const { g, m } = await member();
    expect(await commitHeartbeat(deps(), signer(g, m))).toBe(true); // slot used until T0 + 15 min
    hub.now = T0 + 12 * MIN;
    const s = signer(g, m);
    const before = await fullState(g, m);
    expect(await commitHeartbeat(deps(), s)).toBe(false);
    expect(await commitHeartbeat(deps(), s)).toBe(false); // same bytes, same answer
    expect(await fullState(g, m)).toEqual(before);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND request_ts = ?", g, s.timestamp)).toBe(0); // timestamp unused
    hub.now = T0 + UPLOAD_SLOT_MS; // the slot ends; s's timestamp (T0 + 12 min) is still inside the route's ±5-minute window
    expect(Math.abs(s.timestamp - hub.now)).toBeLessThanOrEqual(5 * MIN);
    expect(await commitHeartbeat(deps(), s)).toBe(true);
    expect((await state(g, m)).member).toEqual([{ last_upload_at: null, upload_slot_end: hub.now + UPLOAD_SLOT_MS, updated_at: hub.now }]);
    expect(await code(commitHeartbeat(deps(), s))).toBe("auth_replayed");
  });
});

describe("a frozen guild's refused heartbeats are audited at most once per device per 15-minute slot (ruling F4)", () => {
  const audits = (g: string) => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g);
  const markers = (g: string) => hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND kind = 'refused_request'", g);
  /** One heartbeat on a recording D1: its answer and the rows it wrote, the audit batch included. */
  const beat = async (s: Signer) => {
    const rec = recordingD1(hub.d1.members);
    return [await code(commitHeartbeat({ tenant: new Tenant(rec.db, clock), clock, keys }, s)), written(rec)] as const;
  };
  const freeze = (g: string) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g);
  it("T0 starts a slot of the hub clock (the marker's slot index is floor(now / 15 min))", () => {
    expect(T0 % UPLOAD_SLOT_MS).toBe(0);
  });

  it("6 fresh refused heartbeats from one device in one slot: the first writes its marker and one audit (4 rows), the other 5 write 0 rows; the next slot audits once again", async () => {
    const { g, m } = await member();
    await freeze(g);
    const before = await state(g, m);
    const answers = [];
    for (const t of [T0, T0 + 1, T0 + 3 * MIN, T0 + 7 * MIN, T0 + 11 * MIN, T0 + UPLOAD_SLOT_MS - 1]) {
      hub.now = t;
      answers.push(await beat(signer(g, m)));
    }
    expect(answers).toEqual([["guild_frozen", 4], ...Array.from({ length: 5 }, () => ["guild_frozen", 0])]);
    expect([await audits(g), await markers(g)]).toEqual([1, 1]);
    // The marker: created at the first refusal, lives until the slot ends; no nonce, slot or section was written.
    expect(await hub.d1.members.prepare("SELECT created_at, expires_at FROM tombstone WHERE guild_id = ?").bind(g).all()).toMatchObject({ results: [{ created_at: T0, expires_at: T0 + UPLOAD_SLOT_MS }] });
    expect(await state(g, m)).toEqual(before);
    // The next slot: once again, then nothing.
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await beat(signer(g, m))).toEqual(["guild_frozen", 4]);
    hub.now += 14 * MIN;
    expect(await beat(signer(g, m))).toEqual(["guild_frozen", 0]);
    expect([await audits(g), await markers(g)]).toEqual([2, 2]);
  });

  it("a second device in the same slot gets its own one audit: another member's device, and the member's replacement device", async () => {
    const { g, m } = await member();
    const m2 = await addMember(hub, g);
    await grant(g, m2);
    await freeze(g);
    hub.now = T0 + MIN;
    expect(await beat(signer(g, m))).toEqual(["guild_frozen", 4]);
    expect(await beat(signer(g, m))).toEqual(["guild_frozen", 0]);
    hub.now = T0 + 2 * MIN;
    expect(await beat(signer(g, m2))).toEqual(["guild_frozen", 4]);
    expect(await beat(signer(g, m2))).toEqual(["guild_frozen", 0]);
    const second = await TestDevice.create();
    await hub.tenant.batch({ guildId: g, memberId: m.memberId }, [
      ["deviceRevokeAll", {}],
      ["deviceInsert", { device_id: second.deviceId, key_alg: "ed25519", public_key: second.publicKey, created_at: hub.now }],
    ]);
    hub.now = T0 + 3 * MIN;
    expect(await beat(signer(g, m, hub.now, second.deviceId))).toEqual(["guild_frozen", 4]);
    expect(await beat(signer(g, m, hub.now + 1, second.deviceId))).toEqual(["guild_frozen", 0]);
    expect([await audits(g), await markers(g)]).toEqual([3, 3]);
  });

  it("replays still answer auth_replayed under a freeze and write nothing (no audit)", async () => {
    const { g, m } = await member();
    hub.now = T0 + MIN;
    const accepted = signer(g, m);
    expect(await commitHeartbeat(deps(), accepted)).toBe(true);
    await freeze(g);
    hub.now = T0 + 4 * MIN;
    expect(await beat(accepted)).toEqual(["auth_replayed", 0]);
    expect(await beat(signer(g, m, accepted.timestamp))).toEqual(["auth_replayed", 0]);
    expect([await audits(g), await markers(g)]).toEqual([0, 0]);
    expect(await beat(signer(g, m))).toEqual(["guild_frozen", 4]); // a fresh one: the slot's one audit
  });

  it("frozen uploads are unchanged: still one audit per distinct refused request (no marker; reported, not bounded here)", async () => {
    const { g, m } = await member();
    await freeze(g);
    for (let i = 0; i < 3; i++) {
      const rec = recordingD1(hub.d1.members);
      expect(await code(commitUpload({ tenant: new Tenant(rec.db, clock), clock }, signer(g, m), [section(KIND, stampAt(T0))]))).toBe("guild_frozen");
      expect(written(rec)).toBe(4);
    }
    expect([await audits(g), await markers(g)]).toEqual([3, 3]);
  });
});

describe("one clock reading per call (review round 1: every bound time derives from it)", () => {
  /** A clock that moves forward by `step` ms on every read, and counts its reads. */
  const advancing = (start: number, step = 1000) => {
    let t = start;
    let reads = 0;
    return { clock: { now: () => { reads++; const v = t; t += step; return v; } }, reads: () => reads };
  };
  /** Deps whose tenant and clock both read the advancing clock: any second reading would be `step` ms later. */
  const on = (c: ReturnType<typeof advancing>) => ({ tenant: new Tenant(hub.d1.members, c.clock), clock: c.clock, keys });
  const nonceTimes = async (g: string, m: TestMember) =>
    (await hub.d1.members.prepare("SELECT created_at, expires_at FROM request_nonce WHERE guild_id = ? AND member_id = ? ORDER BY created_at").bind(g, m.memberId).all<{ created_at: number; expires_at: number }>()).results;

  it("upload: the clock is read once; stored times equal the receipt; 15 min - 1 ms is refused, exactly 15 min admits", async () => {
    const { g, m } = await member();
    const first = advancing(T0);
    const [r1] = await commitUpload(on(first), signer(g, m, T0), [section(KIND, stampAt(T0))]);
    expect(first.reads()).toBe(1);
    expect(r1).toEqual({ kind: KIND, result: "stored", expiresAt: T0 + RETENTION_MS });
    expect((await rows(g, m)).map((r) => [r.received_at, r.refreshed_at, r.expires_at])).toEqual([[T0, T0, r1?.expiresAt]]);
    expect((await state(g, m)).member).toEqual([{ last_upload_at: T0, upload_slot_end: T0 + UPLOAD_SLOT_MS, updated_at: T0 }]);
    expect((await nonceTimes(g, m))[0]?.created_at).toBe(T0);

    const early = advancing(T0 + UPLOAD_SLOT_MS - 1);
    const before = await state(g, m);
    expect(await commitUpload(on(early), signer(g, m, T0 + UPLOAD_SLOT_MS - 1), [section(KIND, stampAt(T0 + 1))]).catch((e: unknown) => e)).toMatchObject({ code: "upload_throttled", retryAfterSeconds: 1 });
    expect(early.reads()).toBe(1);
    expect(await state(g, m)).toEqual(before);

    const t = T0 + UPLOAD_SLOT_MS;
    const exact = advancing(t);
    const [r2] = await commitUpload(on(exact), signer(g, m, t), [section(KIND, stampAt(T0 + 1))]);
    expect(exact.reads()).toBe(1);
    expect(r2).toEqual({ kind: KIND, result: "stored", expiresAt: t + RETENTION_MS });
    expect((await rows(g, m)).map((r) => [r.received_at, r.refreshed_at, r.expires_at])).toEqual([[t, t, r2?.expiresAt]]);
    expect((await state(g, m)).member).toEqual([{ last_upload_at: t, upload_slot_end: t + UPLOAD_SLOT_MS, updated_at: t }]);
    expect((await state(g, m)).devices).toEqual([{ device_id: m.device.deviceId, upload_ts: t }]);
    expect((await nonceTimes(g, m)).at(-1)?.created_at).toBe(t);
  });

  it("kept_newer: the refreshed expiry stored equals the receipt, from the one reading", async () => {
    const { g, m } = await member();
    await commitUpload(on(advancing(T0)), signer(g, m, T0), [section(KIND, stampAt(T0 + 5))]);
    const t = T0 + UPLOAD_SLOT_MS;
    const c = advancing(t);
    const [r] = await commitUpload(on(c), signer(g, m, t), [section(KIND, stampAt(T0))]);
    expect(c.reads()).toBe(1);
    expect(r).toEqual({ kind: KIND, result: "kept_newer", expiresAt: t + RETENTION_MS });
    expect((await rows(g, m)).map((x) => [x.received_at, x.refreshed_at, x.expires_at])).toEqual([[T0, t, t + RETENTION_MS]]);
  });

  it("heartbeat: the clock is read once; 15 min - 1 ms is a no-op, exactly 15 min takes the slot at that reading", async () => {
    const { g, m } = await member();
    await commitUpload(on(advancing(T0)), signer(g, m, T0), [section(KIND, stampAt(T0))]);
    const early = advancing(T0 + UPLOAD_SLOT_MS - 1);
    const before = await state(g, m);
    expect(await commitHeartbeat(on(early), signer(g, m, T0 + UPLOAD_SLOT_MS - 1))).toBe(false);
    expect(early.reads()).toBe(1);
    expect(await state(g, m)).toEqual(before); // nonce count unmasked: the no-op wrote no replay row

    const t = T0 + UPLOAD_SLOT_MS;
    const exact = advancing(t);
    expect(await commitHeartbeat(on(exact), signer(g, m, t))).toBe(true);
    expect(exact.reads()).toBe(1);
    expect((await rows(g, m)).map((r) => [r.received_at, r.refreshed_at, r.expires_at])).toEqual([[T0, t, t + RETENTION_MS]]);
    expect((await state(g, m)).member).toEqual([{ last_upload_at: T0, upload_slot_end: t + UPLOAD_SLOT_MS, updated_at: t }]);
    expect((await nonceTimes(g, m)).at(-1)?.created_at).toBe(t);
  });

  it("the retry-after is computed from the same reading (not a later one)", async () => {
    const { g, m } = await member();
    await commitUpload(on(advancing(T0)), signer(g, m, T0), [section(KIND, stampAt(T0))]);
    // A big step: a second reading would be past the slot's end and answer the minimum, 1.
    const c = advancing(T0 + 5 * MIN, 20 * MIN);
    expect(await commitUpload(on(c), signer(g, m, T0 + 5 * MIN), [section(KIND, stampAt(T0 + 1))]).catch((e: unknown) => e)).toMatchObject({ code: "upload_throttled", retryAfterSeconds: 600 });
    expect(c.reads()).toBe(1);
  });

  it("withClock pins only the new tenant; the original stays on its own clock", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]); // live until T0 + 30 days
    const own = advancing(T0 + RETENTION_MS, 0); // past the row's expiry
    const pinnedReads = advancing(T0, 0);
    const original = new Tenant(hub.d1.members, own.clock);
    const pinned = original.withClock(pinnedReads.clock);
    const ctx = { guildId: g, memberId: m.memberId };
    expect((await pinned.query(ctx, "sectionReceipt", {})).rows).toHaveLength(1);
    expect((await original.query(ctx, "sectionReceipt", {})).rows).toHaveLength(0);
    expect([own.reads(), pinnedReads.reads()]).toEqual([1, 1]);
  });
});

describe("batch order (Kitguide Lead ruling 2026-12-04 10:33 AM CT #1): replay-class statements, then the guard", () => {
  const names = new Map<string, string>(Object.entries(QUERIES).map(([n, q]) => [q.sql, n]));
  const order = (rec: ReturnType<typeof recordingD1>) => rec.log.filter((r) => r.batch === 0).map((r) => names.get(r.sql));

  it("commitUpload: [deviceUploadMark, guard, uploadClaim, sectionStore, memberUploadSlot, uploadClaimClear, sectionReceipt, trim]; commitHeartbeat unchanged: [guard, memberHeartbeatSlot, trim]", async () => {
    const { g, m } = await member();
    const up = recordingD1(hub.d1.members);
    await commitUpload({ tenant: new Tenant(up.db, clock), clock }, signer(g, m), [section(KIND, stampAt(T0))]);
    expect(order(up)).toEqual(["deviceUploadMark", "requestNonceInsert", "uploadClaim", "sectionStore", "memberUploadSlot", "uploadClaimClear", "sectionReceipt", "requestNonceTrim"]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    const beat = recordingD1(hub.d1.members);
    expect(await commitHeartbeat({ tenant: new Tenant(beat.db, clock), clock, keys }, signer(g, m))).toBe(true);
    expect(order(beat)).toEqual(["requestNonceInsert", "memberHeartbeatSlot", "requestNonceTrim"]);
  });

  it("signedBatch refuses an undeclared statement before the guard, before any D1 call", async () => {
    const { g, m } = await member();
    const rec = recordingD1(hub.d1.members);
    const run = signedBatch({ tenant: new Tenant(rec.db, clock), clock }, signer(g, m), "upload", { guildId: g, memberId: m.memberId }, [], { replay: [["memberUploadSlot", { upload_slot_end: T0 + UPLOAD_SLOT_MS }]] });
    expect(await code(run)).toMatch(/^threw: Error: signed write: .*replay/);
    expect(rec.log).toEqual([]);
  });
});

describe("replay first inside the batch (review finding: a guard change in flight must not outrank the device mark)", () => {
  /** A fresh guild and member whose device mark is 4 minutes ahead (its clock ran fast); the hub clock then past the slot. */
  async function marked(): Promise<{ g: string; m: TestMember; mark: number }> {
    const { g, m } = await member();
    const mark = T0 + 4 * MIN;
    await commitUpload(deps(), signer(g, m, mark), [section(KIND, stampAt(T0))]);
    hub.now = T0 + UPLOAD_SLOT_MS; // a free slot: only the mark or the guard can refuse
    return { g, m, mark };
  }
  /**
   * One upload whose guild, member or device changes after the caller's pre-read (requireSigner) and just before its
   * batch: [code, rows written by the whole call, the freeze audit batch included].
   */
  async function inFlight(s: Signer, change: () => Promise<unknown>): Promise<[string, number]> {
    let armed = true;
    const rec = recordingD1(hub.d1.members, async () => {
      if (armed) {
        armed = false;
        await change();
      }
    });
    const answer = await code(commitUpload({ tenant: new Tenant(rec.db, clock), clock }, s, [section(KIND, stampAt(T0 + 1))]));
    // The change ran before the one upload batch, which then decided alone.
    expect(rec.log.filter((r) => r.batch === 0).map((r) => r.sql)).toContain(QUERIES.sectionStore.sql);
    return [answer, written(rec)];
  }
  const setGuild = (g: string, status: string) => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g);
  const setMember = (g: string, m: TestMember, status: string) => hub.raw("UPDATE member SET status = ? WHERE guild_id = ? AND member_id = ?", status, g, m.memberId);
  const CHANGES: [string, (g: string, m: TestMember) => Promise<unknown>][] = [
    ["frozen", (g) => setGuild(g, "frozen")],
    ["closed", (g) => setGuild(g, "closed")],
    ["pending", (g, m) => setMember(g, m, "pending")],
    ["suspended", (g, m) => setMember(g, m, "suspended")],
  ];

  it.each(CHANGES)("a below-mark upload whose guild/member turns %s in flight: 401 auth_replayed, 0 rows written, no audit, no tombstone", async (c, change) => {
    const { g, m, mark } = await marked();
    const before = await fullState(g, m);
    expect(before.audits + before.tombstones).toBe(0);
    for (const ts of [mark - 1, mark]) {
      expect(await inFlight(signer(g, m, ts), () => change(g, m))).toEqual(["auth_replayed", 0]);
      if (c === "frozen" || c === "closed") await setGuild(g, "active");
      else await setMember(g, m, "active");
      expect(await fullState(g, m)).toEqual(before);
    }
  });

  it("an above-mark upload frozen in flight is still guild_frozen and audited (4 rows); the same request again writes 0", async () => {
    const { g, m, mark } = await marked();
    const before = await fullState(g, m);
    const s = signer(g, m, mark + 1);
    expect(await inFlight(s, () => setGuild(g, "frozen"))).toEqual(["guild_frozen", 4]);
    await setGuild(g, "active");
    hub.now += MIN; // the same 15-minute window of the hub clock
    expect(await inFlight(s, () => setGuild(g, "frozen"))).toEqual(["guild_frozen", 0]);
    await setGuild(g, "active");
    expect(await fullState(g, m)).toEqual({ ...before, audits: 1, tombstones: 1 });
  });

  it("a device revoked in flight is still auth_invalid, below the mark and above it; nothing written", async () => {
    const { g, m, mark } = await marked();
    const before = await fullState(g, m);
    const revokeDevice = () => hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g, m.device.deviceId);
    const unrevoke = () => hub.raw("UPDATE device SET revoked_at = NULL WHERE guild_id = ? AND device_id = ?", g, m.device.deviceId);
    expect(await inFlight(signer(g, m, mark - 1), revokeDevice)).toEqual(["auth_invalid", 0]);
    await unrevoke();
    expect(await inFlight(signer(g, m, mark + 1), revokeDevice)).toEqual(["auth_invalid", 0]);
    await unrevoke();
    expect(await fullState(g, m)).toEqual(before);
  });
});

describe("the device's timestamp high-water mark (ruling R2) and replay precedence", () => {
  it("same device: a timestamp below or equal to its last accepted upload is 401 auth_replayed and writes nothing", async () => {
    const { g, m } = await member();
    await commitUpload(deps(), signer(g, m, T0 + 4 * MIN), [section(KIND, stampAt(T0))]);
    hub.now = T0 + 16 * MIN;
    // Trim the first upload's nonce (a guard-only signed write), so an equal timestamp reaches the mark, not the nonce key.
    await signedBatch(deps(), signer(g, m, T0 + 16 * MIN), "self_forget", { guildId: g }, []);
    const before = await state(g, m);
    for (const ts of [T0 + 4 * MIN - 1, T0 + 4 * MIN]) {
      expect(await code(commitUpload(deps(), signer(g, m, ts), [section(KIND, stampAt(T0 + 1))]))).toBe("auth_replayed");
      expect(await state(g, m)).toEqual(before);
    }
    const mark = hub.tenant.query({ guildId: g, memberId: m.memberId }, "deviceUploadMark", { device_id: m.device.deviceId, upload_ts: T0 + 4 * MIN });
    await expect(mark).rejects.toThrow(/kg_upload_sequence/);
    expect(await commitUpload(deps(), signer(g, m, T0 + 4 * MIN + 1), [section(KIND, stampAt(T0 + 1))])).toMatchObject([{ result: "stored" }]);
  });

  it("a second device of the same member with a lower clock is not tripped by the first device's mark", async () => {
    const { g, m } = await member();
    // The first device's mark is far ahead (its clock ran fast; signedBatch has no window check).
    await commitUpload(deps(), signer(g, m, T0 + 60 * MIN), [section(KIND, stampAt(T0))]);
    const second = await TestDevice.create();
    await hub.tenant.batch({ guildId: g, memberId: m.memberId }, [
      ["deviceRevokeAll", {}],
      ["deviceInsert", { device_id: second.deviceId, key_alg: "ed25519", public_key: second.publicKey, created_at: T0 }],
    ]);
    hub.now = T0 + UPLOAD_SLOT_MS;
    expect(await commitUpload(deps(), signer(g, m, hub.now, second.deviceId), [section(KIND, stampAt(T0 + 1))])).toMatchObject([{ result: "stored" }]);
    expect((await state(g, m)).devices).toEqual(expect.arrayContaining([{ device_id: m.device.deviceId, upload_ts: T0 + 60 * MIN }, { device_id: second.deviceId, upload_ts: hub.now }]));
  });

  it("a replayed request outranks every trigger refusal: consent, throttle and the device mark", async () => {
    const { g, m } = await member();
    const s = signer(g, m, T0 + 3 * MIN);
    await commitUpload(deps(), s, [section(KIND, stampAt(T0))]);
    hub.now = T0 + MIN; // throttled (slot used), mark at T0 + 3 min, and now consent goes too
    await revoke(g, m);
    const before = await state(g, m);
    expect(await code(commitUpload(deps(), s, [section(KIND, stampAt(T0 + 1))]))).toBe("auth_replayed");
    // A fresh request at the same device timestamp (nonce key), and one below the mark: replay, not consent or throttle.
    expect(await code(commitUpload(deps(), signer(g, m, T0 + 3 * MIN), [section(KIND, stampAt(T0 + 1))]))).toBe("auth_replayed");
    expect(await code(commitUpload(deps(), signer(g, m, T0 + 2 * MIN), [section(KIND, stampAt(T0 + 1))]))).toBe("auth_replayed");
    // Above the mark: consent outranks the throttle.
    expect(await code(commitUpload(deps(), signer(g, m, T0 + 4 * MIN), [section(KIND, stampAt(T0 + 1))]))).toBe("consent_required");
    await grant(g, m);
    expect(await code(commitUpload(deps(), signer(g, m, T0 + 5 * MIN), [section(KIND, stampAt(T0 + 1))]))).toBe("upload_throttled");
    expect({ ...(await state(g, m)), sections: [] }).toEqual({ ...before, sections: [] });
  });
});

describe("the guard still refuses (0003; action upload: active member, refused while frozen)", () => {
  it.each([
    ["frozen guild", "guild", "frozen", "guild_frozen"],
    ["closed guild", "guild", "closed", "guild_closed"],
    ["pending member", "member", "pending", "member_pending"],
    ["suspended member", "member", "suspended", "member_suspended"],
  ])("%s: refused by the guard (%s %s → %s) before consent or throttle; no section, slot or mark is written", async (_c, what, status, expected) => {
    const { g, m } = await member([]);
    if (what === "guild") await hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g);
    else await hub.raw("UPDATE member SET status = ? WHERE guild_id = ? AND member_id = ?", status, g, m.memberId);
    const before = await state(g, m);
    expect(await code(commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]))).toBe(expected);
    expect(await state(g, m)).toEqual(before);
    expect(await code(commitHeartbeat(deps(), signer(g, m)))).toBe(expected);
  });

  it("a revoked device is auth_invalid", async () => {
    const { g, m } = await member();
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", T0, g, m.device.deviceId);
    expect(await code(commitUpload(deps(), signer(g, m), [section(KIND, stampAt(T0))]))).toBe("auth_invalid");
  });

  it("refuses a malformed call before any write: no sections, a repeated kind, an unparsed stamp", async () => {
    const { g, m } = await member();
    for (const bad of [[], [section(KIND, stampAt(T0)), section(KIND, stampAt(T0))], [section(KIND, "2026-12-03 10:00:00Z")]]) {
      expect(await code(commitUpload(deps(), signer(g, m), bad))).toMatch(/^threw: Error: commitUpload/);
    }
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g)).toBe(0);
  });
});

describe("member migration 0007", () => {
  const SQL_0007 = readFileSync(join(ROOT, "migrations/members/0007_upload.sql"), "utf8");
  const TRIGGERS = [
    ["device_upload_sequence_v1", "device", "upload_sequence"],
    ["member_slot_refresh_v1", "member", "upload_slot_refresh"],
    ["member_upload_throttle_v1", "member", "upload_throttle"],
    ["upload_claim_guard_v1", "upload_claim", "upload_claim_guard"],
  ] as const;

  it("applies on top of 0006 with data: existing rows keep their values; new columns default to 0 (the slot: never taken, free) / NULL (the device mark); the claim table is empty", async () => {
    const dir = tempDir();
    cpSync(MIGRATION_DIRS.members, dir, { recursive: true });
    rmSync(join(dir, "0007_upload.sql"));
    const d1 = await localD1s(false);
    try {
      expect(await applyMigrations(d1.members as never, dir)).toHaveLength(6);
      const g = newId();
      const mm = newId();
      const run = (sql: string, ...b: (string | number | Uint8Array)[]) => d1.members.prepare(sql).bind(...b).run();
      await run("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)", g, T0);
      await run("INSERT INTO member (guild_id, member_id, role, status, last_upload_at, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?, ?)", g, mm, T0, T0, T0);
      await run("INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at) VALUES (?, ?, ?, 'ed25519', ?, ?)", g, mm, newId(), new Uint8Array(32), T0);
      await run("INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?, '{}')", g, mm, KIND, KIND, T0, T0, T0, T0 + 1000, new Uint8Array(32));
      expect(await applyMigrations(d1.members as never, MIGRATION_DIRS.members)).toEqual(["0007_upload.sql"]);
      const one = async (sql: string) => (await d1.members.prepare(sql).all()).results;
      expect(await one("SELECT observed_at, observed_sub_ns FROM section")).toEqual([{ observed_at: T0, observed_sub_ns: 0 }]);
      // A member carried forward from 0006 has never taken a slot: 0, which is free (review round 1; never NULL).
      expect(await one("SELECT last_upload_at, upload_slot_end FROM member")).toEqual([{ last_upload_at: T0, upload_slot_end: 0 }]);
      expect(await sqlError(d1.members, "UPDATE member SET upload_slot_end = NULL")).toMatch(/NOT NULL/);
      expect(await one("SELECT upload_ts FROM device")).toEqual([{ upload_ts: null }]);
      expect(await one("SELECT count(*) AS n FROM upload_claim")).toEqual([{ n: 0 }]);
    } finally {
      await d1.dispose();
    }
  });

  it("re-running every CREATE / INSERT OR IGNORE statement changes nothing; only ALTER TABLE cannot re-run", async () => {
    const d1 = await localD1s();
    try {
      const snapshot = async () => [(await d1.members.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY name").all()).results, (await d1.members.prepare("SELECT * FROM guard_policy ORDER BY policy, version").all()).results];
      const before = await snapshot();
      const stmts = splitSql(SQL_0007);
      for (const s of stmts.filter((x) => !x.startsWith("ALTER TABLE"))) expect([s.slice(0, 50), await sqlError(d1.members, s)]).toEqual([s.slice(0, 50), null]);
      expect(await snapshot()).toEqual(before);
      for (const s of stmts) expect(s).toMatch(/^(ALTER TABLE (section|member|device) ADD COLUMN |CREATE (TABLE|TRIGGER) IF NOT EXISTS |INSERT OR IGNORE INTO guard_policy )/);
      expect(stmts.join("\n")).not.toMatch(/\bDROP\b/);
    } finally {
      await d1.dispose();
    }
  });

  it("each trigger is gated on its own enabled version-1 guard_policy row, and the v2 procedure switches it off", async () => {
    const triggers = (await hub.d1.members.prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN (?, ?, ?, ?) ORDER BY name").bind(...TRIGGERS.map(([n]) => n)).all<{ name: string; tbl_name: string; sql: string }>()).results;
    expect(triggers.map((t) => [t.name, t.tbl_name])).toEqual(TRIGGERS.map(([n, t]) => [n, t]));
    for (const [n, , policy] of TRIGGERS) {
      expect(triggers.find((t) => t.name === n)?.sql).toContain(`WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = '${policy}' AND version = 1 AND state = 'enabled')`);
    }
    // ADR 0001's procedure on a throwaway D1: an empty v2 enabled, then v1 off. The throttle no longer fires.
    const d1 = await localD1s();
    try {
      const g = newId();
      const mm = newId();
      await d1.members.prepare("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)").bind(g, T0).run();
      await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, upload_slot_end, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?, ?)").bind(g, mm, T0 + UPLOAD_SLOT_MS, T0, T0).run();
      const mark = () => sqlError(d1.members, "UPDATE member SET last_upload_at = ? WHERE guild_id = ? AND member_id = ?", T0 + 1, g, mm);
      expect(await mark()).toMatch(/kg_upload_throttle/);
      expect(await sqlError(d1.members, "UPDATE guard_policy SET state = 'disabled' WHERE policy = 'upload_throttle' AND version = 1")).toMatch(/kg_policy_keep/);
      expect(await sqlError(d1.members, "INSERT INTO guard_policy (policy, version, state) VALUES ('upload_throttle', 2, 'enabled')")).toBeNull();
      expect(await sqlError(d1.members, "UPDATE guard_policy SET state = 'disabled' WHERE policy = 'upload_throttle' AND version = 1")).toBeNull();
      expect(await mark()).toBeNull();
    } finally {
      await d1.dispose();
    }
  });

  it("the claim table is empty at rest: a claim with consent stores nothing; without consent it aborts", async () => {
    const { g, m } = await member();
    const claim = (group: string) => hub.tenant.query({ guildId: g, memberId: m.memberId }, "uploadClaim", { kind: group, consent_group: group, catalog_version: 1, section_version: 1, observed_at: T0, observed_sub_ns: 0 });
    expect((await claim(KIND)).rowsWritten).toBe(0);
    await expect(claim("synth.none")).rejects.toThrow(/kg_upload_consent/);
    expect(await hub.count("SELECT count(*) AS n FROM upload_claim")).toBe(0);
  });
});
