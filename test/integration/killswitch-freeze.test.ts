// H-08b acceptance: the hub-wide unsigned upload freeze, read from the HUB_UPLOAD_FREEZE env var (operator-set at
// deploy; no D1 row, no migration, no route). With the exact value off a valid signed upload stores as today. With on,
// or with the var missing or holding any other value (fail closed), POST /v1/upload answers 503 upload_frozen after
// requireSigner (a query string 400, an oversized body 413 and a bad signature 401 still win) and before the replay
// probe, the guard and the document check: nothing is written, nothing is audited, and the same bytes are accepted once
// the flag is off. Every other route keeps working on that same hub, and the signed unfreeze action (unmounted; driven
// through signedBatch) does not change the flag. All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { requireSigner, signedBatch } from "../../src/auth/device-key.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { HttpError } from "../../src/http.ts";
import { uploadsFrozen } from "../../src/killswitch/freeze.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import { MAX_SHARE_BYTES } from "../../src/validate/size.ts";
import { ROOT } from "../helpers.ts";
import { addMember, FAIL_CLOSED_STRINGS, MIN, openHub, recordingD1, seedGuild, T0, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";

const UPLOAD = "/v1/upload";
const KIND = "addons.inventory";
const FIX = join(ROOT, "formats/guildhub/v1/fixtures");
interface Doc { generated_at: string; sections: { observed_at: string; [k: string]: unknown }[]; [k: string]: unknown }
const VALID = JSON.parse(readFileSync(join(FIX, "valid/share.json"), "utf8")) as Doc;
const FROZEN = '{"ok":false,"error":"upload_frozen"}';

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
beforeEach(() => {
  hub.now = T0;
  hub.uploadFreeze = "off";
});

const stampAt = (ms: number): string => `${new Date(ms).toISOString().slice(0, 23)}000000Z`;
/** The valid fixture stamped at the hub clock. */
function share(): Doc {
  const d = structuredClone(VALID);
  d.generated_at = stampAt(hub.now);
  const s = d.sections[0];
  if (!s) throw new Error("fixture has a section");
  s.observed_at = stampAt(hub.now);
  return d;
}
const grantRow = (g: string, m: string) =>
  hub.tenant.query({ guildId: g, memberId: m }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });

/** An active member of `g` with one device and an active consent for addons.inventory. */
async function sharer(g: Seeded, role: "member" | "officer" = "member"): Promise<TestMember> {
  const m = await addMember(hub, g.guildId, role);
  await grantRow(g.guildId, m.memberId);
  return m;
}
const up = (m: TestMember, g: Seeded, doc: unknown = share(), opts = {}) => hub.signed(m.device, g.guildId, "POST", UPLOAD, doc, opts);
const out = async (res: Response) => [res.status, await res.text()] as const;
const stored = (at = hub.now) => [200, JSON.stringify({ ok: true, received_at: at, sections: [{ kind: KIND, result: "stored", expires_at: at + RETENTION_MS }] })] as const;

/** Row counts of every table in both D1s: anything a request writes shows up here. */
async function snapshot(): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const [name, db] of [["members", hub.d1.members], ["forget_log", hub.d1.forgetLog]] as const) {
    const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'd1_%' AND name NOT LIKE '_cf_%'").all<{ name: string }>()).results;
    if (tables.length === 0) continue;
    // One round trip per database: every table's row count as one column of a single row (D1 caps compound SELECTs).
    const sql = `SELECT ${tables.map(({ name: t }, i) => `(SELECT count(*) FROM "${t}") AS c${i}`).join(", ")}`;
    const row = (await db.prepare(sql).all<Record<string, number>>()).results[0] ?? {};
    tables.forEach(({ name: t }, i) => (counts[`${name}.${t}`] = row[`c${i}`] ?? -1));
  }
  // Columns an upload updates in place (device mark, member slot and stamp).
  counts["device.upload_ts"] = await hub.count("SELECT count(*) AS n FROM device WHERE upload_ts IS NOT NULL");
  counts["member.slot"] = await hub.count("SELECT count(*) AS n FROM member WHERE last_upload_at IS NOT NULL OR upload_slot_end <> 0");
  return counts;
}

/** One request on a recording members D1: [status, body text, rows written]. */
async function measured(req: Request): Promise<[number, string, number]> {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(req, rec.db);
  return [res.status, await res.text(), rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)];
}

describe("HUB_UPLOAD_FREEZE=off: uploads work as today", () => {
  it("a valid signed upload stores and answers 200", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    const before = await snapshot();
    expect(await out(await up(m, g))).toEqual(stored());
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)).toBe(1);
    // The snapshot the frozen cases compare against sees an accepted upload's writes (it is not vacuous).
    const after = await snapshot();
    const keys = ["members.section", "members.request_nonce", "device.upload_ts", "member.slot"];
    expect(Object.keys(before)).toEqual(expect.arrayContaining(keys));
    expect(keys.map((k) => (after[k] ?? -1) - (before[k] ?? -1))).toEqual([1, 1, 1, 1]);
  });

  it("a per-guild frozen guild keeps its own 403 guild_frozen when the hub-wide flag is off (the two are separate)", async () => {
    const g = await seedGuild(hub, "frozen");
    const m = await sharer(g);
    expect(await out(await up(m, g))).toEqual([403, '{"ok":false,"error":"guild_frozen"}']);
  });
});

describe("HUB_UPLOAD_FREEZE=on: 503 upload_frozen, nothing written, not consumed", () => {
  it("a valid signed upload is 503 upload_frozen; no nonce, mark, slot, section, audit or marker row; zero rows written", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = "on";
    const before = await snapshot();
    const res = await up(m, g);
    expect([res.status, await res.text(), res.headers.get("Retry-After")]).toEqual([503, FROZEN, null]);
    expect(await snapshot()).toEqual(before);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()))).toEqual([503, FROZEN, 0]);
    expect(await snapshot()).toEqual(before);
  });

  it("is not consumed: the same signed bytes are refused while on, then stored once the operator sets off", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
    hub.uploadFreeze = "on";
    expect(await out(await hub.call(req.clone()))).toEqual([503, FROZEN]);
    expect(await out(await hub.call(req.clone()))).toEqual([503, FROZEN]);
    hub.now += MIN;
    hub.uploadFreeze = "off";
    expect(await out(await hub.call(req.clone()))).toEqual(stored(hub.now));
    // Accepted once; the same bytes now replay as before H-08b.
    expect((await hub.call(req.clone())).status).toBe(401);
  });

  it("the flag is read per request: on, off and on again between requests", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = "on";
    expect((await up(m, g)).status).toBe(503);
    hub.uploadFreeze = "off";
    expect(await out(await up(m, g))).toEqual(stored());
    hub.uploadFreeze = "on";
    hub.now += UPLOAD_SLOT_MS;
    expect(await out(await up(m, g))).toEqual([503, FROZEN]);
  });
});

describe("fail closed: missing or invalid is frozen, and the Worker stays up", () => {
  const cases: readonly (string | undefined)[] = [undefined, ...FAIL_CLOSED_STRINGS.filter((v) => v.length < 1000)];

  // One member for every value: a refused upload consumes nothing, so the same member is still eligible for the next
  // value, and the final "off" proves it. Each value is measured on a recording D1 (zero rows written), and the whole
  // run is bracketed by one full-table snapshot (kept to one pair so this file stays light under the full suite).
  it("each missing or invalid value: a valid signed upload is 503 upload_frozen, zero rows written, hubDeps builds and carries the raw value; the same member then stores once off", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    const before = await snapshot();
    const seen: [string, number, string, number][] = [];
    for (const v of cases) {
      hub.uploadFreeze = v;
      const [status, text, written] = await measured(await hub.sign(m.device, g.guildId, "POST", UPLOAD, share()));
      seen.push([JSON.stringify(v ?? "<missing>"), status, text, written]);
      // hubDeps still builds and carries the raw value; it is frozen.
      const deps = await hub.deps();
      expect([JSON.stringify(v ?? "<missing>"), deps.uploadFreeze, uploadsFrozen(deps.uploadFreeze)]).toEqual([JSON.stringify(v ?? "<missing>"), v, true]);
    }
    expect(seen).toEqual(cases.map((v) => [JSON.stringify(v ?? "<missing>"), 503, FROZEN, 0]));
    expect(await snapshot()).toEqual(before);
    hub.uploadFreeze = "off";
    expect(await out(await up(m, g))).toEqual(stored());
  });

  it("a huge invalid value: hubDeps builds, upload is 503 upload_frozen", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = "x".repeat(1_000_000);
    expect(await out(await up(m, g))).toEqual([503, FROZEN]);
  });

  it("with the var missing, GET /v1/me and a self-forget still succeed on the same hub (never 503 hub_not_configured)", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = undefined;
    expect(await out(await up(m, g))).toEqual([503, FROZEN]);
    const me = await hub.signed(m.device, g.guildId, "GET", "/v1/me");
    expect([me.status, ((await me.json()) as { ok: boolean }).ok]).toEqual([200, true]);
    hub.now += MIN;
    const fg = await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {});
    expect([fg.status, ((await fg.json()) as { kind: string }).kind]).toEqual([200, "self_forget"]);
  });

  it("with an invalid value (OFF), GET /v1/me and a self-forget still succeed", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = "OFF";
    expect(await out(await up(m, g))).toEqual([503, FROZEN]);
    expect((await hub.signed(m.device, g.guildId, "GET", "/v1/me")).status).toBe(200);
    hub.now += MIN;
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
  });
});

describe("check order on a frozen or fail-closed hub: 400 / 413 / 401 still win; 503 replaces everything after requireSigner", () => {
  for (const flag of ["on", undefined, "true"] as const) {
    describe(`HUB_UPLOAD_FREEZE=${flag ?? "<missing>"}`, () => {
      beforeEach(() => {
        hub.uploadFreeze = flag;
      });

      it("a query string is still 400 bad_request; nothing written", async () => {
        const g = await seedGuild(hub);
        const m = await sharer(g);
        const before = await snapshot();
        expect(await out(await up(m, g, share(), { sendPath: `${UPLOAD}?x=1` }))).toEqual([400, '{"ok":false,"error":"bad_request"}']);
        expect(await out(await up(m, g, share(), { sendPath: `${UPLOAD}?` }))).toEqual([400, '{"ok":false,"error":"bad_request"}']);
        expect(await snapshot()).toEqual(before);
      });

      it("an oversized body is still 413 body_too_large", async () => {
        const g = await seedGuild(hub);
        const m = await sharer(g);
        expect(await out(await up(m, g, undefined, { rawBody: "{".repeat(MAX_SHARE_BYTES + 1) }))).toEqual([413, '{"ok":false,"error":"body_too_large"}']);
      });

      it("a bad signature, a tampered body and an unknown device are still 401 auth_invalid", async () => {
        const g = await seedGuild(hub);
        const m = await sharer(g);
        const other = await seedGuild(hub);
        expect(await out(await up(m, g, share(), { sendBody: JSON.stringify({ ...share(), extra: 1 }) }))).toEqual([401, '{"ok":false,"error":"auth_invalid"}']);
        expect(await out(await up(m, other, share()))).toEqual([401, '{"ok":false,"error":"auth_invalid"}']);
        expect(await out(await up(m, g, share(), { headerDeviceId: other.owner.device.deviceId }))).toEqual([401, '{"ok":false,"error":"auth_invalid"}']);
      });

      it("past requireSigner, every later refusal becomes 503 upload_frozen: replay, guard codes, an invalid document, a future stamp, no consent, a used slot; never 403 guild_frozen and never audited", async () => {
        // A replay: bytes accepted while the flag was off.
        const g = await seedGuild(hub);
        const m = await sharer(g);
        const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
        hub.uploadFreeze = "off";
        expect((await hub.call(req.clone())).status).toBe(200);
        hub.uploadFreeze = flag;
        expect(await out(await hub.call(req.clone()))).toEqual([503, FROZEN]);
        // A used slot (the accepted upload took it).
        hub.now += MIN;
        expect(await out(await up(m, g))).toEqual([503, FROZEN]);
        // A per-guild frozen guild: 503, not 403 guild_frozen, and no frozen_write_refused audit.
        const fz = await seedGuild(hub, "frozen");
        const fm = await sharer(fz);
        const fBefore = await snapshot();
        expect(await out(await up(fm, fz))).toEqual([503, FROZEN]);
        expect(await snapshot()).toEqual(fBefore);
        expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", fz.guildId)).toBe(0);
        // A closed guild, a pending and a suspended member.
        const cl = await seedGuild(hub, "closed");
        expect(await out(await up(await sharer(cl), cl))).toEqual([503, FROZEN]);
        const g2 = await seedGuild(hub);
        expect(await out(await up(await addMember(hub, g2.guildId, "member", "pending"), g2))).toEqual([503, FROZEN]);
        expect(await out(await up(await addMember(hub, g2.guildId, "member", "suspended"), g2))).toEqual([503, FROZEN]);
        // An invalid document, a future stamp, no consent.
        const g3 = await seedGuild(hub);
        const m3 = await sharer(g3);
        const before = await snapshot();
        expect(await out(await up(m3, g3, { ...share(), extra: 1 }))).toEqual([503, FROZEN]);
        const future = share();
        future.generated_at = stampAt(hub.now + 24 * 60 * MIN);
        expect(await out(await up(m3, g3, future))).toEqual([503, FROZEN]);
        expect(await out(await up(await addMember(hub, g3.guildId), g3))).toEqual([503, FROZEN]);
        const after = await snapshot();
        // Only the seeded member row (and its device) were added, by addMember: nothing from the requests.
        expect({ ...after, "members.member": before["members.member"], "members.device": before["members.device"] }).toEqual(before);
      });
    });
  }
});

describe("every other route keeps working while the flag is on", () => {
  it("GET /v1/me, GET /v1/guild/addons, POST /v1/heartbeat, POST /v1/consent/grant, POST /v1/me/forget and POST /v1/admin/members/remove: their usual success, never upload_frozen", async () => {
    const g = await seedGuild(hub);
    const officer = await sharer(g, "officer");
    const m = await sharer(g);
    const subject = await sharer(g);
    // A stored section, uploaded while the flag was off, so the reads have something to show.
    expect((await up(m, g)).status).toBe(200);
    hub.uploadFreeze = "on";
    hub.now += MIN;
    const seen: [string, number, string][] = [];
    const call = async (label: string, res: Promise<Response>) => {
      const r = await res;
      const text = await r.text();
      seen.push([label, r.status, text]);
      return JSON.parse(text) as Record<string, unknown>;
    };
    const me = await call("me", hub.signed(m.device, g.guildId, "GET", "/v1/me"));
    expect((me["sections"] as unknown[]).length).toBe(1);
    await call("addons", hub.signed(officer.device, g.guildId, "GET", "/v1/guild/addons"));
    expect(await call("heartbeat", hub.signed(officer.device, g.guildId, "POST", "/v1/heartbeat"))).toEqual({ ok: true, slot_taken: true });
    expect(await call("grant", hub.signed(officer.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 }))).toMatchObject({ ok: true, consent_group: KIND });
    expect(await call("remove", hub.signed(officer.device, g.guildId, "POST", "/v1/admin/members/remove", { member_id: subject.memberId }))).toMatchObject({ ok: true, kind: "member_remove" });
    expect(await call("forget", hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {}))).toMatchObject({ ok: true, kind: "self_forget" });
    expect(seen.map(([l, s]) => [l, s])).toEqual([["me", 200], ["addons", 200], ["heartbeat", 200], ["grant", 200], ["remove", 200], ["forget", 200]]);
    for (const [, , text] of seen) expect(text).not.toContain("upload_frozen");
    // The upload itself is still frozen.
    expect(await out(await up(officer, g))).toEqual([503, FROZEN]);
  });

  it("existing error codes are unchanged while the flag is on (heartbeat in a frozen guild is still 403 guild_frozen; a used heartbeat slot is still the no-op)", async () => {
    hub.uploadFreeze = "on";
    const fz = await seedGuild(hub, "frozen");
    const m = await sharer(fz);
    expect(await out(await hub.signed(m.device, fz.guildId, "POST", "/v1/heartbeat"))).toEqual([403, '{"ok":false,"error":"guild_frozen"}']);
    const g = await seedGuild(hub);
    const n = await sharer(g);
    expect((await hub.signed(n.device, g.guildId, "POST", "/v1/heartbeat")).status).toBe(200);
    expect(await out(await hub.signed(n.device, g.guildId, "POST", "/v1/heartbeat"))).toEqual([200, '{"ok":true,"slot_taken":false}']);
  });
});

describe("officers can't lift the hub-wide freeze", () => {
  it("a signed unfreeze (unmounted; through signedBatch) by an officer and the owner passes its guard but leaves the flag: the next upload is still 503 upload_frozen", async () => {
    const g = await seedGuild(hub);
    const officer = await sharer(g, "officer");
    await grantRow(g.guildId, g.owner.memberId);
    hub.uploadFreeze = "on";
    for (const actor of [officer, g.owner]) {
      const deps = await hub.deps();
      const signer = await requireSigner(await hub.sign(actor.device, g.guildId, "POST", "/v1/test-only", {}), deps);
      expect(await signedBatch(deps, signer, "unfreeze", { guildId: g.guildId }, []).then(() => "ok", (e: unknown) => (e instanceof HttpError ? e.code : "threw"))).toBe("ok");
      expect([hub.uploadFreeze, (await hub.deps()).uploadFreeze]).toEqual(["on", "on"]);
      hub.now += MIN;
      expect(await out(await up(actor, g))).toEqual([503, FROZEN]);
    }
    // There is no route for it either.
    expect((await hub.signed(officer.device, g.guildId, "POST", "/v1/admin/unfreeze", {})).status).toBe(404);
    expect((await hub.signed(officer.device, g.guildId, "POST", "/v1/unfreeze", {})).status).toBe(404);
  });

  it("an upload body or header naming the flag changes nothing", async () => {
    const g = await seedGuild(hub);
    const m = await sharer(g);
    hub.uploadFreeze = "on";
    expect(await out(await up(m, g, { ...share(), HUB_UPLOAD_FREEZE: "off", upload_freeze: false }))).toEqual([503, FROZEN]);
    const req = await hub.sign(m.device, g.guildId, "POST", UPLOAD, share());
    req.headers.set("HUB_UPLOAD_FREEZE", "off");
    expect(await out(await hub.call(req))).toEqual([503, FROZEN]);
    expect(hub.uploadFreeze).toBe("on");
  });
});
