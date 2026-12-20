// hub-v-claim-data: the character_claim data layer (member migration 0011; src/db/queries.ts characterClaimPut, List and
// Forget; the forget manifest and memberForgetCalls). Nothing a request reaches calls these statements yet. Pinned here:
// the table's shape and refusals, the key alphabet against the one reader (src/verify/names.ts), the three statements
// and their scope across two guilds, forget and restore-replay end to end, the tick literals and that no clock or cron
// touches a claim. Every key is an invented two-part word; ids are random.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { importHubKeys } from "../../src/crypto/at-rest.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { Tenant, TenantError } from "../../src/db/tenant.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { MEMBER_FORGET_STATEMENTS, memberForgetCalls } from "../../src/forget/member.ts";
import { PURGE_STATEMENTS, purgeGuild, SCHEDULED_STATEMENT_BUDGET, scheduledTick } from "../../src/forget/purge.ts";
import { APPLY_RESERVE, FULL_APPLY_STATEMENTS, ORPHAN_GRACE_MS, replayAll, VERIFY_MEMBER_STATEMENTS, type ReplayDeps } from "../../src/forget/replay.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { canonicalKey, KEY_PATTERN } from "../../src/verify/names.ts";
import { bytes, newId, schemaOf, sqlError } from "../helpers-d1.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, type Hub } from "../helpers-hub.ts";
import { restoreMembers, snapshotMembers } from "../helpers-snapshot.ts";
import { ROOT, tempDir } from "../helpers.ts";

const MAX_T = 253_402_300_799_999;
const DAY = 24 * 60 * MIN;
let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
  hub.now = T0;
});
afterAll(() => hub.dispose());

const COLS = "guild_id, member_id, char_key, state, claimed_at, verified_at, decided_at";
type Val = string | number | null;
const ins = (g: string, m: string, key: string, state: string, claimed: Val = T0, verified: Val = null, decided: Val = null) =>
  sqlError(hub.d1.members, `INSERT INTO character_claim (${COLS}) VALUES (?, ?, ?, ?, ?, ?, ?)`, g, m, key, state, claimed, verified, decided);
const claimsOf = (g: string, m: string) => hub.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ? AND member_id = ?", g, m);
const put = (g: string, m: string, key: string, state = "claimed") => hub.tenant.query({ guildId: g, memberId: m }, "characterClaimPut", { char_key: key, state, claimed_at: T0 });
const list = async (g: string, m: string) => (await hub.tenant.query({ guildId: g, memberId: m }, "characterClaimList", {})).rows.sort((a, b) => String(a["char_key"]).localeCompare(String(b["char_key"])));
/** A guild with two members (besides its owner). */
const guildOfTwo = async () => {
  const g = await seedGuild(hub);
  return { g: g.guildId, a: (await addMember(hub, g.guildId)).memberId, b: (await addMember(hub, g.guildId)).memberId };
};

describe("character_claim: the table", () => {
  it("has exactly the seven columns (no expiry, no raw data), STRICT, its primary key and one partial unique holder index; no trigger on it (0012's audit guard only reads it)", async () => {
    const schema = await schemaOf(hub.d1.members);
    const t = schema.tables.find((x) => x.name === "character_claim");
    expect(t?.columns.map((c) => c.name)).toEqual(COLS.split(", "));
    expect(t?.columns.filter((c) => /expir|region|realm|name|tag|token|raw/i.test(c.name))).toEqual([]);
    expect(t?.strict).toBe(true);
    expect(t?.indexes.map((i) => [i.origin, i.unique, i.partial, i.columns.join(",")]).sort()).toEqual([["c", true, true, "guild_id,char_key"], ["pk", true, false, "guild_id,member_id,char_key"]]);
    const ix = (await hub.d1.members.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'character_claim' AND sql IS NOT NULL").all<{ sql: string }>()).results;
    expect(ix.map((r) => r.sql.replace(/\s+/g, " "))).toEqual([expect.stringMatching(/ON character_claim \(guild_id, char_key\) WHERE state IN \('verified', 'approved'\)$/)]);
    expect(schema.triggers.filter((x) => x.table === "character_claim" || x.sql.includes("character_claim")).map((x) => [x.name, x.table])).toEqual([["audit_character_decide_guard_v1", "audit"]]);
  });

  it("refuses bad states, dates, times, keys, duplicates and unknown members; cascades with the member", async () => {
    const { g, a } = await guildOfTwo();
    const CHECK = /CHECK constraint failed/;
    for (const [state, claimed, verified, decided] of [["pending", T0, null, null], ["verified", T0, null, null], ["claimed", T0, T0, null], ["approved", T0, null, null], ["rejected", T0, null, null], ["claimed", T0, null, T0], ["contested", T0, null, T0], ["verified", T0, T0, T0], ["verified", T0, T0 - 1, null], ["approved", T0, null, T0 - 1], ["claimed", -1, null, null], ["claimed", MAX_T + 1, null, null], ["verified", T0, MAX_T + 1, null]] as const) {
      expect([state, claimed, verified, decided, await ins(g, a, "kelvan-doru", state, claimed, verified, decided)]).toEqual([state, claimed, verified, decided, expect.stringMatching(CHECK)]);
    }
    for (const key of ["Kelvan-doru", "kelvan-d0ru", "kelvan doru", "kelvan/doru", "kelvan\\doru", "kelvandoru", "kel-van-doru", "k-doru", "kelvan-d", `${"a".repeat(25)}-doru`, "ab-c", `${"a".repeat(25)}-${"b".repeat(24)}`, "kelvan-doru ", "kelvan—doru"]) {
      expect([key, await ins(g, a, key, "claimed")]).toEqual([key, expect.stringMatching(CHECK)]);
    }
    for (const key of ["ab-cd", `${"a".repeat(24)}-${"b".repeat(24)}`, `${"é".repeat(24)}-${"ö".repeat(24)}`, "ÿsel-ɏorn"]) expect([key, await ins(g, a, key, "claimed")]).toEqual([key, null]);
    expect(await ins(g, a, "mirel-tosk", "claimed", 0)).toBeNull();
    expect(await ins(g, a, "ōrin-vael", "approved", T0, null, MAX_T)).toBeNull();
    expect(await ins(g, a, "mirel-tosk", "contested")).toMatch(/UNIQUE constraint failed/);
    expect(await ins(g, newId(), "mirel-tosk", "claimed")).toMatch(/FOREIGN KEY constraint failed/);
    expect(await ins(newId(), a, "mirel-tosk", "claimed")).toMatch(/FOREIGN KEY constraint failed/);
    expect(await claimsOf(g, a)).toBe(6);
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g, a);
    expect(await claimsOf(g, a)).toBe(0);
  });

  it("refuses a NUL byte at the first, middle or last position of every gated TEXT column (length() and GLOB stop at a NUL)", async () => {
    const { g, a } = await guildOfTwo();
    const nul = (s: string) => [`\0${s.slice(1)}`, `${s.slice(0, 16)}\0${s.slice(17)}`, `${s.slice(0, -1)}\0`, `${s}\0`];
    const cases: [string, string, string][] = [
      ...nul(g).map((x): [string, string, string] => [x, a, "kelvan-doru"]),
      ...nul(a).map((x): [string, string, string] => [g, x, "kelvan-doru"]),
      ...["\0kelvan-doru", "kelv\0an-doru", "kelvan-doru\0", "kelvan-d\0", "ab-cd\0/"].map((k): [string, string, string] => [g, a, k]),
    ];
    for (const [gg, m, k] of cases) expect([gg, m, k, await ins(gg, m, k, "claimed")]).toEqual([gg, m, k, expect.stringMatching(/CHECK constraint failed/)]);
    expect(await ins(g, a, "kelvan-doru", "claimed\0")).toMatch(/CHECK constraint failed/);
    expect(await claimsOf(g, a)).toBe(0);
  });

  it("one verified or approved holder per key per guild; any number of claimed or contested rivals; another guild may hold the key", async () => {
    const one = await guildOfTwo();
    const two = await guildOfTwo();
    expect(await ins(one.g, one.a, "mirel-tosk", "claimed")).toBeNull();
    expect(await ins(one.g, one.b, "mirel-tosk", "contested")).toBeNull();
    expect(await ins(one.g, one.a, "kelvan-doru", "verified", T0, T0 + 1)).toBeNull();
    expect(await ins(one.g, one.b, "kelvan-doru", "verified", T0, T0 + 1)).toMatch(/UNIQUE constraint failed: character_claim.guild_id, character_claim.char_key/);
    expect(await ins(one.g, one.b, "kelvan-doru", "approved", T0, null, T0 + 1)).toMatch(/UNIQUE constraint failed/);
    expect(await ins(one.g, one.b, "kelvan-doru", "rejected", T0, null, T0 + 1)).toBeNull();
    expect(await ins(two.g, two.a, "kelvan-doru", "verified", T0, T0 + 1)).toBeNull();
    expect(await ins(two.g, two.b, "mirel-tosk", "approved", T0, null, T0 + 1)).toBeNull();
    expect(await ins(two.g, two.a, "mirel-tosk", "verified", T0, T0 + 1)).toMatch(/UNIQUE constraint failed/);
  });
});

describe("character_claim: the key alphabet agrees with the reader (src/verify/names.ts)", () => {
  it("sweep U+0000..U+024F as `${c}${c}-aa`: the table accepts exactly KEY_PATTERN's range, so every key canonicalKey accepts", async () => {
    const { g, a } = await guildOfTwo();
    const keys = Array.from({ length: 0x250 }, (_, i) => String.fromCodePoint(i).repeat(2) + "-aa");
    await hub.d1.members.batch(keys.map((k) => hub.d1.members.prepare(`INSERT OR IGNORE INTO character_claim (${COLS}) VALUES (?, ?, ?, 'claimed', ?, NULL, NULL)`).bind(g, a, k, T0)));
    const stored = new Set((await hub.d1.members.prepare("SELECT char_key FROM character_claim WHERE guild_id = ? AND member_id = ?").bind(g, a).all<{ char_key: string }>()).results.map((r) => r.char_key));
    const pattern = new RegExp(KEY_PATTERN, "u");
    expect(keys.filter((k) => stored.has(k) !== pattern.test(k)).map((k) => k.codePointAt(0)?.toString(16))).toEqual([]);
    const canonical = keys.map(canonicalKey).filter((k): k is string => k !== null);
    expect(canonical.length).toBeGreaterThan(300);
    expect(canonical.filter((k) => !stored.has(k))).toEqual([]);
    expect(stored.has("ĀĀ-aa") && canonicalKey("ĀĀ-aa") !== "ĀĀ-aa").toBe(true); // the SQL is the superset; the tenant layer is the gate
  });

  it("the tenant layer binds canonical keys only, refusing the rest with bad_value before any SQL runs", async () => {
    const { g, a } = await guildOfTwo();
    for (const key of ["séra-voln", "teñar-ulm", "cœlin-brask", "ānor-kest"]) expect([key, (await put(g, a, key)).changes]).toEqual([key, 1]);
    const rec = recordingD1(hub.d1.members);
    const t = new Tenant(rec.db, { now: () => hub.now });
    for (const key of ["Kelvan-doru", "séra-voln", "ḁnor-kest", "ɐra-voln", "ｋelvan-doru", "kelvan-d0ru", "Ānor-kest", "kelvan_doru", 42, null]) {
      const err = await t.query({ guildId: g, memberId: a }, "characterClaimPut", { char_key: key as string, state: "claimed", claimed_at: T0 }).then(() => null, (e: unknown) => e);
      expect([key, err instanceof TenantError ? err.code : err]).toEqual([key, "bad_value"]);
    }
    expect(rec.log).toEqual([]);
  });
});

describe("character_claim: the three statements", () => {
  it("are exactly put (insert or ignore), list and forget, member-scoped", () => {
    const names = Object.keys(QUERIES).filter((n) => /characterclaim/i.test(n) || QUERIES[n as keyof typeof QUERIES].sql.includes("character_claim"));
    expect(names.sort()).toEqual(["characterClaimDecide", "characterClaimDrop", "characterClaimForget", "characterClaimGuild", "characterClaimKey", "characterClaimList", "characterClaimPut", "characterClaimVerify", "characterClaimVerifyRejected"]);
    for (const n of names) expect([n, QUERIES[n as keyof typeof QUERIES].scope]).toEqual([n, n === "characterClaimGuild" || n === "characterClaimKey" ? "guild" : "member"]);
  });

  it("put writes once and never overwrites (a verified row stays verified); a verified put without its date is refused; list shows the member's own rows, four columns", async () => {
    const { g, a, b } = await guildOfTwo();
    expect((await put(g, a, "kelvan-doru")).changes).toBe(1);
    expect((await put(g, a, "kelvan-doru")).changes).toBe(0);
    expect(await ins(g, a, "ōrin-vael", "verified", T0, T0 + 5)).toBeNull();
    expect((await put(g, a, "ōrin-vael")).changes).toBe(0);
    await expect(put(g, a, "mirel-tosk", "verified")).rejects.toThrow(/CHECK constraint failed/);
    expect((await put(g, b, "kelvan-doru", "contested")).changes).toBe(1);
    expect(await list(g, a)).toEqual([{ char_key: "kelvan-doru", state: "claimed", claimed_at: T0, verified_at: null }, { char_key: "ōrin-vael", state: "verified", claimed_at: T0, verified_at: T0 + 5 }]);
    expect(await list(g, b)).toEqual([{ char_key: "kelvan-doru", state: "contested", claimed_at: T0, verified_at: null }]);
  });

  it("two guilds, two members each: every statement touches only its context's member in its context's guild", async () => {
    const one = await guildOfTwo();
    const two = await guildOfTwo();
    for (const [g, m] of [[one.g, one.a], [one.g, one.b], [two.g, two.a], [two.g, two.b]] as const) for (const k of ["kelvan-doru", "mirel-tosk"]) await put(g, m, k);
    expect((await list(one.g, one.a)).map((r) => r["char_key"])).toEqual(["kelvan-doru", "mirel-tosk"]);
    // Another guild's member named in this guild's context: nothing to list, nothing to forget, no row to write.
    expect(await list(two.g, one.a)).toEqual([]);
    expect((await hub.tenant.query({ guildId: two.g, memberId: one.a }, "characterClaimForget", {})).changes).toBe(0);
    await expect(put(two.g, one.a, "ōrin-vael")).rejects.toThrow(/FOREIGN KEY constraint failed/);
    expect((await hub.tenant.query({ guildId: one.g, memberId: one.b }, "characterClaimForget", {})).changes).toBe(2);
    expect((await hub.tenant.query({ guildId: one.g, memberId: one.b }, "characterClaimForget", {})).changes).toBe(0);
    expect([await claimsOf(one.g, one.a), await claimsOf(one.g, one.b), await claimsOf(two.g, two.a), await claimsOf(two.g, two.b)]).toEqual([2, 0, 2, 2]);
  });
});

describe("character_claim: forget, verify and restore-replay", () => {
  it("wiring: a delete_rows manifest entry, its statement, the call right after contactForget with the member row last", () => {
    expect(FORGET_MANIFEST.character_claim).toMatchObject({ action: "delete_rows", memberKeys: ["member_id"], discordColumns: [] });
    expect(MEMBER_FORGET_STATEMENTS.character_claim).toEqual({ member_id: "characterClaimForget" });
    const names = memberForgetCalls(newId(), T0, bytes(32)).map(([n]) => n);
    expect(names.indexOf("characterClaimForget")).toBe(names.indexOf("contactForget") + 1);
    expect(names.slice(-3)).toEqual(["memberForget", "tombstonePut", "auditInsert"]);
  });

  it("a self-forget deletes the member's claims (a verified one too), the verifier is clean; a restore brings them back and replay forgets them again", async () => {
    const h = await openHub();
    try {
      h.now = T0;
      const g = await seedGuild(h);
      const [m, other] = [await addMember(h, g.guildId), await addMember(h, g.guildId)];
      const target = { guildId: g.guildId, memberId: m.memberId };
      for (const [who, key] of [[m, "kelvan-doru"], [m, "mirel-tosk"], [other, "mirel-tosk"]] as const) await h.tenant.query({ guildId: g.guildId, memberId: who.memberId }, "characterClaimPut", { char_key: key, state: "claimed", claimed_at: T0 });
      await h.raw(`INSERT INTO character_claim (${COLS}) VALUES (?, ?, 'ōrin-vael', 'verified', ?, ?, NULL)`, g.guildId, m.memberId, T0, T0 + 1);
      const mine = () => h.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
      const theirs = () => h.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ? AND member_id = ?", g.guildId, other.memberId);
      expect([await mine(), await theirs()]).toEqual([3, 1]);
      const file = join(tempDir(), "members.json");
      await snapshotMembers(h.d1.members, file);
      h.now = T0 + 5 * MIN;
      expect((await h.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
      expect(await verifyMemberForgotten(h.d1.members, target)).toEqual({ ok: true, findings: [] });
      expect([await mine(), await theirs()]).toEqual([0, 1]);
      await restoreMembers(h.d1.members, file);
      expect((await verifyMemberForgotten(h.d1.members, target)).findings).toContain("character_claim.member_id: 3 row(s) still hold the member");
      h.now = T0 + 6 * MIN;
      const deps: ReplayDeps = { tenant: h.tenant, forgetLog: h.d1.forgetLog, keys: await importHubKeys(h.secrets), members: h.d1.members };
      expect((await replayAll(deps, h.now, { graceMs: ORPHAN_GRACE_MS })).fullApplied).toBe(1);
      expect(await verifyMemberForgotten(h.d1.members, target)).toEqual({ ok: true, findings: [] });
      expect([await mine(), await theirs()]).toEqual([0, 1]);
    } finally {
      await h.dispose();
    }
  });
});

describe("character_claim: no clock, no cron, tick budget 47", () => {
  it("pins the tick literals: budget 47, a full apply 16, its verification 18, the reserve 35, the purge 8", () => {
    expect([SCHEDULED_STATEMENT_BUDGET, FULL_APPLY_STATEMENTS, VERIFY_MEMBER_STATEMENTS, APPLY_RESERVE, PURGE_STATEMENTS]).toEqual([47, 16, 18, 35, 8]);
  });

  it("a verified and a claimed row survive a clock jump of more than a year, a purge and a scheduled tick; purge and replay never name the table", async () => {
    const { g, a } = await guildOfTwo();
    expect(await ins(g, a, "kelvan-doru", "verified", T0, T0 + 1)).toBeNull();
    expect((await put(g, a, "mirel-tosk")).changes).toBe(1);
    const later = T0 + 400 * DAY;
    await purgeGuild(hub.tenant, g, later);
    await scheduledTick({ tenant: hub.tenant.withClock({ now: () => later }), forgetLog: hub.d1.forgetLog, keys: await importHubKeys(hub.secrets), members: hub.d1.members }, later);
    expect(await list(g, a)).toEqual([{ char_key: "kelvan-doru", state: "verified", claimed_at: T0, verified_at: T0 + 1 }, { char_key: "mirel-tosk", state: "claimed", claimed_at: T0, verified_at: null }]);
    for (const f of ["src/forget/purge.ts", "src/forget/replay.ts"]) expect([f, /character_?claim/i.test(readFileSync(join(ROOT, f), "utf8"))]).toEqual([f, false]);
  });

  it("nothing in the Worker names the table or its statements but the allowlist, their declaration and the forget wiring", () => {
    const files = readdirSync(join(ROOT, "src"), { recursive: true }).map(String).filter((f) => f.endsWith(".ts"));
    const naming = files.filter((f) => /characterClaim|character_claim/.test(readFileSync(join(ROOT, "src", f), "utf8")));
    expect(naming.map((f) => f.replaceAll("\\", "/")).sort()).toEqual(["auth/device-key.ts", "db/columns.ts", "db/queries.ts", "forget/manifest.ts", "forget/member.ts", "routes/characters.ts", "routes/verify-bnet.ts"]);
  });
});
