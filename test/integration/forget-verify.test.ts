// H-07a: the forget verifier (src/forget/verify.ts; MODULE rule 12). Read-only: every statement it runs is a guild-
// scoped SELECT, and it never runs .run or .batch. verifyGroupOff finds a group still on (consent active or a section
// left, expired or uncovered ones included) and, given the footprint from before, any other change to the member.
// verifyMemberForgotten walks FORGET_MANIFEST: a live member fails (member, device, consent, contact, section,
// audit, invite and every Discord / linked-role column are named); the same member wiped per the manifest (test-only
// SQL here; H-07b's forget is the real path) passes, with a hashed member tombstone left as the one allowed residue,
// and the guild's other members untouched. Findings never carry an id or a value. All data is synthetic.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { D1Database } from "../../src/db/d1.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { memberFootprint, verifyGroupOff, verifyMemberForgotten } from "../../src/forget/verify.ts";
import { bytes, newId } from "../helpers-d1.ts";
import { addMember, createInvite, MIN, openHub, seedGuild, T0, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";
import { linkDiscord } from "../helpers-isolation.ts";

const KIND = "addons.inventory";
const OTHER = "synth.other";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

/** A D1 that records every statement the verifier prepares and refuses anything but .all (no .run, no .batch). */
function readOnly(real: D1Database): { db: D1Database; sqls: string[] } {
  const sqls: string[] = [];
  const db: D1Database = {
    prepare: (sql) => {
      sqls.push(sql);
      const inner = real.prepare(sql);
      return {
        bind: (...v) => {
          const b = inner.bind(...v);
          return { bind: () => { throw new Error("rebind"); }, run: () => Promise.reject(new Error("verifier ran .run")), all: () => b.all() } as never;
        },
        run: () => Promise.reject(new Error("verifier ran .run")),
        all: () => Promise.reject(new Error("unbound")),
      };
    },
    batch: () => Promise.reject(new Error("verifier ran .batch")),
  };
  return { db, sqls };
}

const section = (g: string, m: string, kind: string, group: string, expiresAt: number, version = 1) =>
  hub.raw("INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, '{}')", g, m, kind, version, group, T0, T0, T0, expiresAt, bytes(32));
const grantRow = (g: string, m: string, group: string) => hub.tenant.query({ guildId: g, memberId: m }, "consentGrant", { consent_group: group, audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 });

/** A member holding a row in every member table a live member can hold (and every Discord column). */
async function fullMember(g: Seeded): Promise<TestMember> {
  const m = await addMember(hub, g.guildId, "officer");
  const ctx = { guildId: g.guildId, memberId: m.memberId };
  for (const group of [KIND, OTHER]) await grantRow(g.guildId, m.memberId, group);
  await section(g.guildId, m.memberId, KIND, KIND, T0 + RETENTION_MS);
  await section(g.guildId, m.memberId, OTHER, OTHER, T0 + RETENTION_MS);
  await hub.tenant.query(ctx, "contactOptIn", { kind: "linked_role", opted_in_at: T0 });
  await linkDiscord(hub, g.guildId, m.memberId);
  await hub.tenant.query(ctx, "pairingPut", { code_hash: bytes(32), expires_at: hub.now + 5 * MIN });
  await hub.tenant.query({ guildId: g.guildId }, "auditInsert", { at: T0, actor_member_id: m.memberId, action: "consent_grant", subject_member_id: m.memberId });
  await hub.tenant.query({ guildId: g.guildId }, "auditInsert", { at: T0, actor_member_id: g.owner.memberId, action: "member_role", subject_member_id: m.memberId });
  // An invite the member created (as an officer, through the route: a guard row too) and one they redeemed.
  hub.now += MIN;
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/admin/invites", {})).status).toBe(201);
  const redeemed = await createInvite(hub, g);
  await hub.tenant.query({ guildId: g.guildId }, "inviteRedeem", { redeemed_by: m.memberId, invite_id: redeemed.inviteId });
  return m;
}

/** Test-only: delete every row the manifest says forget deletes, for one member (children before parents). */
async function wipeByManifest(g: string, m: string): Promise<void> {
  const keys = Object.entries(FORGET_MANIFEST).filter(([, e]) => e.action === "delete_rows").flatMap(([t, e]) => e.memberKeys.map((k) => [t, k] as const));
  const order = [...keys.filter(([t]) => t !== "member"), ...keys.filter(([t]) => t === "member")];
  for (const [t, k] of order) await hub.raw(`DELETE FROM ${t} WHERE guild_id = ? AND ${k} = ?`, g, m);
}

describe("verifyGroupOff", () => {
  it("fails while the group is on, passes once it is off; with the footprint from before, any other change of the member is a finding", async () => {
    const g = await seedGuild(hub);
    const m = await fullMember(g);
    const target = { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND };
    const before = await memberFootprint(hub.d1.members, target);
    expect(before.memberRows).toBe(1);
    expect(before.discord).toEqual({ discord_id_enc: 1, discord_id_hmac: 1, role_connection_enc: 1, discord_login_hmac: 1 });
    expect(await verifyGroupOff(hub.d1.members, target, before)).toEqual({ ok: false, findings: ["consent: the group's consent is still active", "section: 1 row(s) of the group remain"] });
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });
    expect(await verifyGroupOff(hub.d1.members, target, before)).toEqual({ ok: true, findings: [] });
    // Something else of the member changes: each is named.
    await hub.raw("UPDATE member SET role_connection_enc = NULL WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND member_id = ?", hub.now, g.guildId, m.memberId);
    await hub.raw("DELETE FROM section WHERE guild_id = ? AND member_id = ? AND consent_group = ?", g.guildId, m.memberId, OTHER);
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "contactStop", { kind: "linked_role", stopped_at: hub.now });
    expect((await verifyGroupOff(hub.d1.members, target, before)).findings).toEqual(["device: the member's devices changed", "contact_consent: the member's contact opt-ins changed", "member.role_connection_enc: changed", "section: another group's sections changed"]);
  });

  it("finds a section of the group left behind even when the read path would hide it (expired, or at versions no consent covers)", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await grantRow(g.guildId, m.memberId, KIND);
    await hub.tenant.query({ guildId: g.guildId, memberId: m.memberId }, "consentRevoke", { consent_group: KIND, revoked_at: hub.now });
    const target = { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND };
    expect((await verifyGroupOff(hub.d1.members, target)).ok).toBe(true);
    // Rows only a direct insert can make after a revoke: the trigger has already run.
    await section(g.guildId, m.memberId, KIND, KIND, T0 + 1);
    await section(g.guildId, m.memberId, "synth.uncovered", KIND, T0 + RETENTION_MS, 2);
    expect(await verifyGroupOff(hub.d1.members, target)).toEqual({ ok: false, findings: ["section: 2 row(s) of the group remain"] });
  });

  it("a group-off must keep the member: a deleted member row is a finding", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const target = { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND };
    expect((await verifyGroupOff(hub.d1.members, target)).ok).toBe(true);
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
    expect((await verifyGroupOff(hub.d1.members, target)).findings).toEqual(["member: the member row is gone (a group-off must keep it)"]);
  });
});

describe("verifyMemberForgotten", () => {
  it("a live member fails, every table that holds them named; wiped per the manifest, they pass with a hashed tombstone as the only residue; the guild's other members are untouched", async () => {
    const g = await seedGuild(hub);
    const m = await fullMember(g);
    const neighbour = await fullMember(g);
    const target = { guildId: g.guildId, memberId: m.memberId };
    const live = await verifyMemberForgotten(hub.d1.members, target);
    expect(live.ok).toBe(false);
    expect(live.findings).toEqual([
      "member.member_id: 1 row(s) still hold the member",
      "member.discord_id_enc: 1 Discord value(s) of the member remain",
      "member.discord_id_hmac: 1 Discord value(s) of the member remain",
      "member.role_connection_enc: 1 Discord value(s) of the member remain",
      "member.discord_login_hmac: 1 Discord value(s) of the member remain",
      "device.member_id: 1 row(s) still hold the member",
      "invite.created_by: 1 row(s) still hold the member",
      "invite.redeemed_by: 1 row(s) still hold the member",
      "consent.member_id: 2 row(s) still hold the member",
      "contact_consent.member_id: 1 row(s) still hold the member",
      "section.member_id: 2 row(s) still hold the member",
      "request_nonce.member_id: 1 row(s) still hold the member",
      "pairing.member_id: 1 row(s) still hold the member",
      "audit.actor_member_id: 2 row(s) still hold the member", // consent_grant, and the route's invite_create
      "audit.subject_member_id: 2 row(s) still hold the member",
    ]);
    for (const f of live.findings) for (const v of [g.guildId, m.memberId, m.device.deviceId]) expect(f).not.toContain(v);
    await wipeByManifest(g.guildId, m.memberId);
    // The one allowed residue: a member tombstone, a keyed hash with its expiry (H-07b states the lifetime).
    await hub.tenant.query({ guildId: g.guildId }, "tombstonePut", { kind: "member", key_hash: bytes(32), created_at: hub.now, expires_at: hub.now + RETENTION_MS });
    expect(await verifyMemberForgotten(hub.d1.members, target)).toEqual({ ok: true, findings: [] });
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: neighbour.memberId })).findings).toHaveLength(15);
    // Another guild's view of the same member id: nothing (the verifier is guild-scoped).
    expect((await verifyMemberForgotten(hub.d1.members, { guildId: newId(), memberId: neighbour.memberId })).ok).toBe(true);
  });

  it("walks every delete_rows table and member key of the manifest, and no other table", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const rec = readOnly(hub.d1.members);
    await verifyMemberForgotten(rec.db, { guildId: g.guildId, memberId: m.memberId });
    const walked = new Set(rec.sqls.map((s) => /^SELECT count\(\*\) AS n FROM ([a-z_]+) WHERE guild_id = \? AND ([a-z_]+) = \?$/.exec(s)).filter((x) => x !== null).map((x) => `${x[1] ?? ""}.${x[2] ?? ""}`));
    const want = Object.entries(FORGET_MANIFEST).filter(([, e]) => e.action === "delete_rows").flatMap(([t, e]) => e.memberKeys.map((k) => `${t}.${k}`));
    expect([...walked].sort()).toEqual(want.sort());
    expect(want).toEqual(expect.arrayContaining(["audit.actor_member_id", "audit.subject_member_id", "consent.member_id", "member.member_id"]));
  });

  it("fails closed on a manifest table it cannot verify", async () => {
    const g = await seedGuild(hub);
    const bad = { ...FORGET_MANIFEST, extra: { action: "purge" as never, memberKeys: [], discordColumns: [], note: "" } };
    await expect(verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: newId() }, bad)).rejects.toThrow(/cannot be verified/);
    const badIdent = { member: { action: "delete_rows" as const, memberKeys: ["member_id; DROP"], discordColumns: [], note: "" } };
    await expect(verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: newId() }, badIdent)).rejects.toThrow(TypeError);
  });
});

describe("the verifier is read-only and guild-scoped", () => {
  it("every statement is a SELECT with WHERE guild_id = ? AND …; no .run, no .batch", async () => {
    const g = await seedGuild(hub);
    const m = await fullMember(g);
    const rec = readOnly(hub.d1.members);
    await memberFootprint(rec.db, { guildId: g.guildId, memberId: m.memberId });
    await verifyGroupOff(rec.db, { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND });
    await verifyMemberForgotten(rec.db, { guildId: g.guildId, memberId: m.memberId });
    expect(rec.sqls.length).toBeGreaterThan(20);
    for (const s of rec.sqls) {
      expect(s).toMatch(/^SELECT /);
      expect(s).toContain(" WHERE guild_id = ? AND ");
      expect(s).not.toMatch(/\b(INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|PRAGMA)\b/);
    }
  });

  it("refuses a malformed target before reading anything", async () => {
    const rec = readOnly(hub.d1.members);
    for (const t of [{ guildId: "x", memberId: newId() }, { guildId: newId(), memberId: "1".repeat(18) }]) {
      await expect(verifyMemberForgotten(rec.db, t)).rejects.toThrow(TypeError);
      await expect(memberFootprint(rec.db, t)).rejects.toThrow(TypeError);
    }
    await expect(verifyGroupOff(rec.db, { guildId: newId(), memberId: newId(), consentGroup: "{}" })).rejects.toThrow(TypeError);
    expect(rec.sqls).toEqual([]);
  });
});
