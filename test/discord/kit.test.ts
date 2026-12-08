// H-12: /kit, end to end through the router on a local hub (synthetic only: throwaway keys and key pair, fakeSnowflake
// ids, random hub ids, markers made here). Contract: docs/discord-kit.md. /kit resolves the caller only through the
// keyed discord-login hash and memberFindByLogin inside the one bound hub guild, then guildGet and sectionListMember,
// and answers an ephemeral, catalog-only status of the caller's own live, covered sections, or one fixed
// not-available reply, byte-identical for every refusal. It writes nothing, logs nothing and calls nothing outbound.
//
// Every seeded member gets a unique observed_at, the one served value that tells whose section a reply came from
// (entries, where the markers live, are never served by /kit at all).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { NOT_AVAILABLE } from "../../discord/kit/kit.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { sha256, utf8Bytes } from "../../src/crypto/encoding.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";
import { kitHarness, kitInteraction, linkLogin, snapshot, type KitHarness } from "../helpers-discord.ts";
import { addMember, openHub, recordingD1, seedGuild, T0, type Hub, type Role, type Status, type TestMember } from "../helpers-hub.ts";
import { byteForms, leaks, markedSection, storeMarkedSection, textForms } from "../helpers-isolation.ts";

const DAY = 24 * 60 * 60 * 1000;

interface Person {
  readonly label: string;
  readonly userId: string;
  readonly guildId: string;
  readonly member: TestMember;
  readonly login: Uint8Array;
  /** The marker in this person's section entry (never served by /kit). */
  readonly marker: string | null;
  /** This person's unique observed_at (ISO), when they hold a section. */
  readonly observed: string | null;
}

let hub: Hub;
let K: KitHarness;
let A: string;
let B: string;
let F: string;
let C: string;
/** The bound Discord guild and another one. */
const DG = fakeSnowflake();
const DG_OTHER = fakeSnowflake();
const people = new Map<string, Person>();
let offset = 0;

const P = (label: string): Person => {
  const p = people.get(label);
  if (!p) throw new Error(`test: no ${label}`);
  return p;
};

/** A member of `guildId`, linked to a fresh synthetic Discord user (or `userId`), optionally with a marked section. */
async function person(label: string, guildId: string, opts: { role?: Role; status?: Status; section?: boolean; userId?: string; member?: TestMember } = {}): Promise<Person> {
  const member = opts.member ?? (await addMember(hub, guildId, opts.role ?? "member", opts.status ?? "active"));
  const userId = opts.userId ?? fakeSnowflake();
  const login = await linkLogin(hub, guildId, member.memberId, userId);
  let marker: string | null = null;
  let observed: string | null = null;
  if (opts.section !== false) {
    marker = `kit-${label.replaceAll(" ", "-")}-mark`;
    const observedMs = hub.now - 60_000 - ++offset * 1000;
    await storeMarkedSection(hub, guildId, member.memberId, marker, observedMs);
    observed = new Date(observedMs).toISOString();
  }
  const p = { label, userId, guildId, member, login, marker, observed };
  people.set(label, p);
  return p;
}

const kit = (p: Pick<Person, "userId">, guild: string | null = DG) => K.kit(p, guild);
const bindA = () => K.bind(A, DG);

interface Reply {
  readonly type: number;
  readonly data: { readonly content: string; readonly flags: number; readonly allowed_mentions: { readonly parse: readonly string[] } };
}

async function reply(res: Response): Promise<Reply> {
  expect(res.status).toBe(200);
  return (await res.json()) as Reply;
}

const NA_BODY = JSON.stringify({ type: 4, data: { content: NOT_AVAILABLE, flags: 64, allowed_mentions: { parse: [] } } });

const observedLine = (p: Person, age: string, band = "fresh") =>
  `addons.inventory: observed (source addon_files, confidence verified, observed ${String(p.observed)}, age ${age}, ${band})`;

const HEAD = "Your Kitguide sharing (only you can see this):";
const CORE = "core.confirmation";
const NOTHING_LIVE = "pending (nothing shared live: not shared, sharing turned off, or expired)";
/** The core line of a caller with no live core.confirmation (F1). */
const NO_CORE = `core: ${NOTHING_LIVE}`;
const CORE_OBSERVED_MS = T0 - 90_000;

/** Store a core.confirmation row as an accepted upload leaves it (consent first); `fields` override the stored body. */
async function storeCore(guildId: string, memberId: string, fields: Record<string, unknown> = {}, sectionVersion = 1): Promise<void> {
  const ctx = { guildId, memberId };
  await hub.tenant.query(ctx, "consentGrant", { consent_group: CORE, audience: "self", catalog_version: 1, section_version: sectionVersion, granted_at: hub.now });
  const body = JSON.stringify({ kind: CORE, section_version: sectionVersion, consent_group: CORE, observed_at: new Date(CORE_OBSERVED_MS).toISOString(), source: "saved_variables", confidence: "verified", core_revision: 7, result: "observed", ...fields });
  await hub.tenant.query(ctx, "sectionUpsert", { kind: CORE, observed_at: CORE_OBSERVED_MS, expires_at: hub.now + RETENTION_MS, content_hash: await sha256(utf8Bytes(body)), body, consent_group: CORE, catalog_version: 1, section_version: sectionVersion });
}
const coreRows = (guildId: string, memberId: string) =>
  hub.count("SELECT (SELECT count(*) FROM section WHERE guild_id = ?1 AND member_id = ?2 AND kind = 'core.confirmation') + (SELECT count(*) FROM consent WHERE guild_id = ?1 AND member_id = ?2 AND consent_group = 'core.confirmation') AS n", guildId, memberId);

let logSpies: MockInstance[] = [];

beforeAll(async () => {
  hub = await openHub();
  K = await kitHarness(hub);
  const ga = await seedGuild(hub);
  const gb = await seedGuild(hub);
  const gf = await seedGuild(hub, "frozen");
  const gc = await seedGuild(hub, "closed");
  [A, B, F, C] = [ga.guildId, gb.guildId, gf.guildId, gc.guildId];
  await person("a owner", A, { member: ga.owner });
  await person("a officer", A, { role: "officer" });
  await person("a member", A);
  await person("a pending", A, { status: "pending" });
  await person("a suspended", A, { status: "suspended" });
  await person("a never shared", A, { section: false });
  const revoked = await person("a revoked", A);
  await hub.tenant.query({ guildId: A, memberId: revoked.member.memberId }, "consentRevoke", { consent_group: "addons.inventory", revoked_at: hub.now });
  const expired = await person("a expired", A);
  await hub.raw("UPDATE section SET received_at = ?, refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ?", hub.now - RETENTION_MS, hub.now - RETENTION_MS, hub.now, A, expired.member.memberId);
  const removed = await person("a removed", A);
  await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", A, removed.member.memberId);
  const both = fakeSnowflake();
  await person("a both", A, { userId: both });
  await person("b both", B, { userId: both });
  await person("b only", B);
  await person("b owner", B, { member: gb.owner });
  await person("f member", F);
  await person("c member", C);
  people.set("never linked", { label: "never linked", userId: fakeSnowflake(), guildId: A, member: ga.owner, login: new Uint8Array(32), marker: null, observed: null });
});

afterAll(async () => {
  await hub.dispose();
});

beforeEach(() => {
  bindA();
  hub.uploadFreeze = "off";
  logSpies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((m) => vi.spyOn(console, m));
});

afterEach(() => {
  for (const s of logSpies) {
    expect(s, "/kit logs nothing").not.toHaveBeenCalled();
    s.mockRestore();
  }
});

/** Every value that must never appear in any /kit response: ids, hashes, keys, markers, entry fields. */
function forbiddenForms(): [string, string][] {
  const forms: [string, string][] = [];
  for (const p of people.values()) {
    forms.push(...textForms(`${p.label} Discord id`, p.userId), [`${p.label} member id`, p.member.memberId], [`${p.label} device id`, p.member.device.deviceId]);
    if (p.login.some((b) => b !== 0)) forms.push(...byteForms(`${p.label} login hash`, p.login));
    if (p.marker) forms.push([`${p.label} marker`, p.marker]);
  }
  for (const [l, g] of [["hub guild A", A], ["hub guild B", B], ["hub guild F", F], ["hub guild C", C], ["Discord guild", DG], ["other Discord guild", DG_OTHER]] as const) forms.push([l, g]);
  forms.push(["public key", K.app.publicKeyHex], ["public key upper", K.app.publicKeyHex.toUpperCase()]);
  for (const [k, v] of Object.entries(hub.secrets)) forms.push([`secret ${k}`, v]);
  forms.push(["entry version", "1.2.3"], ["entry key family", "family"], ["entry key managed", "managed"], ["entries", "entries"]);
  return forms;
}

async function surface(res: Response): Promise<string> {
  return `${await res.clone().text()}\n${JSON.stringify([...res.headers.entries()])}`;
}

describe("/kit: an observed reply", () => {
  it("an active member gets an ephemeral, content-only reply with the served catalog fields of their own section", async () => {
    const p = P("a member");
    const res = await kit(p);
    const r = await reply(res.clone());
    expect(Object.keys(r).sort()).toEqual(["data", "type"]);
    expect(r.type).toBe(4);
    expect(Object.keys(r.data).sort()).toEqual(["allowed_mentions", "content", "flags"]);
    expect(r.data.flags).toBe(64);
    expect(r.data.allowed_mentions).toEqual({ parse: [] });
    expect(r.data.content).toBe(`${HEAD}\n${observedLine(p, "1m")}\n${NO_CORE}`);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Content-Type")).toBe("application/json");
  });

  it("leak scan: no id, hash, key, marker or entry field in the body or headers, the interaction's own ids included", async () => {
    const p = P("a member");
    const interaction = kitInteraction(p, { guildId: DG });
    const res = await K.send(JSON.stringify(interaction));
    const s = await surface(res);
    const extra: [string, string][] = [["interaction id", String(interaction["id"])], ["application id", String(interaction["application_id"])], ["interaction token", String(interaction["token"])], ["channel id", String(interaction["channel_id"])]];
    expect(leaks(s, [...forbiddenForms(), ...extra])).toEqual([]);
  });

  it("stale bands and ages come from the served section: aging after 24 h, stale after 7 d", async () => {
    for (const [label, refreshedAgo, band] of [["a aging", 2 * DAY, "aging"], ["a stale", 8 * DAY, "stale"]] as const) {
      const member = await addMember(hub, A);
      const userId = fakeSnowflake();
      await linkLogin(hub, A, member.memberId, userId);
      const observedMs = hub.now - refreshedAgo - 60 * 60_000;
      await storeMarkedSection(hub, A, member.memberId, `kit-${label}-mark`, observedMs);
      await hub.raw("UPDATE section SET received_at = ?, refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ?", hub.now - refreshedAgo, hub.now - refreshedAgo, hub.now - refreshedAgo + RETENTION_MS, A, member.memberId);
      const r = await reply(await kit({ userId }));
      const days = Math.floor((refreshedAgo + 60 * 60_000) / DAY);
      expect(r.data.content).toContain(`observed ${new Date(observedMs).toISOString()}, age ${String(days)}d, ${band})`);
      expect(r.data.content).not.toContain(`kit-${label}-mark`);
    }
  });
});

describe("/kit: pending replies", () => {
  const PENDING = `${HEAD}\naddons.inventory: ${NOTHING_LIVE}\n${NO_CORE}`;

  it.each(["a never shared", "a revoked", "a expired"])("%s: pending with a reason, no 0 and no old data", async (label) => {
    const p = P(label);
    const res = await kit(p);
    const r = await reply(res.clone());
    expect(r.data.content).toBe(PENDING);
    expect(r.data.flags).toBe(64);
    const s = await surface(res);
    expect(s).not.toMatch(/\b0\b/);
    if (p.observed) expect(s).not.toContain(p.observed);
    expect(leaks(s, forbiddenForms())).toEqual([]);
  });

  it("a stored copy that no longer fits the catalog is pending with serveSection's unknown_reason, never a value or 0", async () => {
    const member = await addMember(hub, A);
    const userId = fakeSnowflake();
    await linkLogin(hub, A, member.memberId, userId);
    await storeMarkedSection(hub, A, member.memberId, "kit-unreadable-mark");
    await hub.raw("UPDATE section SET body = ? WHERE guild_id = ? AND member_id = ?", '{"kind":"addons.inventory"}', A, member.memberId);
    const r = await reply(await kit({ userId }));
    expect(r.data.content).toBe(`${HEAD}\naddons.inventory: pending (unknown: unreadable)\n${NO_CORE}`);
    expect(r.data.content).not.toMatch(/\b0\b|age|observed /);
  });

  it("a stored section outside the hub's catalog version is pending not_in_catalog", async () => {
    const member = await addMember(hub, A);
    const userId = fakeSnowflake();
    await linkLogin(hub, A, member.memberId, userId);
    // A live, covered section at a catalog version this hub does not serve (consent and section both at version 2).
    const ctx = { guildId: A, memberId: member.memberId };
    await hub.tenant.query(ctx, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 2, section_version: 1, granted_at: hub.now });
    const body = JSON.stringify(markedSection("kit-old-catalog-mark", new Date(hub.now - 60_000).toISOString()));
    await hub.tenant.query(ctx, "sectionStore", {
      kind: "addons.inventory", observed_at: hub.now - 60_000, observed_sub_ns: 0, expires_at: hub.now + RETENTION_MS,
      content_hash: await sha256(utf8Bytes(body)), body, consent_group: "addons.inventory", catalog_version: 2, section_version: 1,
    });
    const res = await kit({ userId });
    const s = await surface(res);
    const r = await reply(res);
    expect(r.data.content).toBe(`${HEAD}\naddons.inventory: pending (unknown: not_in_catalog)\n${NO_CORE}`);
    expect(s).not.toContain("kit-old-catalog-mark");
    expect(s).not.toContain(new Date(hub.now - 60_000).toISOString());
  });
});

describe("/kit: one not-available reply, byte-identical, nothing of any guild", () => {
  it("never linked, enrolled only in another hub guild, an unbound Discord guild, a DM, pending, suspended, removed, a closed guild and every bad binding answer the same bytes", async () => {
    const cases: [string, () => Promise<Response>][] = [
      ["never linked", () => kit(P("never linked"))],
      ["enrolled only in the other hub guild", () => kit(P("b only"))],
      ["the other hub guild's owner", () => kit(P("b owner"))],
      ["an unbound Discord guild", () => kit(P("a member"), DG_OTHER)],
      ["a DM", () => kit(P("a member"), null)],
      ["a pending member", () => kit(P("a pending"))],
      ["a suspended member", () => kit(P("a suspended"))],
      ["a removed member", () => kit(P("a removed"))],
      ["a closed guild", async () => { K.bind(C, DG); return kit(P("c member")); }],
      ["binding unset", async () => { K.bind(undefined, undefined); return kit(P("a member")); }],
      ["only the hub guild bound", async () => { K.bind(A, undefined); return kit(P("a member")); }],
      ["only the Discord guild bound", async () => { K.bind(undefined, DG); return kit(P("a member")); }],
      ["hub guild id in upper case", async () => { K.bind(A.toUpperCase(), DG); return kit(P("a member")); }],
      ["hub guild id too short", async () => { K.bind(A.slice(1), DG); return kit(P("a member")); }],
      ["Discord guild id too short", async () => { K.bind(A, DG.slice(0, 16)); return kit({ userId: P("a member").userId }, DG.slice(0, 16)); }],
      ["Discord guild id with a space", async () => { K.bind(A, ` ${DG}`); return kit(P("a member"), ` ${DG}`); }],
      ["a bound hub guild that does not exist", async () => { K.bind("0".repeat(32), DG); return kit(P("a member")); }],
      ["the binding pointing at the other hub guild, caller only in A", async () => { K.bind(B, DG); return kit(P("a member")); }],
    ];
    const snaps: { label: string; snap: Awaited<ReturnType<typeof snapshot>>; s: string }[] = [];
    for (const [label, run] of cases) {
      bindA();
      const res = await run();
      const s = await surface(res);
      snaps.push({ label, snap: await snapshot(res), s });
    }
    const first = snaps[0]?.snap;
    expect(first?.status).toBe(200);
    expect(first?.body).toBe(NA_BODY);
    for (const { label, snap, s } of snaps) {
      expect(snap, label).toEqual(first);
      expect(leaks(s, forbiddenForms()), label).toEqual([]);
    }
  });

  it.each([
    ["a numeric user id", { userId: 123456789012345680 }],
    ["a 16-digit user id", { userId: "1234567890123456" }],
    ["a user id with letters", { userId: "12345678901234567a" }],
    ["full-width digits", { userId: "１２３４５６７８９０１２３４５６７８" }],
  ])("%s in the bound guild: the not-available reply", async (_n, caller) => {
    const res = await K.send(JSON.stringify(kitInteraction(caller as { userId: string }, { guildId: DG })));
    expect(await res.text()).toBe(NA_BODY);
  });

  it.each([
    ["no member", (i: Record<string, unknown>) => { delete i["member"]; }],
    ["member is null", (i: Record<string, unknown>) => { i["member"] = null; }],
    ["member.user is a string", (i: Record<string, unknown>) => { i["member"] = { user: "x" }; }],
    ["the user only at top level in a guild", (i: Record<string, unknown>) => { i["user"] = (i["member"] as { user: unknown }).user; delete i["member"]; }],
    ["guild_id is null", (i: Record<string, unknown>) => { i["guild_id"] = null; }],
    ["guild_id is a number", (i: Record<string, unknown>) => { i["guild_id"] = Number(DG); }],
  ])("%s: the not-available reply", async (_n, mutate) => {
    const i = kitInteraction(P("a member"), { guildId: DG });
    mutate(i);
    expect(await (await K.send(JSON.stringify(i))).text()).toBe(NA_BODY);
  });

  it("a Discord user enrolled in both hub guilds sees only the bound guild's own section", async () => {
    const a = P("a both");
    const b = P("b both");
    expect(a.userId).toBe(b.userId);
    await storeCore(B, b.member.memberId);
    const r = await reply(await kit(a));
    expect(r.data.content).toBe(`${HEAD}\n${observedLine(a, "1m")}\n${NO_CORE}`);
    expect(r.data.content).not.toContain(String(b.observed));
    K.bind(B, DG);
    const rb = await reply(await kit(b));
    expect(rb.data.content).toContain(String(b.observed));
    expect(rb.data.content).not.toContain(String(a.observed));
    expect(rb.data.content.endsWith("\ncore: Core 7 observed (source saved_variables, confidence verified, observed 2027-01-15T07:58:30.000Z, age 1m, fresh)")).toBe(true);
  });

  it.each(["a owner", "a officer"])("%s sees only their own section, never another member's", async (label) => {
    const me = P(label);
    const r = await reply(await kit(me));
    expect(r.data.content).toBe(`${HEAD}\n${observedLine(me, "1m")}\n${NO_CORE}`);
    for (const other of people.values()) if (other !== me && other.observed) expect(r.data.content, other.label).not.toContain(other.observed);
  });
});

describe("/kit: freezes and forget", () => {
  it("a frozen guild still serves", async () => {
    K.bind(F, DG);
    const p = P("f member");
    const r = await reply(await kit(p));
    expect(r.data.content).toBe(`${HEAD}\n${observedLine(p, "1m")}\n${NO_CORE}`);
  });

  it("HUB_UPLOAD_FREEZE on, off and missing change nothing about /kit, and /kit changes no flag", async () => {
    const out: string[] = [];
    for (const v of ["on", "off", undefined, "garbage"]) {
      hub.uploadFreeze = v;
      out.push(await (await kit(P("a member"))).text(), await (await kit(P("never linked"))).text());
      expect(hub.uploadFreeze).toBe(v);
    }
    expect(new Set(out.filter((_, i) => i % 2 === 0)).size).toBe(1);
    expect(new Set(out.filter((_, i) => i % 2 === 1))).toEqual(new Set([NA_BODY]));
  });

  for (const how of ["self-forget", "officer removal"] as const) {
    it(`${how}: the next /kit equals the never-enrolled reply, nothing forgotten appears, the forget verifier finds nothing`, async () => {
      const p = await person(`a ${how}`, A);
      await storeCore(A, p.member.memberId);
      const before = await reply(await kit(p));
      expect(before.data.content).toContain(String(p.observed));
      expect(before.data.content).toContain("\ncore: Core 7 observed (");
      const res = how === "self-forget"
        ? await hub.signed(p.member.device, A, "POST", "/v1/me/forget", {})
        : await hub.signed(P("a owner").member.device, A, "POST", "/v1/admin/members/remove", { member_id: p.member.memberId });
      expect(res.status).toBe(200);
      const after = await snapshot(await kit(p));
      const never = await snapshot(await kit(P("never linked")));
      expect(after).toEqual(never);
      expect(after.body).toBe(NA_BODY);
      expect(after.body).not.toContain(String(p.observed));
      expect(await verifyMemberForgotten(hub.d1.members, { guildId: A, memberId: p.member.memberId })).toEqual({ ok: true, findings: [] });
      expect(await coreRows(A, p.member.memberId)).toBe(0);
    });
  }
});

describe("/kit: the core line (F1, D-022), one line after the other kinds", () => {
  const stamp = new Date(CORE_OBSERVED_MS).toISOString();
  const detail = `(source saved_variables, confidence verified, observed ${stamp}, age 1m, fresh)`;
  /** A fresh linked member of A holding only a core.confirmation row stored with `fields` (and section version `sv`). */
  async function coreOnly(fields: Record<string, unknown>, sv = 1): Promise<string> {
    const member = await addMember(hub, A);
    const userId = fakeSnowflake();
    await linkLogin(hub, A, member.memberId, userId);
    await storeCore(A, member.memberId, fields, sv);
    return (await reply(await kit({ userId }))).data.content;
  }

  it.each<[string, Record<string, unknown>, number, string]>([
    ["result observed", {}, 1, `core: Core 7 observed ${detail}`],
    ["result pending", { result: "pending" }, 1, `core: Core 7 pending ${detail}`],
    ["revision 9999, confidence likely", { core_revision: 9999, confidence: "likely" }, 1, `core: Core 9999 observed ${detail.replace("verified", "likely")}`],
    ["a stored copy at another section version", {}, 2, "core: pending (unknown: not_in_catalog)"],
    ["result missing", { result: undefined }, 1, "core: pending (unknown: unreadable)"],
    ["result not in the enum", { result: "ran" }, 1, "core: pending (unknown: unreadable)"],
    ["result in another case", { result: "OBSERVED" }, 1, "core: pending (unknown: unreadable)"],
    ["result of the wrong type", { result: true }, 1, "core: pending (unknown: unreadable)"],
    ["revision missing", { core_revision: undefined }, 1, "core: pending (unknown: unreadable)"],
    ["revision zero", { core_revision: 0 }, 1, "core: pending (unknown: unreadable)"],
    ["revision as a string", { core_revision: "7" }, 1, "core: pending (unknown: unreadable)"],
    ["revision 10000, above the catalog maximum", { core_revision: 10000 }, 1, "core: pending (unknown: unreadable)"],
    ["revision negative", { core_revision: -1 }, 1, "core: pending (unknown: unreadable)"],
    ["source not in the catalog enum", { source: "addon_files" }, 1, "core: pending (unknown: unreadable)"],
    ["confidence not in the catalog enum", { confidence: "certain" }, 1, "core: pending (unknown: unreadable)"],
    ["no observed_at", { observed_at: undefined }, 1, "core: pending (unknown: unreadable)"],
  ])("%s", async (_n, fields, sv, want) => {
    expect(await coreOnly(fields, sv)).toBe(`${HEAD}\naddons.inventory: ${NOTHING_LIVE}\n${want}`);
  });

  it("a stale observed result keeps its word and shows the stale band (Lead 6a: shown, not reinterpreted)", async () => {
    const member = await addMember(hub, A);
    const userId = fakeSnowflake();
    await linkLogin(hub, A, member.memberId, userId);
    await storeCore(A, member.memberId);
    await hub.raw("UPDATE section SET received_at = ?, refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ?", hub.now - 8 * DAY, hub.now - 8 * DAY, hub.now + DAY, A, member.memberId);
    expect((await reply(await kit({ userId }))).data.content).toContain(`\ncore: Core 7 observed (source saved_variables, confidence verified, observed ${stamp}, age 1m, stale)`);
  });

  it("with an addons.inventory section too: the addons line is unchanged and the core line comes last, exactly once", async () => {
    const p = await person("a core and addons", A);
    await storeCore(A, p.member.memberId, { result: "pending", core_revision: 2 });
    const content = (await reply(await kit(p))).data.content;
    expect(content).toBe(`${HEAD}\n${observedLine(p, "1m")}\ncore: Core 2 pending ${detail}`);
    expect(content.match(/^core:/gm)).toHaveLength(1);
    expect(content).not.toContain(CORE);
  });

  it("R2 (audience self): the owner of the row sees the core line; another member of the same guild never does", async () => {
    const owner = await addMember(hub, A);
    const other = await addMember(hub, A);
    const [ownerId, otherId] = [fakeSnowflake(), fakeSnowflake()];
    await linkLogin(hub, A, owner.memberId, ownerId);
    await linkLogin(hub, A, other.memberId, otherId);
    await storeCore(A, owner.memberId, { core_revision: 4321 });
    expect((await reply(await kit({ userId: ownerId }))).data.content).toBe(`${HEAD}\naddons.inventory: ${NOTHING_LIVE}\ncore: Core 4321 observed ${detail}`);
    const seen = (await reply(await kit({ userId: otherId }))).data.content;
    expect(seen).toBe(`${HEAD}\naddons.inventory: ${NOTHING_LIVE}\n${NO_CORE}`);
    expect(seen).not.toContain("4321");
  });

  it("additive (Lead 5a*): the trunk valid/share.json, granted and uploaded through the routes, is stored at catalog_version 1 and served observed", async () => {
    const p = await person("a trunk share", A, { section: false });
    const at = new Date(hub.now - 60_000).toISOString();
    const doc = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
    doc.generated_at = at;
    for (const s of doc.sections) s.observed_at = at;
    expect((await hub.signed(p.member.device, A, "POST", "/v1/consent/grant", { consent_group: "addons.inventory", catalog_version: 1, section_version: 1 })).status).toBe(200);
    expect((await hub.signed(p.member.device, A, "POST", "/v1/upload", doc)).status).toBe(200);
    expect(await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND member_id = ? AND catalog_version = 1", A, p.member.memberId)).toBe(1);
    expect((await reply(await kit(p))).data.content).toBe(`${HEAD}\n${observedLine({ ...p, observed: at }, "1m")}\n${NO_CORE}`);
  });
});

describe("/kit: reads only, through the three allowlisted statements", () => {
  const ALLOWED = new Set<string>([QUERIES.guildGet.sql, QUERIES.memberFindByLogin.sql, QUERIES.sectionListMember.sql]);

  /** Row counts of every table in the members D1. */
  async function footprint(): Promise<Record<string, number>> {
    const tables = (await hub.d1.members.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name").all<{ name: string }>()).results;
    const out: Record<string, number> = {};
    for (const { name } of tables) out[name] = (await hub.d1.members.prepare(`SELECT count(*) AS n FROM "${name}"`).all<{ n: number }>()).results[0]?.n ?? -1;
    return out;
  }

  it.each(["a member", "a never shared", "never linked", "a pending", "a officer"])("%s: only SELECTs of guildGet, memberFindByLogin, sectionListMember; no batch, no write", async (label) => {
    const rec = recordingD1(hub.d1.members);
    const logBefore = (await hub.d1.forgetLog.prepare("SELECT count(*) AS n FROM forget_event").all<{ n: number }>()).results[0]?.n;
    const before = await footprint();
    await K.kit(P(label), DG, () => hub.deps(rec.db));
    expect(rec.log.length).toBeGreaterThan(0);
    for (const e of rec.log) {
      expect(ALLOWED.has(e.sql), e.sql).toBe(true);
      expect(e.sql.startsWith("SELECT ")).toBe(true);
      expect(e.batch).toBeNull();
      expect(e.meta?.rows_written ?? 0).toBe(0);
      expect(e.meta?.changes ?? 0).toBe(0);
    }
    expect(await footprint()).toEqual(before);
    expect((await hub.d1.forgetLog.prepare("SELECT count(*) AS n FROM forget_event").all<{ n: number }>()).results[0]?.n).toBe(logBefore);
  });

  it("an active member's /kit runs each of the three statements exactly once", async () => {
    const rec = recordingD1(hub.d1.members);
    await K.kit(P("a member"), DG, () => hub.deps(rec.db));
    expect(rec.log.map((e) => e.sql).sort()).toEqual([...ALLOWED].sort());
  });

  it("refusals before the lookup touch no D1 at all: an unbound guild, a DM, an unset binding", async () => {
    const rec = recordingD1(hub.d1.members);
    expect(await (await K.kit(P("a member"), DG_OTHER, () => hub.deps(rec.db))).text()).toBe(NA_BODY);
    expect(await (await K.kit(P("a member"), null, () => hub.deps(rec.db))).text()).toBe(NA_BODY);
    K.bind(undefined, undefined);
    expect(await (await K.kit(P("a member"), DG, () => hub.deps(rec.db))).text()).toBe(NA_BODY);
    expect(rec.log).toEqual([]);
  });

  it("a D1 failure is a stable 500 with no content", async () => {
    const failing = { prepare: () => { throw new Error("members unavailable"); }, batch: () => Promise.reject(new Error("members unavailable")) };
    const res = await K.kit(P("a member"), DG, () => hub.deps(failing as never));
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('{"ok":false,"error":"internal_error"}');
  });
});

describe("discord/kit/command.json", () => {
  const text = readFileSync(join(ROOT, "discord/kit/command.json"), "utf8");
  const cmd = JSON.parse(text) as Record<string, unknown>;

  it("is the static /kit definition: name kit, chat input, no options, guild-only", () => {
    expect(Object.keys(cmd).sort()).toEqual(["contexts", "description", "integration_types", "name", "type"]);
    expect(cmd["name"]).toBe("kit");
    expect(cmd["type"]).toBe(1);
    expect(cmd["contexts"]).toEqual([0]);
    expect(cmd["integration_types"]).toEqual([0]);
    expect(typeof cmd["description"]).toBe("string");
    expect(String(cmd["description"]).length).toBeGreaterThan(0);
    expect(String(cmd["description"]).length).toBeLessThanOrEqual(100);
    expect(cmd).not.toHaveProperty("options");
  });

  it("carries no id-like key or value (nothing registers it; no application id is committed)", () => {
    const keys: string[] = [];
    const walk = (v: unknown): void => {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v !== null && typeof v === "object") {
        for (const [k, x] of Object.entries(v)) {
          keys.push(k);
          walk(x);
        }
      }
    };
    walk(cmd);
    for (const k of keys) expect(k).not.toMatch(/id|token|key|secret|permission/i);
    expect(text).not.toMatch(/\d{6,}/);
  });
});

it("the reply content stays well under Discord's 2000-character limit", async () => {
  expect(hub.now).toBe(T0);
  const r = await reply(await kit(P("a member")));
  expect(r.data.content.length).toBeLessThan(2000);
});
