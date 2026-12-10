// Operator restore-replay entry point (scripts/restore-replay.mjs; MODULE rule 12) on LOCAL persisted D1s (miniflare
// d1Persist), run as a child process: restore-then-replay of a full-member forget, a group-off, a young orphan and two
// guilds; check-only writes nothing; the guild-hash check (Q-D, ruled 2026-12-09) refuses with exit 5, no output and no
// write, a wrong or swapped lookup key, another deployment's keys or forget_log, and a logged guild the restore point
// predates; the refusals and usage errors; and no key, id or hash is ever printed. Synthetic data, throwaway keys made
// at run time, wrong-key runs on local test data only. Forget times sit in the past: the script refuses a future --now.
import { spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Miniflare } from "miniflare";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { newHubId, toHex } from "../../src/crypto/encoding.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { appendForgetEvent } from "../../src/forget/log.ts";
import { memberFootprint, verifyGroupOff, verifyMemberForgotten } from "../../src/forget/verify.ts";
import { ROOT, tempDir } from "../helpers.ts";
import { addMember, b64Key, findLeaks, MIN, openHub, seedGuild, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";
import { linkDiscord } from "../helpers-isolation.ts";
import { captureMembers, restoreMembers, snapshotMembers } from "../helpers-snapshot.ts";

const SCRIPT = join(ROOT, "scripts/restore-replay.mjs");
const KIND = "addons.inventory";
const GRANT = { consent_group: KIND, catalog_version: 1, section_version: 1 };
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };
/** Two hours before the wall clock, to the minute: every forget is stamped from here (T0 is after today's wall clock). */
const BASE = Math.floor((Date.now() - 120 * MIN) / MIN) * MIN;
const NOW = BASE + 6 * MIN;
const REFUSAL = /^restore-replay: refused: (\d+) of (\d+) guild hashes in forget_log match no guild in the member D1 under HUB_LOOKUP_KEY \((\d+) guilds present\)\./;

type Env = { HUB_LOOKUP_KEY?: string; HUB_DATA_KEY?: string };
type Pair = { members: D1Database; forgetLog: D1Database };
type Run = { code: number | null; out: string; err: string };

let hub: Hub;
/** Every value no output may contain: fixture ids and every key value handed to the script. */
const ids: string[] = [];
const outputs: string[] = [];
beforeEach(async () => {
  hub = await openHub();
  hub.now = BASE;
  ids.length = 0;
  outputs.length = 0;
});
afterEach(async () => {
  try {
    // Output never contains a key, a fixture guild, member, device or Discord id, or a stored hash (hex or base64).
    const keys = await importHubKeys(hub.secrets);
    const hashes = await Promise.all(ids.flatMap((id) => [lookupHash(keys, "forget-guild", id), lookupHash(keys, "forget-member", id)]));
    const forms = hashes.flatMap((h) => [toHex(h), toHex(h).toUpperCase(), Buffer.from(h).toString("base64"), Buffer.from(h).toString("base64url")]);
    expect(findLeaks(outputs, [...ids, ...forms, hub.secrets.HUB_DATA_KEY, hub.secrets.HUB_LOOKUP_KEY])).toEqual([]);
  } finally {
    await hub.dispose();
  }
});

/** The script, without blocking and with no timeout of its own (scripts/run-vitest.mjs bounds the run); env: PATH and `env` only. */
function run(args: string[], env: Env = { HUB_LOOKUP_KEY: hub.secrets.HUB_LOOKUP_KEY }): Promise<Run> {
  ids.push(...Object.values(env));
  const child = spawn(process.execPath, [SCRIPT, ...args], { env: { PATH: process.env["PATH"] ?? "", ...env } });
  const [out, err]: [Buffer[], Buffer[]] = [[], []];
  child.stdout.on("data", (b: Buffer) => out.push(b));
  child.stderr.on("data", (b: Buffer) => err.push(b));
  return new Promise((resolve, reject) => void child.on("error", reject).on("close", (code) => {
    const r = { code, out: Buffer.concat(out).toString("utf8"), err: Buffer.concat(err).toString("utf8") };
    outputs.push(r.out, r.err);
    resolve(r);
  }));
}
const go = (root: string, state: "closed" | "reachable", extra: string[] = [], env?: Env, now = NOW) => run(["--persist-root", root, "--hub", state, "--now", String(now), ...extra], env);

async function withCopy<T>(root: string, fn: (p: Pair) => Promise<T>): Promise<T> {
  const mf = new Miniflare({ modules: true, script: "export default { fetch() { return new Response(null, { status: 404 }); } };", d1Databases: { members: "local-members", forget_log: "local-forget-log" }, d1Persist: root });
  try {
    return await fn({ members: (await mf.getD1Database("members")) as never, forgetLog: (await mf.getD1Database("forget_log")) as never });
  } finally {
    await mf.dispose();
  }
}
/** A drill copy: both of the hub's D1s as they are now, in a fresh persist root (or a hand-made forget_log). */
async function drillCopy(forgetLog?: (db: D1Database) => Promise<unknown>): Promise<string> {
  const [root, dir] = [tempDir(), tempDir()];
  await snapshotMembers(hub.d1.members, join(dir, "m.json"));
  await snapshotMembers(hub.d1.forgetLog, join(dir, "f.json"));
  await withCopy(root, async (p) => {
    await restoreMembers(p.members, join(dir, "m.json"));
    await (forgetLog ? forgetLog(p.forgetLog) : restoreMembers(p.forgetLog, join(dir, "f.json")));
  });
  return root;
}
const state = (root: string) => withCopy(root, async (p) => [await captureMembers(p.members), await captureMembers(p.forgetLog)]);
const target = (g: Seeded, m: TestMember) => ({ guildId: g.guildId, memberId: m.memberId });
const verify = (root: string, g: Seeded, m: TestMember) => withCopy(root, (p) => verifyMemberForgotten(p.members, target(g, m)));
const footprint = (root: string, g: Seeded, m: TestMember) => withCopy(root, (p) => memberFootprint(p.members, target(g, m)));

async function guild(): Promise<Seeded> {
  const g = await seedGuild(hub);
  ids.push(g.guildId, g.owner.memberId, g.owner.device.deviceId);
  return g;
}
/** A member with a consent grant, an uploaded section, a Discord ID and a linked-role connection. */
async function rich(g: Seeded): Promise<TestMember> {
  const m = await addMember(hub, g.guildId);
  const doc = structuredClone(VALID);
  doc.generated_at = new Date(hub.now).toISOString();
  for (const s of doc.sections) s.observed_at = doc.generated_at;
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", GRANT)).status).toBe(200);
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", doc)).status).toBe(200);
  ids.push(m.memberId, m.device.deviceId, (await linkDiscord(hub, g.guildId, m.memberId)).raw);
  return m;
}
/** Snapshot the member D1, forget (or turn the group off) through the route five minutes later, then restore the snapshot. */
async function forgetThenRestore(pairs: [Seeded, TestMember][], how: "forget" | "revoke" = "forget"): Promise<void> {
  const file = join(tempDir(), "members.json");
  await snapshotMembers(hub.d1.members, file);
  hub.now = BASE + 5 * MIN;
  for (const [g, m] of pairs) expect((await hub.signed(m.device, g.guildId, "POST", how === "forget" ? "/v1/me/forget" : "/v1/consent/revoke", how === "forget" ? {} : GRANT)).status).toBe(200);
  await restoreMembers(hub.d1.members, file);
}
const body = (r: Run) => JSON.parse(r.out) as Record<string, unknown> & { applied: Record<string, number>; check: Record<string, number>; forgetLog: { events: number; newestAt: number | null }; canReopen: boolean };
const expectRefused = (r: Run, unmatched: number, logged: number, present: number) => {
  expect([r.code, r.out]).toEqual([5, ""]);
  expect(REFUSAL.exec(r.err)?.slice(1).map(Number)).toEqual([unmatched, logged, present]);
  expect(r.err).toContain("Known false-refuse case: the member-D1 restore point is from before a logged guild existed. Stop and ask; keep the hub closed.");
};

describe("scripts/restore-replay.mjs: restore-then-replay through the operator entry point", () => {
  it("full-member forget: the control fails the verifier (Discord ID and linked role back); --check-only exits 3 and writes nothing; the script with --hub closed forgets them again, exit 0, with or without HUB_DATA_KEY", { timeout: 0 }, async () => {
    const g = await guild();
    const quiet = await guild(); // a second guild with no forget events: the guild-hash check still passes
    const m = await rich(g);
    await forgetThenRestore([[g, m]]);
    const root = await drillCopy();
    const control = await verify(root, g, m);
    expect(control.ok).toBe(false);
    expect(control.findings).toEqual(expect.arrayContaining([expect.stringContaining("member.discord_id_enc"), expect.stringContaining("member.role_connection_enc")]));
    const [before, quietBefore] = [await state(root), await footprint(root, quiet, quiet.owner)];

    const check = await go(root, "closed", ["--check-only"]);
    expect(check.code).toBe(3);
    expect(Object.keys(body(check))).toEqual(["mode", "hub", "now", "graceMs", "check", "forgetLog", "canReopen"]);
    expect(body(check)).toMatchObject({ mode: "check-only", hub: "closed", now: NOW, graceMs: 0, check: { guilds: 2, outstanding: 1, findings: 0 }, forgetLog: { events: 2, newestAt: BASE + 5 * MIN }, canReopen: false });
    expect(await state(root)).toEqual(before);

    // The data key is never used: none, another valid one or a malformed one gives the same result.
    for (const dataKey of [undefined, b64Key(), "not-a-key"]) {
      const copy = dataKey === undefined ? root : await drillCopy();
      const r = await go(copy, "closed", [], { HUB_LOOKUP_KEY: hub.secrets.HUB_LOOKUP_KEY, ...(dataKey === undefined ? {} : { HUB_DATA_KEY: dataKey }) });
      expect([r.code, r.err]).toEqual([0, ""]);
      expect(Object.keys(body(r))).toEqual(["mode", "hub", "now", "graceMs", "applied", "check", "forgetLog", "canReopen"]);
      expect(body(r)).toMatchObject({ mode: "restore-replay", graceMs: 0, applied: { guilds: 2, fullApplied: 1, groupsApplied: 0, findings: 0 }, check: { outstanding: 0 }, forgetLog: { events: 2, newestAt: BASE + 5 * MIN }, canReopen: true });
      expect(await verify(copy, g, m)).toEqual({ ok: true, findings: [] });
      expect(await footprint(copy, quiet, quiet.owner)).toEqual(quietBefore);
    }
    const again = await go(root, "closed", [], undefined, NOW + MIN);
    expect([again.code, body(again).applied.fullApplied, body(again).canReopen]).toEqual([0, 0, true]);
  });

  it("group-off: only that group is turned off again; the member row, Discord ID and linked role stay; canReopen true, exit 0", { timeout: 0 }, async () => {
    const g = await guild();
    const m = await rich(g);
    await forgetThenRestore([[g, m]], "revoke");
    const root = await drillCopy();
    const restored = await footprint(root, g, m);
    const off = () => withCopy(root, (p) => verifyGroupOff(p.members, { ...target(g, m), consentGroup: KIND }, restored));
    expect((await off()).ok).toBe(false);
    const r = await go(root, "closed");
    expect(r.code).toBe(0);
    expect(body(r)).toMatchObject({ applied: { fullApplied: 0, groupsApplied: 1 }, canReopen: true });
    expect(await off()).toEqual({ ok: true, findings: [] });
    expect((await footprint(root, g, m)).discord).toEqual({ discord_id_enc: 1, discord_id_hmac: 1, role_connection_enc: 1, discord_login_hmac: 1 });
  });

  it("a young orphan requested: --hub reachable keeps the 15-minute grace, leaves it alone and exits 3; --hub closed applies and heals it in the same run, exit 0", { timeout: 0 }, async () => {
    const g = await guild();
    const m = await rich(g);
    const keys = await importHubKeys(hub.secrets);
    await appendForgetEvent(hub.d1.forgetLog, { receiptId: newHubId(), guildKeyHash: await lookupHash(keys, "forget-guild", g.guildId), memberKeyHash: await lookupHash(keys, "forget-member", m.memberId), action: "requested", at: BASE });
    const root = await drillCopy();
    const reachable = await go(root, "reachable", [], undefined, BASE + MIN);
    expect(reachable.code).toBe(3);
    expect(body(reachable)).toMatchObject({ hub: "reachable", graceMs: 15 * MIN, applied: { fullApplied: 0, healed: 0, youngOrphans: 1 }, canReopen: false });
    expect((await verify(root, g, m)).ok).toBe(false);
    const closed = await go(root, "closed", [], undefined, BASE + MIN);
    expect(closed.code).toBe(0);
    expect(body(closed)).toMatchObject({ hub: "closed", graceMs: 0, applied: { fullApplied: 1, healed: 1, youngOrphans: 0 }, forgetLog: { events: 1, newestAt: BASE }, canReopen: true });
    expect(await verify(root, g, m)).toEqual({ ok: true, findings: [] });
    expect(body(await go(root, "closed", ["--check-only"], undefined, BASE + 2 * MIN)).forgetLog).toEqual({ events: 2, newestAt: BASE + MIN });
  });

  it("two guilds: each guild's restored forgotten member is forgotten again; every other member is untouched", { timeout: 0 }, async () => {
    const [a, b] = [await guild(), await guild()];
    const [ma, mb] = [await rich(a), await rich(b)];
    await forgetThenRestore([[a, ma], [b, mb]]);
    const root = await drillCopy();
    const owners = [await footprint(root, a, a.owner), await footprint(root, b, b.owner)];
    const r = await go(root, "closed");
    expect([r.code, body(r).applied.guilds, body(r).applied.fullApplied, body(r).canReopen]).toEqual([0, 2, 2, true]);
    for (const [g, m] of [[a, ma], [b, mb]] as const) expect((await verify(root, g, m)).ok).toBe(true);
    expect([await footprint(root, a, a.owner), await footprint(root, b, b.owner)]).toEqual(owners);
  });
});

describe("scripts/restore-replay.mjs: the guild-hash check (Q-D, ruled 2026-12-09)", () => {
  it("a wrong lookup key, swapped data and lookup values, or another deployment's keys: exit 5 in both modes, nothing on stdout, no write to either D1, the restored member still present", { timeout: 0 }, async () => {
    const g = await guild();
    const m = await rich(g);
    await forgetThenRestore([[g, m]]);
    const root = await drillCopy();
    const before = await state(root);
    const wrong: Env[] = [{ HUB_LOOKUP_KEY: b64Key() }, { HUB_LOOKUP_KEY: hub.secrets.HUB_DATA_KEY, HUB_DATA_KEY: hub.secrets.HUB_LOOKUP_KEY }, { HUB_LOOKUP_KEY: b64Key(), HUB_DATA_KEY: b64Key() }];
    for (const env of wrong) for (const mode of [[], ["--check-only"]]) expectRefused(await go(root, "closed", mode, env), 1, 1, 1);
    expect(await state(root)).toEqual(before);
    expect((await verify(root, g, m)).ok).toBe(false);
  });

  it.each(["the restore point is from before a logged guild existed", "forget_log is another deployment's"])("right key, but %s: exit 5 in both modes, no write", { timeout: 0 }, async (why) => {
    const g = await guild();
    if (why.startsWith("the restore")) {
      const file = join(tempDir(), "members.json");
      await snapshotMembers(hub.d1.members, file);
      const later = await guild();
      await forgetThenRestore([[later, await rich(later)]]);
      await restoreMembers(hub.d1.members, file);
    } else {
      const other = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });
      await appendForgetEvent(hub.d1.forgetLog, { receiptId: newHubId(), guildKeyHash: await lookupHash(other, "forget-guild", g.guildId), memberKeyHash: await lookupHash(other, "forget-member", g.owner.memberId), action: "requested", at: BASE });
    }
    const root = await drillCopy();
    const before = await state(root);
    for (const mode of [[], ["--check-only"]]) expectRefused(await go(root, "closed", mode), 1, 1, 1);
    expect(await state(root)).toEqual(before);
  });

  it("a stored guild hash that is not 32 bytes fails closed: exit 5", { timeout: 0 }, async () => {
    await guild();
    const root = await drillCopy(async (db) => {
      await db.prepare("CREATE TABLE forget_event (guild_key_hash BLOB, at INTEGER)").run();
      await db.prepare("INSERT INTO forget_event VALUES (?, ?)").bind(new Uint8Array(31), BASE).run();
    });
    expectRefused(await go(root, "closed"), 1, 1, 1);
  });

  it.each(["a clean restore (no forgotten rows came back)", "an empty forget_log"])("right key, %s: no refusal; exit 0 in both modes, canReopen true, forget_log stats printed", { timeout: 0 }, async (why) => {
    const g = await guild();
    if (why.startsWith("a clean")) {
      const m = await addMember(hub, g.guildId);
      ids.push(m.memberId, m.device.deviceId);
      hub.now = BASE + 5 * MIN;
      expect((await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
    }
    const root = await drillCopy();
    const stats = why.startsWith("a clean") ? { events: 2, newestAt: BASE + 5 * MIN } : { events: 0, newestAt: null };
    for (const mode of [["--check-only"], []]) {
      const r = await go(root, "closed", mode);
      expect([r.code, r.err, body(r).canReopen, body(r).forgetLog]).toEqual([0, "", true, stats]);
    }
  });
});

describe("scripts/restore-replay.mjs: refusals, usage, no route, docs", () => {
  it("refusals exit 1 (no or malformed HUB_LOOKUP_KEY, a persist root that does not exist (not created), an unmigrated root); usage errors exit 64 before any D1 is opened; no argument value is echoed", { timeout: 0 }, async () => {
    await guild();
    const root = await drillCopy();
    const before = await state(root);
    const [missing, empty] = [join(tempDir(), "absent"), tempDir()];
    const key = { HUB_LOOKUP_KEY: hub.secrets.HUB_LOOKUP_KEY };
    const at = (r: string, ...more: string[]) => ["--persist-root", r, "--hub", "closed", ...more];
    const cases: [string, string[], Env, number][] = [
      ["no HUB_LOOKUP_KEY", at(root), { HUB_DATA_KEY: b64Key() }, 1],
      ["a malformed HUB_LOOKUP_KEY", at(root), { HUB_LOOKUP_KEY: `!${b64Key().slice(1)}` }, 1],
      ["a persist root that does not exist", at(missing), key, 1],
      ["an unmigrated (empty) persist root", at(empty), key, 1],
      ["no --hub", ["--persist-root", missing], key, 64],
      ["--hub maybe", ["--persist-root", missing, "--hub", "maybe"], key, 64],
      ["--hub Closed", ["--persist-root", missing, "--hub", "Closed"], key, 64],
      ["an unknown flag", at(missing, "--force"), key, 64],
      ["a flag without its value", ["--persist-root", missing, "--hub"], key, 64],
      ["no --persist-root", ["--hub", "closed"], key, 64],
      ["--now that is not epoch ms", at(missing, "--now", "soon"), key, 64],
      ["--now before the plausible range", at(missing, "--now", "1"), key, 64],
      ["--now after the wall clock", at(missing, "--now", String(Date.now() + 60 * MIN)), key, 64],
    ];
    for (const [what, args, env, code] of cases) {
      const r = await run(args, env);
      expect([what, r.code, r.out]).toEqual([what, code, ""]);
      expect([what, [missing, empty, root, "soon", "maybe"].filter((v) => r.err.includes(v))]).toEqual([what, []]);
      if (code === 64) expect(r.err).toContain("5 lookup-key/guild mismatch");
    }
    expect(existsSync(missing)).toBe(false);
    expect(await state(root)).toEqual(before);
  });

  it("no route and no cron change: nothing in src/ but src/forget/replay.ts names restoreReplay or reopenCheck", () => {
    const files = readdirSync(join(ROOT, "src"), { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    expect(files.filter((f) => /restoreReplay|reopenCheck|restore-replay\.mjs/.test(readFileSync(join(ROOT, "src", f), "utf8"))).map((f) => f.replaceAll("\\", "/"))).toEqual(["forget/replay.ts"]);
  });

  it("docs: the runbook and restore policy name the script and the live-unverified H-11 line item; exit 5 is documented; the signed export still has no operator entry point", () => {
    const [runbook, policy, module] = ["runbook.md", "restore-policy.md", "MODULE.md"].map((f) => readFileSync(join(ROOT, "docs", f), "utf8"));
    for (const doc of [runbook, policy]) for (const s of ["scripts/restore-replay.mjs", "unverified", "H-11", "guild-hash check", "HUB_LOOKUP_KEY"]) expect(doc).toContain(s);
    expect(runbook).toContain("node scripts/restore-replay.mjs --persist-root <persist-root> --hub closed");
    expect(runbook).toContain("there is no operator entry point for the signed export");
    expect((module ?? "").trimEnd().split("\n").at(-1)).toMatch(/^- 2026-12-09 \(hub-h-restore-replay-entry\): .*scripts\/restore-replay\.mjs.*exit 5/);
  });
});
