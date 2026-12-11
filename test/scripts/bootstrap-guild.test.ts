// Operator bootstrap of a guild and its owner (scripts/bootstrap-guild.mjs; unified plan Hub item #4), run as a child
// process on LOCAL persisted D1s (miniflare d1Persist) and in emit mode: the rows it writes, one batch, idempotence,
// the 2-guild cap, the refusals and usage errors, the owner's real login and pairing through handle(), the emitted SQL,
// and that no key, Discord ID, login hash or label is ever printed. Throwaway keys and fake Discord IDs made at run
// time; wrong-key runs on local test data only. Spawned without blocking and with no timeout of its own (Lead R3).
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { Miniflare } from "miniflare";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { applyMigrations, MIGRATION_DIRS, splitSql } from "../../scripts/apply-migrations.mjs";
import { persist } from "../../scripts/bootstrap-guild.mjs";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { fromBase64, newHubId, toBase64Url, toHex } from "../../src/crypto/encoding.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { Tenant } from "../../src/db/tenant.ts";
import { memberForgetCalls } from "../../src/forget/member.ts";
import { fixedClock } from "../../src/time.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { randomAlnum, ROOT, tempDir } from "../helpers.ts";
import { b64Key, callbackRequest, findLeaks, MIN, openHub, post, TestDevice } from "../helpers-hub.ts";
import { captureMembers } from "../helpers-snapshot.ts";

const SCRIPT = join(ROOT, "scripts/bootstrap-guild.mjs");
const NOW = Math.floor(Date.now() / MIN) * MIN - 10 * MIN;
const KEYS = ["mode", "created", "guildId", "ownerMemberId", "guildStatus", "guilds"];
const lower = (n: number) => randomAlnum(n, "abcdefghijklmnopqrstuvwxyz");

type Env = { HUB_LOOKUP_KEY?: string; HUB_BOOTSTRAP_OWNER_DISCORD_ID?: string; HUB_DATA_KEY?: string };
type Run = { code: number | null; out: string; err: string };
type Pair = { members: D1Database; forgetLog: D1Database };
type Out = { mode: string; created: boolean; guildId: string; ownerMemberId: string; guildStatus: string; guilds: number | null };

let key: string;
let owner: string;
/** Every value no stdout or stderr may contain: keys, Discord IDs, their login hashes (every encoding), labels. */
const needles: string[] = [];
const outputs: string[] = [];
beforeEach(() => {
  [key, owner] = [b64Key(), fakeSnowflake()];
  needles.length = 0;
  outputs.length = 0;
});
afterEach(async () => {
  const keys = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: key });
  const ids = needles.filter((n) => /^[1-9]\d{16,19}$/.test(n));
  const hashes = await Promise.all(ids.map((id) => lookupHash(keys, "discord-login", id)));
  const forms = hashes.flatMap((h) => [toHex(h), toHex(h).toUpperCase(), Buffer.from(h).toString("base64"), toBase64Url(h)]);
  expect(findLeaks(outputs, [...needles, ...forms])).toEqual([]);
});

/** The script with PATH and `env` only (default: this test's key and owner). */
function run(args: string[], env: Env = { HUB_LOOKUP_KEY: key, HUB_BOOTSTRAP_OWNER_DISCORD_ID: owner }): Promise<Run> {
  needles.push(...Object.values(env));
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
const go = (root: string, label: string, extra: string[] = [], env?: Env) => {
  needles.push(label);
  return run(["--persist-root", root, "--label", label, "--now", String(NOW), ...extra], env);
};
const as = (id: string): Env => ({ HUB_LOOKUP_KEY: key, HUB_BOOTSTRAP_OWNER_DISCORD_ID: id });
const body = (r: Run) => JSON.parse(r.out) as Out;

/** A socket to workerd dropped under a box stall (`fetch failed`: ECONNRESET, other side closed), never a D1 or SQL error. */
const dropped = (e: unknown) => e instanceof TypeError && e.message === "fetch failed" && /ECONNRESET|EPIPE|ECONNREFUSED|UND_ERR_SOCKET|other side closed|socket hang up/.test(`${String((e.cause as { code?: unknown } | undefined)?.code)} ${String((e.cause as Error | undefined)?.message)}`);
/** `fn` on a fresh miniflare over `root`. A dropped socket reruns `fn` on a new one (at most `tries` runs), so `fn` must be idempotent. */
async function withD1<T>(root: string, fn: (p: Pair) => Promise<T>, tries = 3): Promise<T> {
  for (let i = 1; ; i++) {
    const mf = new Miniflare({ modules: true, script: "export default { fetch() { return new Response(null, { status: 404 }); } };", d1Databases: { members: "local-members", forget_log: "local-forget-log" }, d1Persist: root });
    try {
      return await fn({ members: (await mf.getD1Database("members")) as never, forgetLog: (await mf.getD1Database("forget_log")) as never });
    } catch (e) {
      if (i >= tries || !dropped(e)) throw e;
    } finally {
      await mf.dispose().catch(() => undefined);
    }
  }
}
/** A fresh persist root with both D1s migrated to head. */
async function migrated(): Promise<string> {
  const root = tempDir();
  await withD1(root, async (p) => {
    await applyMigrations(p.members as never, MIGRATION_DIRS.members);
    await applyMigrations(p.forgetLog as never, MIGRATION_DIRS.forget_log);
  });
  return root;
}
const state = (root: string) => withD1(root, async (p) => [await captureMembers(p.members), await captureMembers(p.forgetLog)]);
const all = async (db: D1Database, sql: string) => (await db.prepare(sql).all()).results.map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, Array.isArray(v) ? toHex(Uint8Array.from(v as number[])) : v])));
/** The guild, member and audit tables, every column (blobs as hex). */
const rows = (root: string) => withD1(root, async (p) => ({
  guild: await all(p.members, "SELECT * FROM guild ORDER BY guild_id"),
  member: await all(p.members, "SELECT * FROM member ORDER BY guild_id, member_id"),
  audit: await all(p.members, "SELECT * FROM audit ORDER BY audit_id"),
}));
const loginHash = async (id: string, k = key) => toHex(await lookupHash(await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: k }), "discord-login", id));
/** An independent derivation of the guild id (Q-B2 a). */
const guildIdOf = (label: string, k = key) => createHmac("sha256", fromBase64(k) ?? new Uint8Array()).update(`kitguide-hub/bootstrap-guild/v1\0${label}`).digest().subarray(0, 16).toString("hex");
/** Every file under `dir` (skipping node_modules and .git), as raw bytes in latin1. */
function filesUnder(dir: string): [string, string][] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e): [string, string][] => {
    const p = join(e.parentPath, e.name);
    if (e.isDirectory()) return e.name === "node_modules" || e.name === ".git" ? [] : filesUnder(p);
    return e.isFile() ? [[p, readFileSync(p).toString("latin1")]] : [];
  });
}

describe("scripts/bootstrap-guild.mjs: persisted mode", () => {
  it("A, B, H2: a fresh root gets an active guild, an owner holding only the login hash, and two audit rows; a re-run writes nothing; the label is nowhere", { timeout: 0 }, async () => {
    const root = await migrated();
    const label = `zq-${lower(20)}`;
    const r = await go(root, label);
    expect([r.code, r.err]).toEqual([0, ""]);
    expect(Object.keys(body(r))).toEqual(KEYS);
    const { ownerMemberId: m, guildId: g } = body(r);
    expect(body(r)).toEqual({ mode: "persisted", created: true, guildId: guildIdOf(label), ownerMemberId: m, guildStatus: "active", guilds: 1 });
    expect(m).toMatch(/^[0-9a-f]{32}$/);
    const t = await rows(root);
    expect(t.guild).toEqual([{ guild_id: g, status: "active", created_at: NOW }]);
    expect(t.member).toEqual([expect.objectContaining({ guild_id: g, member_id: m, role: "owner", status: "active", discord_id_enc: null, discord_id_hmac: null, role_connection_enc: null, discord_login_hmac: await loginHash(owner), created_at: NOW, updated_at: NOW })]);
    expect(t.audit).toEqual([
      { audit_id: 1, guild_id: g, at: NOW, actor_member_id: null, action: "guild_create", subject_member_id: null },
      { audit_id: 2, guild_id: g, at: NOW, actor_member_id: m, action: "member_enroll", subject_member_id: m },
    ]);

    const before = await state(root);
    const again = await go(root, label, [], { HUB_LOOKUP_KEY: key, HUB_BOOTSTRAP_OWNER_DISCORD_ID: owner, HUB_DATA_KEY: b64Key() });
    expect([again.code, again.err, body(again)]).toEqual([0, "", { ...body(r), created: false }]);
    expect(await state(root)).toEqual(before);

    expect(r.out + again.out).not.toContain("label");
    expect(filesUnder(root).filter(([, text]) => text.includes(label))).toEqual([]);
    expect(filesUnder(ROOT).filter(([, text]) => text.includes(label)).map(([p]) => relative(ROOT, p))).toEqual([]);
  });

  it("C, D: another guild needs --allow-additional-guild; at most 2 guilds in total, with or without it; another owner for a label is refused (exit 2, nothing written)", { timeout: 0 }, async () => {
    const root = await migrated();
    const [a, b, c, other] = ["alpha", "bravo", "charlie", fakeSnowflake()];
    const first = await go(root, a);
    expect(first.code).toBe(0);
    let before = await state(root);
    const refusals: [string, Run][] = [
      ["another label, no flag", await go(root, b, [], as(other))],
      ["the same owner, another label, no flag", await go(root, b)],
      ["the same label, another owner", await go(root, a, [], as(other))],
      ["the same label, another owner, with the flag", await go(root, a, ["--allow-additional-guild"], as(other))],
    ];
    for (const [what, r] of refusals) expect([what, r.code, r.out]).toEqual([what, 2, ""]);
    expect(refusals[0]?.[1].err).toContain("bootstrap-guild: refused: another guild exists; nothing written.");
    expect(refusals[2]?.[1].err).toContain("bootstrap-guild: refused: this label's guild exists with another owner; nothing written.");
    expect(await state(root)).toEqual(before);

    const second = await go(root, b, ["--allow-additional-guild"], as(other));
    expect([second.code, body(second).created, body(second).guilds, body(second).guildId]).toEqual([0, true, 2, guildIdOf(b)]);
    expect(body(second).ownerMemberId).not.toBe(body(first).ownerMemberId);
    before = await state(root);
    for (const extra of [["--allow-additional-guild"], []]) {
      const third = await go(root, c, extra, as(fakeSnowflake()));
      expect([third.code, third.out]).toEqual([2, ""]);
      expect(third.err).toContain("2 guilds exist, the most allowed; nothing written.");
    }
    // Re-running an existing guild with its own owner is still unchanged at the cap.
    expect(body(await go(root, a, ["--allow-additional-guild"]))).toEqual({ ...body(first), created: false, guilds: 2 });
    expect(await state(root)).toEqual(before);
    expect((await rows(root)).member.map((m) => m["discord_login_hmac"]).sort()).toEqual([await loginHash(owner), await loginHash(other)].sort());
  });

  it("one batch: a failure inside it (a test trigger aborts the member_enroll audit row) leaves no guild, member or audit row; the retry then succeeds", { timeout: 0 }, async () => {
    const root = await migrated();
    await withD1(root, (p) => p.members.prepare("CREATE TRIGGER IF NOT EXISTS test_abort BEFORE INSERT ON audit WHEN NEW.action = 'member_enroll' BEGIN SELECT RAISE(ABORT, 'test abort'); END").run());
    const before = await state(root);
    const r = await go(root, "first");
    expect([r.code, r.out, r.err]).toEqual([1, "", "bootstrap-guild: refused: error\n"]);
    expect(await state(root)).toEqual(before);
    expect(await rows(root)).toEqual({ guild: [], member: [], audit: [] });
    await withD1(root, (p) => p.members.prepare("DROP TRIGGER IF EXISTS test_abort").run());
    expect(body(await go(root, "first")).created).toBe(true);
  });

  it("review 2 Medium: the cap is checked inside the write, so a run whose pre-read is stale (a concurrent run) inserts nothing and exits 2", { timeout: 0 }, async () => {
    const root = await migrated();
    expect((await go(root, "first")).code).toBe(0);
    expect((await go(root, "second", ["--allow-additional-guild"], as(fakeSnowflake()))).code).toBe(0);
    const before = await state(root);
    await withD1(root, async (p) => {
      const stale = { guildPage: () => Promise.resolve([]) } as unknown as Tenant; // as if read before both guilds landed
      const keys = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: key });
      const r = { ownerMemberId: newHubId(), loginHmac: await lookupHash(keys, "discord-login", fakeSnowflake()), now: NOW };
      for (const allow of [true, false]) {
        await expect(persist(p.members, stale, guildIdOf("third"), r, allow)).rejects.toMatchObject({ code: 2, message: expect.stringContaining("the guilds changed during this run") });
      }
    });
    expect(await state(root)).toEqual(before);
    expect((await rows(root)).guild).toHaveLength(2);
  });

  it("E: the owner logs in through handle() with the fake Discord IdP, pairs a device and makes a signed owner request; the same Discord ID finds no member in another guild", { timeout: 0 }, async () => {
    const hub = await openHub();
    try {
      hub.now = Date.now();
      key = hub.secrets.HUB_LOOKUP_KEY;
      const root = await migrated();
      const other = fakeSnowflake();
      const a = body(await go(root, "first"));
      const b = body(await go(root, "rehearsal", ["--allow-additional-guild"], as(other)));
      await withD1(root, async (p) => {
        const call = (req: Request) => hub.call(req, p.members, p.forgetLog);
        const login = async (guildId: string, discordId: string) => {
          const s = await call(post("/v1/login/start", { guild_id: guildId }, { "CF-Connecting-IP": "192.0.2.77" }));
          expect(s.status).toBe(200);
          const state = new URL(((await s.json()) as { authorize_url: string }).authorize_url).searchParams.get("state") ?? "";
          const cookie = /^__Host-kg_oauth=([^;]+);/.exec(s.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
          const res = await call(callbackRequest({ code: hub.idp.consent(discordId, "identify").code, state }, cookie));
          return { status: res.status, body: (await res.json()) as Record<string, unknown> };
        };
        const cb = await login(a.guildId, owner);
        expect([cb.status, cb.body["member_id"], cb.body["status"]]).toEqual([200, a.ownerMemberId, "active"]);
        const d = await TestDevice.create();
        const pair = await call(await hub.sign(d, a.guildId, "POST", "/v1/devices/pair", { public_key: toBase64Url(d.publicKey), pairing_code: String(cb.body["pairing_code"]) }));
        expect(pair.status).toBe(201);
        expect((await call(await hub.sign(d, a.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(201);
        // Cross-tenant: guild B's login does not find guild A's owner, and the keyed lookup in B returns no row.
        expect(await login(b.guildId, owner)).toEqual({ status: 403, body: { ok: false, error: "not_enrolled" } });
        const keys = await importHubKeys(hub.secrets);
        const found = await new Tenant(p.members, fixedClock(hub.now)).query({ guildId: b.guildId }, "memberFindByLogin", { discord_login_hmac: await lookupHash(keys, "discord-login", owner) });
        expect(found.rows).toEqual([]);
      });
    } finally {
      await hub.dispose();
    }
  });
});

describe("scripts/bootstrap-guild.mjs: emit mode", () => {
  it("F, F2: a new 0600 file outside the repo with the persisted mode's rows, hub ids and the login hash only; never overwritten; a second application (one batch) writes nothing", { timeout: 0 }, async () => {
    const dir = tempDir();
    const file = join(dir, "bootstrap.sql");
    const label = `zq-${lower(20)}`;
    needles.push(label);
    const r = await run(["--emit-sql", file, "--label", label, "--now", String(NOW)]);
    expect([r.code, r.err]).toEqual([0, ""]);
    expect(Object.keys(body(r))).toEqual(KEYS);
    expect(body(r)).toMatchObject({ mode: "emit", created: true, guildId: guildIdOf(label), guildStatus: "active", guilds: null });
    expect(r.out).not.toContain(dir);
    expect(readdirSync(dir)).toEqual(["bootstrap.sql"]);
    if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
    const sql = readFileSync(file, "utf8");

    // F2: only hub ids, the keyed login hash, status, role and times.
    const hash = await loginHash(owner);
    expect(sql.replace(/[^0-9]/g, "")).not.toContain(owner);
    for (const never of [key, label, "_enc", "discord_id_hmac", "role_connection"]) expect(sql).not.toContain(never);
    expect(sql.match(/X'[0-9a-f]*'/g)).toEqual([`X'${hash}'`]);
    expect(new Set(sql.match(/'[0-9a-f]{32}'/g))).toEqual(new Set([`'${body(r).guildId}'`, `'${body(r).ownerMemberId}'`]));
    expect(sql).not.toMatch(/BEGIN|COMMIT/);

    // F: applied to a fresh migrated D1, the persisted mode's rows (apart from the member id).
    const [applied, persisted] = [await migrated(), await migrated()];
    const apply = (root: string) => withD1(root, (p) => p.members.batch(splitSql(sql).map((s) => p.members.prepare(s))));
    await apply(applied);
    const viaPersist = body(await go(persisted, label));
    const swap = (t: Awaited<ReturnType<typeof rows>>, m: string) => JSON.parse(JSON.stringify(t).replaceAll(m, "<owner>")) as unknown;
    expect(swap(await rows(applied), body(r).ownerMemberId)).toEqual(swap(await rows(persisted), viaPersist.ownerMemberId));
    const before = await state(applied);
    await apply(applied);
    expect(await state(applied)).toEqual(before);

    // Never overwritten (exit 1), never inside the repository tree, directly or through a symlink (exit 64).
    writeFileSync(join(dir, "taken.sql"), "keep");
    const taken = await run(["--emit-sql", join(dir, "taken.sql")]);
    expect([taken.code, taken.out, readFileSync(join(dir, "taken.sql"), "utf8")]).toEqual([1, "", "keep"]);
    const name = `bootstrap-${lower(12)}.sql`;
    const targets = [join(ROOT, name), join(ROOT, "docs", name)];
    if (process.platform !== "win32") {
      symlinkSync(ROOT, join(dir, "repo-link"), "dir");
      targets.push(join(dir, "repo-link", name), join(dir, "repo-link", "docs", name));
    }
    for (const t of targets) {
      const inRepo = await run(["--emit-sql", t]);
      expect([inRepo.code, inRepo.out]).toEqual([64, ""]);
      expect(inRepo.err).toContain("--emit-sql must be outside the repository tree");
    }
    expect([existsSync(join(ROOT, name)), existsSync(join(ROOT, "docs", name))]).toEqual([false, false]);
  });

  it("R-B7, R-B8: run statement by statement, the file converges after a failure past the guild insert, and holds the 2-guild cap and the owner refusal as no-ops", { timeout: 0 }, async () => {
    const dir = tempDir();
    const emit = async (label: string, extra: string[] = [], env?: Env) => {
      needles.push(label);
      const file = join(dir, `${lower(12)}.sql`);
      const r = await run(["--emit-sql", file, "--label", label, "--now", String(NOW), ...extra], env);
      expect([r.code, r.err]).toEqual([0, ""]);
      return readFileSync(file, "utf8");
    };
    /** Each statement on its own (as a file run may); the indexes of those that failed. */
    const oneByOne = (root: string, sql: string) => withD1(root, async (p) => {
      const failed: number[] = [];
      for (const [i, s] of splitSql(sql).entries()) await p.members.prepare(s).run().catch((e: unknown) => { if (dropped(e)) throw e; failed.push(i); });
      return failed;
    });
    const first = await emit("first");
    const clean = await migrated();
    expect(await oneByOne(clean, first)).toEqual([]);
    const want = await rows(clean);
    expect([want.guild.length, want.member.length, want.audit.map((a) => a["action"])]).toEqual([1, 1, ["guild_create", "member_enroll"]]);
    for (const [at, failed] of [["member", [1]], ["audit WHEN NEW.action = 'member_enroll'", [3]]] as const) {
      const root = await migrated();
      await withD1(root, (p) => p.members.prepare(`CREATE TRIGGER IF NOT EXISTS test_abort BEFORE INSERT ON ${at} BEGIN SELECT RAISE(ABORT, 'test abort'); END`).run());
      expect(await oneByOne(root, first)).toEqual(failed);
      expect((await rows(root)).guild).toHaveLength(1);
      await withD1(root, (p) => p.members.prepare("DROP TRIGGER IF EXISTS test_abort").run());
      expect(await oneByOne(root, first)).toEqual([]);
      expect(await rows(root)).toEqual(want);
      const settled = await state(root);
      expect(await oneByOne(root, first)).toEqual([]);
      expect(await state(root)).toEqual(settled);
    }

    // Applied to the guild above: another label without the flag (cap 1) and the same label for another owner add nothing.
    const before = await state(clean);
    for (const sql of [await emit("second"), await emit("first", [], as(fakeSnowflake()))]) {
      expect(await oneByOne(clean, sql)).toEqual([]);
      expect(await state(clean)).toEqual(before);
    }
    expect(await oneByOne(clean, await emit("second", ["--allow-additional-guild"], as(fakeSnowflake())))).toEqual([]);
    expect((await rows(clean)).guild).toHaveLength(2);
    const capped = await state(clean);
    for (const extra of [["--allow-additional-guild"], []]) {
      expect(await oneByOne(clean, await emit("third", extra, as(fakeSnowflake())))).toEqual([]);
      expect(await state(clean)).toEqual(capped);
    }
    const t = await rows(clean);
    expect([t.member.length, t.audit.length]).toEqual([2, 4]);
  });

  it("review 2 High: after the owner is forgotten, re-applying the file (one by one or as a batch) never restores the owner; persisted mode refuses", { timeout: 0 }, async () => {
    const file = join(tempDir(), "bootstrap.sql");
    const r = await run(["--emit-sql", file, "--label", "first", "--now", String(NOW)]);
    expect(r.code).toBe(0);
    const { guildId, ownerMemberId } = body(r);
    const sql = readFileSync(file, "utf8");
    const root = await migrated();
    await withD1(root, async (p) => {
      await p.members.batch(splitSql(sql).map((s) => p.members.prepare(s)));
      const keys = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: key });
      await new Tenant(p.members, fixedClock(NOW + MIN)).batch({ guildId, memberId: ownerMemberId }, memberForgetCalls(ownerMemberId, NOW + MIN, await lookupHash(keys, "member-tombstone", ownerMemberId)));
    }, 1); // the forget is not idempotent: never rerun
    const forgotten = await state(root);
    expect((await rows(root)).member).toEqual([]);
    await withD1(root, async (p) => {
      for (const s of splitSql(sql)) await p.members.prepare(s).run();
      await p.members.batch(splitSql(sql).map((s) => p.members.prepare(s)));
    });
    expect(await state(root)).toEqual(forgotten);
    const again = await go(root, "first");
    expect([again.code, again.out]).toEqual([2, ""]);
    expect(await state(root)).toEqual(forgotten);
  });
});

describe("scripts/bootstrap-guild.mjs: refusals, usage, operator-only, docs", () => {
  it("G: refusals exit 1 and usage errors exit 64, writing nothing and echoing no value", { timeout: 0 }, async () => {
    const root = await migrated();
    expect((await go(root, "first")).code).toBe(0);
    const before = await state(root);
    const [missing, empty, dir] = [join(tempDir(), "absent"), tempDir(), tempDir()];
    const at = (r: string, ...more: string[]) => ["--persist-root", r, ...more];
    const s = fakeSnowflake(); // 18 digits: 16 is too short, 21 too long, a leading 0, a letter or padding is malformed
    const bad = [s.slice(0, 16), `0${s.slice(1)}`, `${s}x`, ` ${s}`, `${s}${s.slice(0, 3)}`];
    const cases: [string, string[], Env, number][] = [
      ["no HUB_LOOKUP_KEY", at(root), { HUB_BOOTSTRAP_OWNER_DISCORD_ID: owner }, 1],
      ["a malformed HUB_LOOKUP_KEY", at(root), as(`!${b64Key().slice(1)}`), 1],
      ["a 16-byte HUB_LOOKUP_KEY", at(root), as(Buffer.alloc(16, 7).toString("base64")), 1],
      ["no owner Discord ID", at(root), { HUB_LOOKUP_KEY: key }, 1],
      ...bad.map((id): [string, string[], Env, number] => [`owner Discord ID ${JSON.stringify(id)}`, at(root), as(id), 1]),
      ["a persist root that does not exist", at(missing), as(owner), 1],
      ["an unmigrated (empty) persist root", at(empty), as(owner), 1],
      ["an emit directory that does not exist", ["--emit-sql", join(missing, "x.sql")], as(owner), 1],
      ["neither mode", ["--label", "first"], as(owner), 64],
      ["both modes", at(root, "--emit-sql", join(dir, "x.sql")), as(owner), 64],
      ["an unknown flag", at(root, "--force"), as(owner), 64],
      ["a repeated flag", at(root, "--label", "first", "--label", "first"), as(owner), 64],
      ["a flag without its value", at(root, "--label"), as(owner), 64],
      ...["First", "a_b", "x".repeat(33), "é", "-".repeat(40)].map((l): [string, string[], Env, number] => [`--label ${l}`, at(root, "--label", l), as(owner), 64]),
      ["--now that is not epoch ms", at(root, "--now", "soon"), as(owner), 64],
      ["--now before the plausible range", at(root, "--now", "1"), as(owner), 64],
      ["--now after the wall clock", at(root, "--now", String(Date.now() + 60 * MIN)), as(owner), 64],
    ];
    for (const [what, args, env, code] of cases) {
      const r = await run(args, env);
      needles.push(...bad.map((b) => b.trim()));
      expect([what, r.code, r.out]).toEqual([what, code, ""]);
      expect([what, [missing, empty, root, dir, "soon", "First", "a_b", "xxxxxx", "------"].filter((v) => r.err.includes(v))]).toEqual([what, []]);
      if (code === 64) expect(r.err).toContain("64 usage");
    }
    expect([existsSync(missing), readdirSync(dir)]).toEqual([false, []]);
    expect(await state(root)).toEqual(before);
  });

  it("G2: a Discord ID in argv, positional or as an ID-like flag (any case, with or without =value), is usage in both modes: exit 64, nothing written, no file, no digits echoed", { timeout: 0 }, async () => {
    const root = await migrated();
    const dir = tempDir();
    const before = await state(root);
    const ids = [fakeSnowflake(), `1${"0".repeat(16)}`, `9${"1".repeat(19)}`];
    for (const id of ids) {
      needles.push(id);
      const tokens = [[id], ["--owner-discord-id", id], [`--discord-id=${id}`], ["--owner-id", id], ["--ID", id], [`--Owner-Discord-Id=${id}`], ["--id"], ["--label", id]];
      for (const mode of [["--persist-root", root], ["--emit-sql", join(dir, "x.sql")]]) {
        for (const t of tokens) for (const env of id === ids[0] ? [as(owner), { HUB_LOOKUP_KEY: key }] : [as(owner)]) {
          const r = await run([...mode, ...t], env);
          expect([t, r.code, r.out]).toEqual([t, 64, ""]);
          expect(r.err).toContain("a Discord ID is never an argument: set HUB_BOOTSTRAP_OWNER_DISCORD_ID in the environment");
        }
      }
    }
    expect(readdirSync(dir)).toEqual([]);
    expect(await state(root)).toEqual(before);
  });

  it("harness: withD1 reruns fn on a fresh miniflare only for a dropped socket, at most 3 runs; any other error is thrown at once", { timeout: 0 }, async () => {
    const root = await migrated();
    const reset = () => new TypeError("fetch failed", { cause: new Error("read ECONNRESET") });
    let n = 0;
    expect(await withD1(root, async (p) => (++n < 2 ? Promise.reject(reset()) : (await p.members.prepare("SELECT 1 AS one").all()).results))).toEqual([{ one: 1 }]);
    expect(n).toBe(2);
    for (const [what, e, runs] of [["a reset every time", reset(), 3], ["a D1 error", new TypeError("fetch failed", { cause: new Error("D1_ERROR: no such table") }), 1], ["not a fetch", new Error("read ECONNRESET"), 1]] as const) {
      n = 0;
      await expect(withD1(root, () => (n++, Promise.reject(e)))).rejects.toBe(e);
      expect([what, n]).toEqual([what, runs]);
    }
  });

  it("operator-only: no route; the script is the only code file outside src/db/queries.ts that names guildInsert", () => {
    const code = [...["src", "discord", "scripts", "web", "formats"].flatMap((d) => filesUnder(join(ROOT, d))), ...readdirSync(ROOT).filter((f) => /\.(ts|mjs|js|jsonc)$/.test(f)).map((f): [string, string] => [join(ROOT, f), readFileSync(join(ROOT, f), "utf8")])];
    expect(code.filter(([, text]) => text.includes("guildInsert")).map(([p]) => relative(ROOT, p).replaceAll("\\", "/")).sort()).toEqual(["scripts/bootstrap-guild.mjs", "src/db/queries.ts"]);
    expect(code.filter(([, text]) => text.includes("bootstrap-guild")).map(([p]) => relative(ROOT, p).replaceAll("\\", "/"))).toEqual(["scripts/bootstrap-guild.mjs"]);
  });

  it("I: the runbook names the script, both modes, both env vars, the exit codes, rule 18, the shell-history step, unverified and H-11; the MODULE line sits directly above the pinned last line", () => {
    const [runbook, module] = ["runbook.md", "MODULE.md"].map((f) => readFileSync(join(ROOT, "docs", f), "utf8"));
    const section = (runbook ?? "").slice((runbook ?? "").indexOf("## 6. "), (runbook ?? "").indexOf("## 7. "));
    for (const s of ["scripts/bootstrap-guild.mjs", "--persist-root", "--emit-sql", "--allow-additional-guild", "HUB_LOOKUP_KEY", "HUB_BOOTSTRAP_OWNER_DISCORD_ID", "read -rs", "shell history",
      "rule 18", "unverified", "H-11", "0600", "exit 0", "exit 2", "exit 64", "exit 1", "/v1/login/start", "pair", "no raw Discord ID", "delete"]) expect([s, section.toLowerCase().includes(s.toLowerCase())]).toEqual([s, true]);
    const lines = (module ?? "").trimEnd().split("\n");
    expect(lines.at(-2)).toMatch(/^- 2026-12-10 \(hub-h-operator-bootstrap\): .*scripts\/bootstrap-guild\.mjs.*not a route.*H-11/);
    expect(lines.filter((l) => l.startsWith("- 2026-12-10 (hub-h-operator-bootstrap)"))).toHaveLength(1);
    expect(lines.at(-1)).toMatch(/^- 2026-12-09 \(hub-h-restore-replay-entry\): /);
  });
});
