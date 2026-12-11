// Operator bootstrap (scripts/bootstrap-guild.mjs): the first guild and its owner, and for the rehearsal a second guild,
// in a LOCAL persisted members D1 (miniflare d1Persist), run as a child process. One db.batch; every refusal inside it
// is a constraint failure; a root without a members D1 is refused before miniflare opens. The owner then signs in and
// pairs through handle() with the fake Discord provider. Keys, Discord IDs and labels are synthetic, made at run time;
// wrong-key and refusal runs touch local test data only. No output may hold a key, Discord ID, stored hash or label.
import { execFileSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { Miniflare } from "miniflare";
import { afterEach, describe, expect, it } from "vitest";
import { applyMigrations, MIGRATION_DIRS } from "../../scripts/apply-migrations.mjs";
import { bootstrap } from "../../scripts/bootstrap-guild.mjs";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toBase64Url, toHex } from "../../src/crypto/encoding.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { Tenant } from "../../src/db/tenant.ts";
import { memberForgetCalls } from "../../src/forget/member.ts";
import { fixedClock } from "../../src/time.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { randomAlnum, ROOT, tempDir } from "../helpers.ts";
import { b64Key, callbackRequest, findLeaks, openHub, post, TestDevice } from "../helpers-hub.ts";
import { captureMembers } from "../helpers-snapshot.ts";

const SCRIPT = join(ROOT, "scripts/bootstrap-guild.mjs");
const NOW = Math.floor((Date.now() - 60 * 60_000) / 1000) * 1000;
const KEYS = ["mode", "created", "guildId", "ownerMemberId", "guildStatus", "guilds"];
type Env = Record<string, string>;
type Run = { code: number | null; out: string; err: string };
type Out = { mode: string; created: boolean; guildId: string; ownerMemberId: string; guildStatus: string; guilds: number };
type Who = { env: Env; key: string; owner: string; hash: Uint8Array };

/** Every value no stdout or stderr may contain: keys, owner IDs, login hashes (hex, HEX, base64, base64url), labels. */
const secrets: string[] = [];
const outputs: string[] = [];
afterEach(() => {
  const [texts, needles] = [outputs.splice(0), secrets.splice(0)];
  expect(findLeaks(texts, needles)).toEqual([]);
});

/** An operator environment: a lookup key (shared by `key`) and an owner Discord ID, and that ID's Worker login hash. */
async function who(key = b64Key(), owner = fakeSnowflake()): Promise<Who> {
  const hash = await lookupHash(await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: key }), "discord-login", owner);
  secrets.push(key, owner, toHex(hash), toHex(hash).toUpperCase(), Buffer.from(hash).toString("base64"), toBase64Url(hash));
  return { env: { HUB_LOOKUP_KEY: key, HUB_BOOTSTRAP_OWNER_DISCORD_ID: owner }, key, owner, hash };
}
/** The guild id the script must derive, computed independently here. */
const guildIdOf = (key: string, label: string) => createHmac("sha256", Buffer.from(key, "base64")).update(`kitguide-hub/bootstrap-guild/v1\0${label}`, "utf8").digest().subarray(0, 16).toString("hex");

/** The script, without blocking and with no timeout of its own (scripts/run-vitest.mjs bounds the run); env: PATH and `env` only. */
function run(args: string[], env: Env): Promise<Run> {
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
const go = (root: string, w: Who, extra: string[] = [], now = NOW) => run(["--persist-root", root, "--now", String(now), ...extra], w.env);
const body = (r: Run) => JSON.parse(r.out) as Out;
const created = async (root: string, w: Who, extra: string[] = []) => {
  const r = await go(root, w, extra);
  expect([r.code, r.err, body(r).created]).toEqual([0, "", true]);
  return body(r);
};

/** Both D1s persisted under `root`, as the hub's local copy holds them. */
async function withRoot<T>(root: string, fn: (members: D1Database, forgetLog: D1Database) => Promise<T>, d1Databases: Record<string, string> = { members: "local-members", forget_log: "local-forget-log" }): Promise<T> {
  const mf = new Miniflare({ modules: true, script: "export default { fetch() { return new Response(null, { status: 404 }); } };", d1Databases, d1Persist: root });
  try {
    return await fn((await mf.getD1Database("members").catch(() => null)) as never, (await mf.getD1Database("forget_log").catch(() => null)) as never);
  } finally {
    await mf.dispose();
  }
}
async function migratedRoot(): Promise<string> {
  const root = tempDir();
  await withRoot(root, async (m, f) => {
    await applyMigrations(m as never, MIGRATION_DIRS.members);
    await applyMigrations(f as never, MIGRATION_DIRS.forget_log);
  });
  return root;
}
const state = (root: string) => withRoot(root, async (m, f) => [await captureMembers(m), await captureMembers(f)]);
const rows = (root: string, sql: string) => withRoot(root, async (m) => (await m.prepare(sql).all()).results);
const count = async (root: string, table: string) => ((await rows(root, `SELECT count(*) AS n FROM ${table}`))[0] as { n: number }).n;
/** Every path under `dir` with its size (-1 for a directory), sorted. */
const listing = (dir: string) => readdirSync(dir, { recursive: true, withFileTypes: true })
  .map((e) => [relative(dir, join(e.parentPath, e.name)).replaceAll("\\", "/"), e.isFile() ? statSync(join(e.parentPath, e.name)).size : -1] as const).sort();
const refused = async (root: string, w: Who, extra: string[], code: number, before: unknown) => {
  const r = await go(root, w, extra);
  expect([extra, r.code, r.out]).toEqual([extra, code, ""]);
  expect(await state(root)).toEqual(before);
  return r;
};

describe("scripts/bootstrap-guild.mjs: create, re-run, second guild, refusals that write nothing", () => {
  it("A, B: a fresh migrated root gets one active guild, its owner (login hash only) and two audit rows of hub ids; the forget-log D1 is untouched; a re-run writes nothing", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const w = await who();
    const forgetLogBefore = (await state(root))[1];
    const r = await go(root, w);
    expect([r.code, r.err]).toEqual([0, ""]);
    const b = body(r);
    expect(Object.keys(b)).toEqual(KEYS);
    expect(b).toEqual({ mode: "persisted", created: true, guildId: guildIdOf(w.key, "first"), ownerMemberId: expect.stringMatching(/^[0-9a-f]{32}$/), guildStatus: "active", guilds: 1 });
    expect(await rows(root, "SELECT * FROM guild")).toEqual([{ guild_id: b.guildId, status: "active", created_at: NOW }]);
    expect(await rows(root, "SELECT guild_id, member_id, role, status, hex(discord_login_hmac) AS login, discord_id_enc, discord_id_hmac, role_connection_enc, created_at, updated_at FROM member")).toEqual([
      { guild_id: b.guildId, member_id: b.ownerMemberId, role: "owner", status: "active", login: toHex(w.hash).toUpperCase(), discord_id_enc: null, discord_id_hmac: null, role_connection_enc: null, created_at: NOW, updated_at: NOW },
    ]);
    expect(await rows(root, "SELECT * FROM audit ORDER BY audit_id")).toEqual([
      { audit_id: 1, guild_id: b.guildId, at: NOW, actor_member_id: null, action: "guild_create", subject_member_id: null },
      { audit_id: 2, guild_id: b.guildId, at: NOW, actor_member_id: b.ownerMemberId, action: "member_enroll", subject_member_id: b.ownerMemberId },
    ]);
    const [members, forgetLog] = await state(root);
    expect(Object.entries(members?.rows ?? {}).filter(([, v]) => v.length > 0).map(([t]) => t).sort()).toEqual(["audit", "d1_migrations", "guard_policy", "guild", "member"]);
    expect(forgetLog).toEqual(forgetLogBefore);

    const before = await state(root);
    for (const extra of [[], ["--allow-additional-guild"]]) {
      const again = await go(root, w, extra, NOW + 1000);
      expect([again.code, again.err, body(again)]).toEqual([0, "", { ...b, created: false }]);
    }
    expect(await state(root)).toEqual(before);
  });

  it("C, D: a second guild only with --allow-additional-guild, never a third; another owner for a label is refused; the same owner may own a second guild only with the flag", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const key = b64Key();
    const [a, b, c] = [await who(key), await who(key), await who(key)];
    const first = await created(root, a);
    let before = await state(root);
    for (const [w, extra] of [[b, ["--label", "second"]], [a, ["--label", "second"]], [b, []], [b, ["--allow-additional-guild"]]] as const) {
      expect((await refused(root, w, [...extra], 2, before)).err).toMatch(/^bootstrap-guild: refused \(stop and ask\): /);
    }
    const second = await created(root, a, ["--label", "second", "--allow-additional-guild"]);
    expect([second.guilds, second.guildId === first.guildId, second.ownerMemberId === first.ownerMemberId]).toEqual([2, false, false]);
    before = await state(root);
    for (const extra of [[], ["--allow-additional-guild"]]) {
      for (const w of [c, a]) await refused(root, w, ["--label", "third", ...extra], 2, before);
      await refused(root, c, ["--label", "second", ...extra], 2, before);
      expect(body(await go(root, a, extra))).toEqual({ ...first, created: false, guilds: 2 });
    }
    expect(await state(root)).toEqual(before);
    expect([await count(root, "guild"), await count(root, "member"), await count(root, "audit")]).toEqual([2, 2, 4]);
  });

  it("D2: after the owner is forgotten (the member forget calls), the same run is refused with exit 2 and the forgotten state is unchanged", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const w = await who();
    const b = await created(root, w);
    await withRoot(root, async (m) => {
      const keys = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: w.key });
      const t = NOW + 1000;
      await new Tenant(m, fixedClock(t)).batch({ guildId: b.guildId, memberId: b.ownerMemberId }, memberForgetCalls(b.ownerMemberId, t, await lookupHash(keys, "member-tombstone", b.ownerMemberId)));
    });
    const before = await state(root);
    expect(await count(root, "member")).toBe(0);
    for (const extra of [[], ["--allow-additional-guild"]]) await refused(root, w, extra, 2, before);
  });

  it("E: the owner logs in through handle() with the fake Discord provider, pairs a device and makes a signed owner request; the same Discord ID under the other guild finds no member", { timeout: 0 }, async () => {
    const hub = await openHub();
    try {
      secrets.push(hub.secrets.HUB_DATA_KEY);
      const root = await migratedRoot();
      const [owner, other] = [await who(hub.secrets.HUB_LOOKUP_KEY), await who(hub.secrets.HUB_LOOKUP_KEY)];
      const g1 = await created(root, owner);
      const g2 = await created(root, other, ["--label", "second", "--allow-additional-guild"]);
      await withRoot(root, async (m, f) => {
        const call = (req: Request) => hub.call(req, m, f);
        const login = async (guildId: string, discordId: string) => {
          const s = await call(post("/v1/login/start", { guild_id: guildId }, { "CF-Connecting-IP": "192.0.2.7" }));
          expect(s.status).toBe(200);
          const state = new URL(((await s.json()) as { authorize_url: string }).authorize_url).searchParams.get("state") ?? "";
          const cookie = /^__Host-kg_oauth=([^;]+);/.exec(s.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
          const cb = await call(callbackRequest({ code: hub.idp.consent(discordId, "identify").code, state }, cookie));
          return { status: cb.status, body: (await cb.json()) as Record<string, unknown> };
        };
        const cb = await login(g1.guildId, owner.owner);
        expect([cb.status, cb.body["member_id"], cb.body["status"]]).toEqual([200, g1.ownerMemberId, "active"]);
        const d = await TestDevice.create();
        const pair = await call(await hub.sign(d, g1.guildId, "POST", "/v1/devices/pair", { public_key: toBase64Url(d.publicKey), pairing_code: String(cb.body["pairing_code"]) }));
        expect(pair.status).toBe(201);
        expect((await call(await hub.sign(d, g1.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(201);
        // Cross-tenant: the first owner's Discord ID and device are nothing in the second guild.
        expect(await login(g2.guildId, owner.owner)).toEqual({ status: 403, body: { ok: false, error: "not_enrolled" } });
        expect((await call(await hub.sign(d, g2.guildId, "POST", "/v1/admin/invites", {}))).status).toBe(401);
        expect((await login(g2.guildId, other.owner)).body["member_id"]).toBe(g2.ownerMemberId);
      });
    } finally {
      await hub.dispose();
    }
  });
});

describe("scripts/bootstrap-guild.mjs: one batch; refusals inside it are constraint failures", () => {
  it("K: a trigger that aborts the member_enroll audit row fails the one batch: exit 1, no guild, member or audit row; without the trigger the retry succeeds", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const w = await who();
    await withRoot(root, (m) => m.prepare("CREATE TRIGGER test_abort_enroll BEFORE INSERT ON audit WHEN NEW.action = 'member_enroll' BEGIN SELECT RAISE(ABORT, 'test_abort'); END").run());
    const before = await state(root);
    const r = await refused(root, w, [], 1, before);
    expect(r.err).toBe("bootstrap-guild: refused: the write failed; nothing was written\n");
    expect([await count(root, "guild"), await count(root, "member"), await count(root, "audit")]).toEqual([0, 0, 0]);
    await withRoot(root, (m) => m.prepare("DROP TRIGGER test_abort_enroll").run());
    await created(root, w);
  });

  it("K2: the write step with a stale pre-read (no guilds) aborts on the guild primary key or on the cap assertion (NULL status): exit 2 (or unchanged), nothing written", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const key = b64Key();
    const [a, b, c] = [await who(key), await who(key), await who(key)];
    /** The write step on a stale pre-read, recording each failed batch's error. */
    const stale = (w: Who, label: string, cap: number) => withRoot(root, async (m) => {
      const errors: string[] = [];
      const batch = async (s: Parameters<D1Database["batch"]>[0]) => {
        try {
          return await m.batch(s);
        } catch (e) {
          errors.push(String(e));
          throw e;
        }
      };
      const db = { prepare: (sql: string) => m.prepare(sql), batch } as D1Database;
      return { ...(await bootstrap(db, { guildId: guildIdOf(key, label), loginHash: w.hash, cap, now: NOW }, [])), errors };
    });
    const first = await created(root, a);
    let before = await state(root);
    expect(await stale(b, "first", 2)).toMatchObject({ code: 2, errors: [expect.stringContaining("UNIQUE constraint failed: guild.guild_id")] });
    expect(await stale(a, "first", 2)).toMatchObject({ code: 0, out: { created: false, ownerMemberId: first.ownerMemberId, guilds: 1 }, errors: [expect.stringContaining("UNIQUE constraint failed: guild.guild_id")] });
    expect(await stale(b, "second", 1)).toMatchObject({ code: 2, errors: [expect.stringContaining("NOT NULL constraint failed: guild.status")] });
    expect(await state(root)).toEqual(before);
    await created(root, b, ["--label", "second", "--allow-additional-guild"]);
    before = await state(root);
    for (const cap of [1, 2]) {
      expect(await stale(c, "third", cap)).toMatchObject({ code: 2, errors: [expect.stringContaining("NOT NULL constraint failed: guild.status")] });
      expect(await stale(c, "first", cap)).toMatchObject({ code: 2, errors: [expect.stringContaining("NOT NULL constraint failed: guild.status")] });
    }
    expect(await state(root)).toEqual(before);
    expect(await count(root, "guild")).toBe(2);
  });

  it("K2: two real concurrent runs for different labels on a root with one guild (with the flag) never leave more than 2 guilds, each with one owner", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const key = b64Key();
    const [a, b, c] = [await who(key), await who(key), await who(key)];
    await created(root, a);
    const rs = await Promise.all([go(root, b, ["--label", "second", "--allow-additional-guild"]), go(root, c, ["--label", "third", "--allow-additional-guild"])]);
    for (const r of rs) expect([0, 1, 2]).toContain(r.code);
    const n = await count(root, "guild");
    expect([n >= 1 && n <= 2, await count(root, "member"), await count(root, "audit")]).toEqual([true, n, 2 * n]);
  });
});

describe("scripts/bootstrap-guild.mjs: refusals, usage, never creates a D1, privacy, docs", () => {
  it("G: refusals exit 1 and usage errors exit 64; nothing written or created, no migration applied, no value echoed", { timeout: 0 }, async () => {
    const [root, unmigrated, missing] = [await migratedRoot(), tempDir(), join(tempDir(), "absent")];
    await withRoot(unmigrated, (m) => m.prepare("SELECT 1").all());
    const w = await who();
    const [before, unmigratedBefore] = [await state(root), await state(unmigrated)];
    const at = (r: string, ...more: string[]) => ["--persist-root", r, "--now", String(NOW), ...more];
    const key = { HUB_LOOKUP_KEY: w.key };
    const cases: [string, string[], Env, number][] = [
      ["no HUB_LOOKUP_KEY", at(root), { HUB_BOOTSTRAP_OWNER_DISCORD_ID: w.owner }, 1],
      ["a malformed HUB_LOOKUP_KEY", at(root), { ...w.env, HUB_LOOKUP_KEY: `!${w.key.slice(1)}` }, 1],
      ["a short HUB_LOOKUP_KEY", at(root), { ...w.env, HUB_LOOKUP_KEY: w.key.slice(0, 40) }, 1],
      ["no owner ID", at(root), key, 1],
      ...[`${w.owner}x`, w.owner.slice(0, 16), `${w.owner}4321`, `0${w.owner.slice(1)}`, ` ${w.owner}`, `${w.owner}\n`, w.owner.replace(/\d/g, (d) => String.fromCharCode(0xff10 + Number(d)))]
        .map((id, i): [string, string[], Env, number] => [`malformed owner ID ${i}`, at(root), { ...key, HUB_BOOTSTRAP_OWNER_DISCORD_ID: id }, 1]),
      ["a persist root that does not exist", at(missing), w.env, 1],
      ["an unmigrated members D1", at(unmigrated), w.env, 1],
      ["no arguments", [], w.env, 64],
      ["no --persist-root", ["--label", "first"], w.env, 64],
      ["a flag without its value", ["--persist-root"], w.env, 64],
      ["an unknown flag", at(root, "--force"), w.env, 64],
      ["a repeated --label", at(root, "--label", "first", "--label", "second"), w.env, 64],
      ["a repeated --allow-additional-guild", at(root, "--allow-additional-guild", "--allow-additional-guild"), w.env, 64],
      ["a repeated --persist-root", [...at(root), "--persist-root", root], w.env, 64],
      ...["First", "a_b", "café", "x".repeat(33), "a b"].map((l, i): [string, string[], Env, number] => [`bad label ${i}`, at(root, "--label", l), w.env, 64]),
      ["--now that is not epoch ms", ["--persist-root", root, "--now", "soon"], w.env, 64],
      ["--now before the plausible range", ["--persist-root", root, "--now", "1"], w.env, 64],
      ["--now after the wall clock", ["--persist-root", root, "--now", String(Date.now() + 3_600_000)], w.env, 64],
    ];
    for (const [what, args, env, code] of cases) {
      const r = await run(args, env);
      expect([what, r.code, r.out]).toEqual([what, code, ""]);
      expect([what, [missing, unmigrated, root, "soon", "First", "a_b", "café", "xxxxxxxxxx"].filter((v) => r.err.includes(v))]).toEqual([what, []]);
      expect(r.err).toMatch(code === 64 ? /\nusage: node scripts\/bootstrap-guild\.mjs --persist-root <dir>/ : /^bootstrap-guild: refused: /);
    }
    expect(existsSync(missing)).toBe(false);
    expect([await state(root), await state(unmigrated)]).toEqual([before, unmigratedBefore]);
  });

  it("G5: a members D1 missing guild, member or audit is unmigrated (exit 1, nothing written), even when this label's guild and owner exist", { timeout: 0 }, async () => {
    const w = await who();
    const root = await migratedRoot();
    await created(root, w);
    await withRoot(root, (m) => m.prepare("DROP TABLE audit").run());
    const tables = { guild: "guild_id TEXT PRIMARY KEY, status TEXT NOT NULL, created_at INTEGER", member: "guild_id, member_id, role, status, discord_login_hmac", audit: "guild_id, at, actor_member_id, action, subject_member_id" };
    const partial = await Promise.all(Object.keys(tables).map(async (missing) => {
      const r = tempDir();
      await withRoot(r, (m) => m.batch(Object.entries(tables).filter(([t]) => t !== missing).map(([t, cols]) => m.prepare(`CREATE TABLE ${t} (${cols})`))));
      return r;
    }));
    for (const r of [root, ...partial]) {
      const res = await refused(r, w, [], 1, await state(r));
      expect(res.err).toBe("bootstrap-guild: refused: the members D1 is not migrated\n");
    }
  });

  it("G2: an owner ID in argv (positional, or an ID-like flag in any case, with or without =value) is usage: exit 64, nothing written, no digits echoed", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const w = await who();
    const before = await state(root);
    const id = w.owner;
    for (const extra of [[id], ["--owner-discord-id", id], [`--discord-id=${id}`], ["--OWNER-ID", id], ["--id"], [`--Id=${id}`], ["--Discord-Id"], ["--label", id], [`x${id}`]]) {
      for (const args of [["--persist-root", root, ...extra], [...extra, "--persist-root", root]]) {
        const r = await run(args, w.env);
        expect([extra, r.code, r.out]).toEqual([extra, 64, ""]);
        expect(r.err).toMatch(/^bootstrap-guild: the owner's Discord ID comes from HUB_BOOTSTRAP_OWNER_DISCORD_ID only\n/);
        expect(r.err).not.toMatch(/\d{3,}/);
      }
    }
    expect(await state(root)).toEqual(before);
  });

  it("G3: an existing empty root, and a root with files and a forget-log D1 but no members D1, are refused before miniflare opens: exit 1, the listing (paths and sizes) unchanged", { timeout: 0 }, async () => {
    const [empty, other] = [tempDir(), tempDir()];
    await withRoot(other, async (_m, f) => applyMigrations(f as never, MIGRATION_DIRS.forget_log), { forget_log: "local-forget-log" });
    writeFileSync(join(other, "notes.txt"), "unrelated");
    const w = await who();
    for (const root of [empty, other]) {
      const before = listing(root);
      const r = await go(root, w);
      expect([r.code, r.out, r.err]).toEqual([1, "", "bootstrap-guild: refused: the persist root holds no members D1 (this script never creates one)\n"]);
      expect(listing(root)).toEqual(before);
    }
    expect(listing(empty)).toEqual([]);
  });

  it("G4: --emit-sql is an unknown argument: exit 64, no file created, nothing written", { timeout: 0 }, async () => {
    const root = await migratedRoot();
    const w = await who();
    const [before, file] = [await state(root), join(tempDir(), "bootstrap.sql")];
    for (const args of [["--emit-sql", file], ["--persist-root", root, "--emit-sql", file], ["--persist-root", root, `--emit-sql=${file}`], ["--persist-root", root, "--emit-sql"]]) {
      const r = await run(args, w.env);
      expect([args, r.code, r.out]).toEqual([args, 64, ""]);
    }
    expect(existsSync(file)).toBe(false);
    expect(await state(root)).toEqual(before);
  });

  it("H2: a distinctive label is in no output, D1 row, persisted file or repo file; the JSON has no label key", { timeout: 0 }, async () => {
    const label = `lbl-${randomAlnum(16, "abcdefghijklmnopqrstuvwxyz0123456789")}`;
    secrets.push(label);
    const root = await migratedRoot();
    const w = await who();
    const b = await created(root, w, ["--label", label]);
    expect([Object.keys(b), b.guildId]).toEqual([KEYS, guildIdOf(w.key, label)]);
    expect(JSON.stringify(await state(root))).not.toContain(label);
    const files = listing(root).filter(([, size]) => size >= 0).map(([p]) => readFileSync(join(root, p)));
    expect(files.length).toBeGreaterThan(0);
    expect(files.filter((buf) => buf.includes(label))).toEqual([]);
    const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8" }).split("\0").filter((f) => f && existsSync(join(ROOT, f)));
    expect(tracked.filter((f) => readFileSync(join(ROOT, f)).includes(label))).toEqual([]);
  });

  it("operator-only: the script is the only non-test file outside src/db/queries.ts naming guildInsert; its one raw SQL statement is the cap assertion; no file-writing path, no forget_log binding", () => {
    const files = ["src", "discord", "scripts", "web"].flatMap((d) => readdirSync(join(ROOT, d), { recursive: true, encoding: "utf8" }).map((f) => `${d}/${f.replaceAll("\\", "/")}`)).filter((f) => /\.(ts|mjs|js)$/.test(f));
    expect(files.filter((f) => readFileSync(join(ROOT, f), "utf8").includes("guildInsert")).sort()).toEqual(["scripts/bootstrap-guild.mjs", "src/db/queries.ts"]);
    const src = readFileSync(SCRIPT, "utf8");
    expect([...src.matchAll(/["'`]\s*((?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|PRAGMA|REPLACE|WITH|ALTER)\s[^"'`]*)["'`]/gi)].map((m) => m[1])).toEqual([
      "INSERT INTO guild (guild_id, status, created_at) SELECT ?, NULL, ? WHERE (SELECT count(*) FROM guild) >= ?",
    ]);
    expect(src.match(/writeFile|appendFile|createWriteStream|OR IGNORE|NOT EXISTS|sqlite_master|\.exec\(|forget_log\s*:|emit|process\.argv\.(?!slice\(2\))/gi)).toBeNull();
  });

  it("I: docs: the runbook subsection covers the local persisted path only; the MODULE Changes line sits directly above the pinned restore-replay entry", () => {
    const [runbook, module] = ["runbook.md", "MODULE.md"].map((f) => readFileSync(join(ROOT, "docs", f), "utf8"));
    const six = (runbook ?? "").slice((runbook ?? "").indexOf("## 6. First deploy, frozen"), (runbook ?? "").indexOf("## 7."));
    const sub = six.slice(six.indexOf("First guild and owner (the operator)"), six.indexOf("4. Only when every check passes"));
    expect(six.indexOf("3. Smoke checks")).toBeLessThan(six.indexOf("First guild and owner (the operator)"));
    for (const s of ["node scripts/bootstrap-guild.mjs --persist-root <persist-root>", "--allow-additional-guild", "HUB_LOOKUP_KEY", "read -rs HUB_BOOTSTRAP_OWNER_DISCORD_ID", "export HUB_BOOTSTRAP_OWNER_DISCORD_ID",
      "shell history", "never creates one", "At most 2 guilds", "rule 18", "`0` created or unchanged", "`2`", "`64`", "`1`", "guildId", "ownerMemberId", "pair a device"]) expect([s, sub.includes(s)]).toEqual([s, true]);
    for (const s of ["--emit-sql", "wrangler", "0600", "section 5", "--remote", ".sql"]) expect([s, sub.includes(s)]).toEqual([s, false]);
    const lines = (module ?? "").trimEnd().split("\n");
    expect(lines.at(-1)).toMatch(/^- 2026-12-09 \(hub-h-restore-replay-entry\): /);
    const [resync = -1, persisted = -1] = [/^- 2026-12-10 \(hub-h-kitguide-resync; docs only\): /, /^- 2026-12-\d\d \(hub-h-bootstrap-persisted\): .*`scripts\/bootstrap-guild\.mjs`/].map((re) => lines.findIndex((l) => re.test(l)));
    expect([resync >= 0, resync < persisted, persisted < lines.length - 1]).toEqual([true, true, true]);
    expect(lines.filter((l) => l.includes("(hub-h-bootstrap-persisted)"))).toHaveLength(1);
  });
});
