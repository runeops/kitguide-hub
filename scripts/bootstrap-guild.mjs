#!/usr/bin/env node
// Operator bootstrap (docs/runbook.md section 6; usage and exit codes in USAGE): the first guild and its owner, and for
// the H-11 rehearsal at most one more, in a LOCAL members D1 persisted under --persist-root. Not a route; no wrangler, no
// migration, the forget-log D1 is not opened. The owner's Discord ID and the lookup key come from the environment only and
// are never printed or written; HUB_DATA_KEY is not used. Guild id: the first 16 bytes of HMAC-SHA-256 under the lookup
// key over "kitguide-hub/bootstrap-guild/v1\0" + label; the label is used nowhere else. A root without the members D1
// file is refused before miniflare is imported (it never creates a D1). The pre-read only picks a reason; the ONLY write
// is ONE db.batch (the cap assertion, guildInsert, memberEnroll with the login hash only (MODULE rule 5), two auditInsert)
// whose in-write refusals are constraint failures that abort it (the guild primary key, the cap's NULL status).
import { createHmac } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ConfigError, importHubKeys, lookupHash } from "../src/crypto/at-rest.ts";
import { fromBase64, newHubId, randomBytes } from "../src/crypto/encoding.ts";
import { MAX_LIMIT, Tenant } from "../src/db/tenant.ts";
import { fixedClock, isPlausibleNow } from "../src/time.ts";

const USAGE = [
  "usage: node scripts/bootstrap-guild.mjs --persist-root <dir> [--label <label>] [--allow-additional-guild] [--now <epoch-ms>]",
  "env: HUB_LOOKUP_KEY, HUB_BOOTSTRAP_OWNER_DISCORD_ID (the owner's Discord ID; never an argument). --label: a-z, 0-9 and -, at most 32.",
  "exit: 0 created or unchanged, 2 existing guilds or another owner (stop and ask), 64 usage, 1 refused",
].join("\n");
const FLAGS = new Set(["--persist-root", "--label", "--allow-additional-guild", "--now"]);
export const EXIT = Object.freeze({ ok: 0, refused: 1, existing: 2, usage: 64 });
/** The members D1 file miniflare 4.20260730.0 persists for "local-members", or the older layout. */
const MEMBERS_FILES = [["c7dce174c7fe81b2d080d7a2105404b575df6a9beb314afd817eb80c7dacc4bf.sqlite"], ["local-members", "db.sqlite"]];
/** The cap assertion: at or above the cap it inserts a NULL status, which guild.status NOT NULL refuses (the batch aborts). */
const CAP_SQL = "INSERT INTO guild (guild_id, status, created_at) SELECT ?, NULL, ? WHERE (SELECT count(*) FROM guild) >= ?";

/**
 * Pure: the parsed arguments, or { error } (usage). An argv token holding 17 or more digits in a row, or an ID-like flag,
 * is refused first. No error text echoes a value.
 * @param {string[]} argv
 * @returns {{ persistRoot: string, label: string, cap: number, now: number | null } | { error: string }}
 */
export function parseArgs(argv) {
  if (argv.some((a) => /\d{17}/.test(a) || /^--?(owner-)?(discord-)?id(=|$)/i.test(a))) return { error: "the owner's Discord ID comes from HUB_BOOTSTRAP_OWNER_DISCORD_ID only" };
  /** @type {Map<string, string>} */
  const out = new Map();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (!FLAGS.has(a)) return { error: `unknown argument at position ${i + 1}` };
    if (out.has(a)) return { error: `${a} is repeated` };
    const v = a === "--allow-additional-guild" ? "" : argv[++i];
    if (v === undefined || v.startsWith("--") || (v === "" && a !== "--allow-additional-guild")) return { error: `${a} needs a value` };
    out.set(a, v);
  }
  const [persistRoot, label, now] = [out.get("--persist-root"), out.get("--label") ?? "first", out.get("--now")];
  if (persistRoot === undefined) return { error: "--persist-root is required" };
  if (!/^[a-z0-9-]{1,32}$/.test(label)) return { error: "--label must be 1 to 32 of a-z, 0-9 and -" };
  if (now !== undefined && !(/^\d{1,15}$/.test(now) && isPlausibleNow(Number(now)))) return { error: "--now must be plausible epoch milliseconds" };
  return { persistRoot, label, cap: out.has("--allow-additional-guild") ? 2 : 1, now: now === undefined ? null : Number(now) };
}

/** @typedef {import("../src/db/d1.ts").D1Database} D1Database */
/** @typedef {{ guildId: string, loginHash: Uint8Array, cap: number, now: number }} Inputs */
/** @typedef {{ code: number, out?: { created: boolean, ownerMemberId: string, guildStatus: string, guilds: number }, reason?: string }} Result */

/**
 * The decision for what the D1 already holds, or null (write). This label's guild: unchanged if its owner has this login
 * hash, else refused. Otherwise refused at or above the cap (another guild without the flag; never a third).
 * @param {Tenant} tenant @param {Inputs} inp @param {string[]} guilds
 * @returns {Promise<Result | null>}
 */
async function decide(tenant, inp, guilds) {
  const G = { guildId: inp.guildId };
  if (guilds.includes(inp.guildId)) {
    const owner = (await tenant.query(G, "memberFindByLogin", { discord_login_hmac: inp.loginHash })).rows[0];
    if (owner?.["role"] !== "owner") return { code: EXIT.existing, reason: "this label's guild exists with another owner, or its owner was forgotten" };
    const guildStatus = String((await tenant.query(G, "guildGet", {})).rows[0]?.["status"]);
    return { code: EXIT.ok, out: { created: false, ownerMemberId: String(owner["member_id"]), guildStatus, guilds: guilds.length } };
  }
  if (guilds.length >= 2) return { code: EXIT.existing, reason: "2 guilds exist, the most this script allows" };
  if (guilds.length >= inp.cap) return { code: EXIT.existing, reason: "another guild exists; a second needs --allow-additional-guild" };
  return null;
}

/**
 * The pre-read decision on `guilds` (the guild ids the caller read), then the one batch, then on failure a fresh read.
 * @param {D1Database} db @param {Inputs} inp @param {string[]} guilds
 * @returns {Promise<Result>}
 */
export async function bootstrap(db, inp, guilds) {
  const tenant = new Tenant(db, fixedClock(inp.now));
  const pre = await decide(tenant, inp, guilds);
  if (pre) return pre;
  const ownerMemberId = newHubId();
  /** @type {D1Database} The members D1 whose one batch starts with the cap assertion. */
  const capped = { prepare: (sql) => db.prepare(sql), batch: (stmts) => db.batch([db.prepare(CAP_SQL).bind(inp.guildId, inp.now, inp.cap), ...stmts]) };
  try {
    await new Tenant(capped, fixedClock(inp.now)).batch({ guildId: inp.guildId, memberId: ownerMemberId }, [
      ["guildInsert", { status: "active", created_at: inp.now }],
      ["memberEnroll", { role: "owner", status: "active", discord_login_hmac: inp.loginHash, created_at: inp.now, updated_at: inp.now }],
      ["auditInsert", { at: inp.now, actor_member_id: null, action: "guild_create", subject_member_id: null }],
      ["auditInsert", { at: inp.now, actor_member_id: ownerMemberId, action: "member_enroll", subject_member_id: ownerMemberId }],
    ]);
  } catch {
    return (await decide(tenant, inp, await tenant.guildPage(null, MAX_LIMIT))) ?? { code: EXIT.refused, reason: "the write failed; nothing was written" };
  }
  return { code: EXIT.ok, out: { created: true, ownerMemberId, guildStatus: "active", guilds: (await tenant.guildPage(null, MAX_LIMIT)).length } };
}

/** The exit code. @param {string[]} argv @param {Record<string, string | undefined>} env @param {() => number} clockNow read once */
export async function main(argv, env, clockNow) {
  const args = parseArgs(argv);
  const wall = clockNow();
  const usage = "error" in args ? args.error : args.now !== null && args.now > wall ? "--now may not be after the wall clock" : null;
  if (usage !== null || "error" in args) {
    console.error(`bootstrap-guild: ${usage}\n${USAGE}`);
    return EXIT.usage;
  }
  /** @type {import("miniflare").Miniflare | undefined} */
  let mf;
  try {
    const key = env["HUB_LOOKUP_KEY"];
    const keys = await importHubKeys({ HUB_DATA_KEY: Buffer.from(randomBytes(32)).toString("base64"), HUB_LOOKUP_KEY: key });
    const ownerId = env["HUB_BOOTSTRAP_OWNER_DISCORD_ID"] ?? "";
    if (!/^[1-9][0-9]{16,19}$/.test(ownerId)) throw new ConfigError("HUB_BOOTSTRAP_OWNER_DISCORD_ID must be 17 to 20 digits");
    const dir = join(args.persistRoot, "miniflare-D1DatabaseObject");
    if (!MEMBERS_FILES.some((f) => existsSync(join(dir, ...f)))) throw new ConfigError("the persist root holds no members D1 (this script never creates one)");
    const now = args.now ?? wall;
    const guildId = createHmac("sha256", fromBase64(key) ?? new Uint8Array()).update(`kitguide-hub/bootstrap-guild/v1\0${args.label}`, "utf8").digest().subarray(0, 16).toString("hex");
    const inp = { guildId, loginHash: await lookupHash(keys, "discord-login", ownerId), cap: args.cap, now };
    const { Miniflare } = await import("miniflare");
    mf = new Miniflare({ modules: true, script: "export default { fetch() { return new Response(null, { status: 404 }); } };", d1Databases: { members: "local-members" }, d1Persist: args.persistRoot });
    /** @type {D1Database} */
    const db = /** @type {any} */ (await mf.getD1Database("members"));
    const t = new Tenant(db, fixedClock(now));
    /** The migrated check, one read of guild, member AND audit (declared statements only): a missing table is unmigrated. */
    const [guilds] = await Promise.all([t.guildPage(null, MAX_LIMIT), t.query({ guildId }, "memberFindByLogin", { discord_login_hmac: inp.loginHash }), t.query({ guildId }, "auditListGuild", { limit: 1 })]).catch((/** @type {unknown} */ e) => {
      throw String(e).includes("no such table") ? new ConfigError("the members D1 is not migrated") : e;
    });
    const r = await bootstrap(db, inp, guilds);
    if (r.out) console.log(JSON.stringify({ mode: "persisted", created: r.out.created, guildId, ownerMemberId: r.out.ownerMemberId, guildStatus: r.out.guildStatus, guilds: r.out.guilds }));
    else console.error(`bootstrap-guild: refused${r.code === EXIT.existing ? " (stop and ask)" : ""}: ${r.reason}`);
    return r.code;
  } catch (e) {
    console.error(`bootstrap-guild: refused: ${e instanceof ConfigError ? e.message.replace(/^hub not configured: /, "") : "error"}`);
    return EXIT.refused;
  } finally {
    await mf?.dispose();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2), process.env, () => Date.now());
}
