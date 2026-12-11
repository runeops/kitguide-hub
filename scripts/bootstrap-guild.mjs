#!/usr/bin/env node
// Operator bootstrap of a guild and its owner (unified plan Hub item #4; docs/runbook.md section 6). Nothing else
// creates a guild or an owner: no route may (test/unit/queries.test.ts). It is not a route: nothing reaches it over
// HTTP, the Worker's cron is untouched, and it never connects to Cloudflare or runs wrangler.
//   node scripts/bootstrap-guild.mjs (--persist-root <dir> | --emit-sql <file>) [--label <label>] [--allow-additional-guild] [--now <epoch-ms>]
// Env: HUB_LOOKUP_KEY and HUB_BOOTSTRAP_OWNER_DISCORD_ID (17 to 20 digits), never argv: an ID-like argument is usage.
// Neither is printed, logged or written; HUB_DATA_KEY is not used (importHubKeys gets a throwaway in-memory value).
// One batch of declared statements: guildInsert (active), memberEnroll (owner, active, the "discord-login" keyed hash
// only: no raw or encrypted Discord ID, MODULE rule 5 / D-025), and the guild_create and member_enroll audit rows.
// The guild id is a keyed HMAC of the label (default "first"), so a re-run collides on it and writes nothing. The label
// is used only inside that HMAC: never printed, logged or written. At most 2 guilds in total (the rehearsal's two).
// --persist-root: the local members D1 miniflare keeps under <dir> (forget_log is never touched; no migration applied).
// --emit-sql: the same rows as SQL in a new 0600 file outside the repository, for the operator to apply to the live
// D1 (unverified, an H-11 line item). Both modes write the same guarded inserts (guarded): a file converges when
// re-applied after a partial failure and holds the cap and owner refusals as no-ops; a persisted batch holds the cap
// against a concurrent run; neither ever re-adds a forgotten owner.
// Output: one JSON object {mode, created, guildId, ownerMemberId, guildStatus, guilds}. Exit codes: 0 created or
// unchanged; 2 refused, existing guilds or another owner (stop and ask); 64 usage; 1 refused (anything else).
import { createHmac } from "node:crypto";
import { closeSync, existsSync, fchmodSync, openSync, realpathSync, writeSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { SNOWFLAKE_RE } from "../src/auth/discord.ts";
import { ConfigError, importHubKeys, lookupHash } from "../src/crypto/at-rest.ts";
import { fromBase64, newHubId, randomBytes, toHex } from "../src/crypto/encoding.ts";
import { QUERIES } from "../src/db/queries.ts";
import { Tenant } from "../src/db/tenant.ts";
import { fixedClock, isPlausibleNow } from "../src/time.ts";

const USAGE = [
  "usage: node scripts/bootstrap-guild.mjs (--persist-root <dir> | --emit-sql <file>) [--label <label>] [--allow-additional-guild] [--now <epoch-ms>]",
  "env: HUB_LOOKUP_KEY and HUB_BOOTSTRAP_OWNER_DISCORD_ID (required; never arguments). --label: [a-z0-9-]{1,32}, default first.",
  "exit: 0 created or unchanged, 2 refused: existing guilds or another owner (stop and ask), 64 usage, 1 refused",
].join("\n");
const VALUED = new Set(["--persist-root", "--emit-sql", "--label", "--now"]);
const ID_FLAG = /^--(owner-discord-id|discord-id|owner-id|id)(=|$)/i;
const LABEL_RE = /^[a-z0-9-]{1,32}$/;
export const MAX_GUILDS = 2;
export const EXIT = Object.freeze({ ok: 0, refused: 1, conflict: 2, usage: 64 });
const REPO = fileURLToPath(new URL("..", import.meta.url));

class Refusal extends Error {
  /** @param {number} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/**
 * Pure: the parsed arguments, or { error } (usage). An ID-like token (17 or more digits anywhere, or a flag named like
 * a Discord ID, with or without =value, any case) is refused before anything else. No error text echoes a value.
 * @param {string[]} argv
 * @returns {{ persistRoot: string | null, emitSql: string | null, label: string, allowAdditional: boolean, now: number | null } | { error: string }}
 */
export function parseArgs(argv) {
  if (argv.some((a) => /\d{17,}/.test(a) || ID_FLAG.test(a))) return { error: "a Discord ID is never an argument: set HUB_BOOTSTRAP_OWNER_DISCORD_ID in the environment" };
  /** @type {Record<string, string>} */
  const v = {};
  let allowAdditional = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (a === "--allow-additional-guild" && !allowAdditional) {
      allowAdditional = true;
      continue;
    }
    if (!VALUED.has(a) || Object.hasOwn(v, a)) return { error: `unknown or repeated argument at position ${i + 1}` };
    const value = argv[++i];
    if (!value || value.startsWith("--")) return { error: `${a} needs a value` };
    v[a] = value;
  }
  const [persistRoot, emitSql, label, now] = [v["--persist-root"] ?? null, v["--emit-sql"] ?? null, v["--label"] ?? "first", v["--now"] ?? null];
  if ((persistRoot === null) === (emitSql === null)) return { error: "give exactly one of --persist-root and --emit-sql" };
  if (!LABEL_RE.test(label)) return { error: "--label must be 1 to 32 of a-z, 0-9 and -" };
  if (now !== null && !(/^\d{1,15}$/.test(now) && isPlausibleNow(Number(now)))) return { error: "--now must be plausible epoch milliseconds" };
  return { persistRoot, emitSql, label, allowAdditional, now: now === null ? null : Number(now) };
}

/** Pure: the guild id for `label`: hex of the first 16 bytes of HMAC-SHA-256 under the lookup key bytes. @param {Uint8Array} key @param {string} label */
export const guildIdFor = (key, label) => createHmac("sha256", key).update(`kitguide-hub/bootstrap-guild/v1\0${label}`, "utf8").digest().subarray(0, 16).toString("hex");

/** The emit target's real path (the parent's realpath plus the name); usage if it is inside the repository tree. @param {string} file */
function emitTarget(file) {
  const parent = dirname(resolve(file));
  if (!existsSync(parent)) throw new Refusal(EXIT.refused, "the --emit-sql directory does not exist");
  const target = join(realpathSync(parent), basename(resolve(file)));
  const rel = relative(realpathSync(REPO), target);
  if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) throw new Refusal(EXIT.usage, "--emit-sql must be outside the repository tree (it could be committed)");
  return target;
}

/** @typedef {import("../src/db/d1.ts").D1Database} D1Database */

/** The members D1 persisted under `root` (forget_log is not opened). @param {string} root */
async function openMembers(root) {
  if (!existsSync(root)) throw new Refusal(EXIT.refused, "persist root not found");
  const { Miniflare } = await import("miniflare");
  const mf = new Miniflare({ modules: true, script: "export default { fetch() { return new Response(null, { status: 404 }); } };", d1Databases: { members: "local-members" }, d1Persist: root });
  /** @type {D1Database} */
  const members = /** @type {any} */ (await mf.getD1Database("members"));
  return { members, dispose: () => mf.dispose() };
}

/** @param {D1Database} db */
async function requireMigrated(db) {
  const row = (await db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN ('guild', 'member', 'audit')").all()).results[0];
  if (!row || row["n"] !== 3) throw new Refusal(EXIT.refused, "members D1 is not migrated");
}

/**
 * The rows, as declared calls on the new guild's context (rendered guarded by `guarded`).
 * @param {{ ownerMemberId: string, loginHmac: Uint8Array, now: number }} r
 * @returns {import("../src/db/tenant.ts").Call[]}
 */
const calls = (r) => [
  ["guildInsert", { status: "active", created_at: r.now }],
  ["memberEnroll", { role: "owner", status: "active", discord_login_hmac: r.loginHmac, created_at: r.now, updated_at: r.now }],
  ["auditInsert", { at: r.now, actor_member_id: null, action: "guild_create", subject_member_id: null }],
  ["auditInsert", { at: r.now, actor_member_id: r.ownerMemberId, action: "member_enroll", subject_member_id: r.ownerMemberId }],
];

/** Pure: one SQL literal (text, integer, NULL, or a blob as X'..'). @param {unknown} v */
function literal(v) {
  if (v === null) return "NULL";
  if (v instanceof Uint8Array) return `X'${toHex(v)}'`;
  if (Number.isSafeInteger(v)) return String(v);
  if (typeof v === "string" && /^[a-z0-9_]*$/.test(v)) return `'${v}'`;
  throw new Error("emit: unexpected value");
}

/**
 * Pure: the rows as guarded statements, each correct on its own (no BEGIN or COMMIT: D1 file execution may refuse them).
 * Each declared INSERT's own SQL becomes INSERT ... SELECT <literals> WHERE <guard>, so re-applied after a partial
 * failure they complete the rest and never duplicate a row. The guild goes in only while its id is free and fewer than
 * `cap` guilds exist (checked inside the write, so a concurrent run cannot pass it too); the owner only into this run's
 * guild (its created_at) while that guild has no member and no audit row but guild_create (review 2 High: a forget
 * deletes the owner and its audit rows but leaves forget_complete, so a forgotten owner is never re-added); each audit
 * row only after its subject row, and once.
 * @param {string} guildId @param {{ ownerMemberId: string, loginHmac: Uint8Array, now: number }} r @param {number} cap
 */
export function guarded(guildId, r, cap) {
  const [g, m, now] = [literal(guildId), literal(r.ownerMemberId), literal(r.now)];
  const mine = `EXISTS (SELECT 1 FROM guild WHERE guild_id = ${g} AND created_at = ${now})`;
  const guards = [
    `NOT EXISTS (SELECT 1 FROM guild WHERE guild_id = ${g}) AND (SELECT count(*) FROM guild) < ${literal(cap)}`,
    `${mine} AND NOT EXISTS (SELECT 1 FROM member WHERE guild_id = ${g}) AND NOT EXISTS (SELECT 1 FROM audit WHERE guild_id = ${g} AND action <> 'guild_create')`,
    `${mine} AND NOT EXISTS (SELECT 1 FROM audit WHERE guild_id = ${g} AND action = 'guild_create')`,
    `EXISTS (SELECT 1 FROM member WHERE guild_id = ${g} AND member_id = ${m}) AND NOT EXISTS (SELECT 1 FROM audit WHERE guild_id = ${g} AND action = 'member_enroll' AND subject_member_id = ${m})`,
  ];
  const ctx = { guild_id: guildId, member_id: r.ownerMemberId };
  return calls(r).map(([name, params], k) => {
    /** @type {Record<string, unknown>} */
    const values = { ...ctx, ...params };
    let i = 0;
    const binds = QUERIES[name].binds;
    const select = QUERIES[name].sql.replace(/ VALUES \((.*)\)$/, " SELECT $1");
    if (select === QUERIES[name].sql) throw new Error("emit: unexpected statement");
    return `${select.replace(/\?/g, () => literal(values[binds[i++] ?? ""]))} WHERE ${guards[k]}`;
  });
}

/** Pure: the guarded statements as a SQL file. @param {string} guildId @param {{ ownerMemberId: string, loginHmac: Uint8Array, now: number }} r @param {number} cap */
export function renderSql(guildId, r, cap) {
  const head = [
    "-- kitguide-hub: a guild and its owner, from scripts/bootstrap-guild.mjs. Apply to the members D1 only.",
    "-- Written without reading any D1, so every insert is guarded: re-applying it (also after a partial failure) completes",
    `-- the rest and never duplicates a row; the guild is skipped if its id is taken or ${cap} guild(s) exist, the owner if`,
    "-- the guild was not made by this file or has a member or any activity. Check the result with the runbook's SELECT.",
    "-- Holds hub ids, the keyed login hash, status, role and times only. Delete this file after use.",
  ];
  return `${[...head, ...guarded(guildId, r, cap).map((s) => `${s};`)].join("\n")}\n`;
}

/** @param {string} file @param {string} text */
function writeNew(file, text) {
  let fd;
  try {
    fd = openSync(file, "wx", 0o600);
  } catch {
    throw new Refusal(EXIT.refused, "the --emit-sql file already exists or cannot be created (never overwritten)");
  }
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/**
 * The pre-read gives the refusals their reasons; the write is the guarded statements in one D1 batch (all or nothing),
 * so a run that lost a race to a concurrent one (review 2 Medium: both read one guild) inserts nothing and is refused.
 * @param {D1Database} db @param {Tenant} tenant @param {string} guildId @param {{ ownerMemberId: string, loginHmac: Uint8Array, now: number }} r @param {boolean} allowAdditional
 * @returns {Promise<{ created: boolean, ownerMemberId: string, guildStatus: string, guilds: number }>}
 */
export async function persist(db, tenant, guildId, r, allowAdditional) {
  const guilds = await tenant.guildPage(null, MAX_GUILDS + 1);
  if (guilds.includes(guildId)) {
    const owner = (await tenant.query({ guildId }, "memberFindByLogin", { discord_login_hmac: r.loginHmac })).rows.find((m) => m["role"] === "owner");
    if (!owner) throw new Refusal(EXIT.conflict, "this label's guild exists with another owner; nothing written. Stop and ask.");
    const status = (await tenant.query({ guildId }, "guildGet", {})).rows[0]?.["status"];
    return { created: false, ownerMemberId: String(owner["member_id"]), guildStatus: String(status), guilds: guilds.length };
  }
  if (guilds.length >= MAX_GUILDS) throw new Refusal(EXIT.conflict, `${guilds.length} guilds exist, the most allowed; nothing written. Stop and ask.`);
  if (guilds.length > 0 && !allowAdditional) throw new Refusal(EXIT.conflict, "another guild exists; nothing written. --allow-additional-guild permits a second (at most 2 in total). Stop and ask.");
  const written = await db.batch(guarded(guildId, r, allowAdditional ? MAX_GUILDS : 1).map((s) => db.prepare(s)));
  if (written[0]?.meta.changes !== 1) throw new Refusal(EXIT.conflict, "the guilds changed during this run (another run?); nothing written. Stop and ask.");
  return { created: true, ownerMemberId: r.ownerMemberId, guildStatus: "active", guilds: guilds.length + 1 };
}

/**
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @param {() => number} clockNow the wall clock, read once
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, env, clockNow) {
  /** @type {{ dispose(): Promise<void> } | undefined} */
  let d1;
  try {
    const args = parseArgs(argv);
    const wall = clockNow();
    if ("error" in args) throw new Refusal(EXIT.usage, args.error);
    if (args.now !== null && args.now > wall) throw new Refusal(EXIT.usage, "--now may not be after the wall clock");
    const target = args.emitSql === null ? null : emitTarget(args.emitSql);
    const keys = await importHubKeys({ HUB_DATA_KEY: Buffer.from(randomBytes(32)).toString("base64"), HUB_LOOKUP_KEY: env["HUB_LOOKUP_KEY"] });
    const ownerId = env["HUB_BOOTSTRAP_OWNER_DISCORD_ID"] ?? "";
    if (!SNOWFLAKE_RE.test(ownerId)) throw new Refusal(EXIT.refused, "HUB_BOOTSTRAP_OWNER_DISCORD_ID must be a Discord ID (17 to 20 digits)");
    const keyBytes = fromBase64(env["HUB_LOOKUP_KEY"]) ?? new Uint8Array(0);
    const guildId = guildIdFor(keyBytes, args.label);
    keyBytes.fill(0);
    const r = { ownerMemberId: newHubId(), loginHmac: await lookupHash(keys, "discord-login", ownerId), now: args.now ?? wall };
    /** @type {{ mode: string, created: boolean, guildId: string, ownerMemberId: string, guildStatus: string, guilds: number | null }} */
    let out;
    if (target !== null) {
      writeNew(target, renderSql(guildId, r, args.allowAdditional ? MAX_GUILDS : 1));
      out = { mode: "emit", created: true, guildId, ownerMemberId: r.ownerMemberId, guildStatus: "active", guilds: null };
    } else {
      const opened = await openMembers(args.persistRoot ?? "");
      d1 = opened;
      await requireMigrated(opened.members);
      const p = await persist(opened.members, new Tenant(opened.members, fixedClock(r.now)), guildId, r, args.allowAdditional);
      out = { mode: "persisted", created: p.created, guildId, ownerMemberId: p.ownerMemberId, guildStatus: p.guildStatus, guilds: p.guilds };
    }
    console.log(JSON.stringify(out));
    return EXIT.ok;
  } catch (e) {
    const code = e instanceof Refusal ? e.code : EXIT.refused;
    const why = e instanceof Refusal ? e.message : e instanceof ConfigError ? e.message.replace(/^hub not configured: /, "") : "error";
    console.error(`bootstrap-guild: ${code === EXIT.usage ? `${why}\n${USAGE}` : `refused: ${why}`}`);
    return code;
  } finally {
    await d1?.dispose();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2), process.env, () => Date.now());
}
