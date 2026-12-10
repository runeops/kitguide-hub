#!/usr/bin/env node
// Operator restore-replay (the entry point; MODULE rule 12; docs/restore-policy.md, docs/runbook.md section 10). Runs
// restoreReplay, or with --check-only the reopen check alone (reopenCheck, a dry run that writes nothing), both from
// src/forget/replay.ts and unchanged, against LOCAL D1s that miniflare persists under --persist-root: a drill or
// rehearsal copy of both D1s. No Cloudflare account, token, wrangler or remote database. It is not a route: nothing
// reaches it over HTTP, and the Worker's cron is untouched. It applies no migration and never restores forget_log.
//   node scripts/restore-replay.mjs --persist-root <dir> --hub closed|reachable [--check-only] [--now <epoch-ms>]
// --hub is the operator's statement: closed (no request reaches the Worker; zero grace) or reachable (the 15-minute
// grace). Key: HUB_LOOKUP_KEY from the environment, never printed, logged or written. Replay and the verifier never
// use the data key, so HUB_DATA_KEY is ignored: importHubKeys gets a throwaway in-memory value in its place.
// Guild-hash check (Q-D, ruled 2026-12-09), before either call, in both modes: every distinct forget_event
// guild_key_hash must be the "forget-guild" keyed hash of a guild present in the member D1. Guild rows are never
// deleted and forget_log is append-only, so under the deployment's own key that holds unless the restore point is from
// before a logged guild existed (the known false refusal). Otherwise: exit 5, nothing on stdout, no write.
// Output: one JSON object of counts, the forget_log event count and newest event time, and canReopen; never an id,
// hash, key or value. Exit codes: 0 canReopen true; 3 canReopen false (keep the hub closed); 5 lookup-key/guild
// mismatch (stop and ask); 64 usage (including a --now after the wall clock); 1 refused (missing persist root,
// unmigrated database, missing or malformed HUB_LOOKUP_KEY, or any error).
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError, importHubKeys, lookupHash } from "../src/crypto/at-rest.ts";
import { randomBytes, toHex } from "../src/crypto/encoding.ts";
import { Tenant } from "../src/db/tenant.ts";
import { GUILD_PAGE, HUB_CLOSED, HUB_REACHABLE, reopenCheck, restoreReplay } from "../src/forget/replay.ts";
import { fixedClock, isPlausibleNow } from "../src/time.ts";

const USAGE = [
  "usage: node scripts/restore-replay.mjs --persist-root <dir> --hub closed|reachable [--check-only] [--now <epoch-ms>]",
  "env: HUB_LOOKUP_KEY (required; HUB_DATA_KEY is not used). --now: epoch ms, not after the wall clock.",
  "exit: 0 canReopen true, 3 canReopen false (keep the hub closed), 5 lookup-key/guild mismatch (stop and ask), 64 usage, 1 refused",
].join("\n");
const FLAGS = new Set(["--persist-root", "--hub", "--check-only", "--now"]);
export const EXIT = Object.freeze({ reopen: 0, refused: 1, keepClosed: 3, keyMismatch: 5, usage: 64 });

/**
 * Pure: the parsed arguments, or { error } (usage): an unknown flag, a missing value, no --persist-root, a --hub that is
 * not exactly closed or reachable, or a --now that is not plausible epoch ms. No error text echoes a value.
 * @param {string[]} argv
 * @returns {{ persistRoot: string, hub: "closed" | "reachable", checkOnly: boolean, now: number | null } | { error: string }}
 */
export function parseArgs(argv) {
  /** @type {{ persistRoot: string | null, hub: string | null, checkOnly: boolean, now: string | null }} */
  const out = { persistRoot: null, hub: null, checkOnly: false, now: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (!FLAGS.has(a)) return { error: `unknown argument at position ${i + 1}` };
    if (a === "--check-only") {
      out.checkOnly = true;
      continue;
    }
    const v = argv[++i];
    if (!v || v.startsWith("--")) return { error: `${a} needs a value` };
    if (a === "--persist-root") out.persistRoot = v;
    else if (a === "--hub") out.hub = v;
    else out.now = v;
  }
  if (out.persistRoot === null) return { error: "--persist-root is required" };
  if (out.hub !== "closed" && out.hub !== "reachable") return { error: "--hub must be exactly closed or reachable" };
  if (out.now !== null && !(/^\d{1,15}$/.test(out.now) && isPlausibleNow(Number(out.now)))) return { error: "--now must be plausible epoch milliseconds" };
  return { persistRoot: out.persistRoot, hub: out.hub, checkOnly: out.checkOnly, now: out.now === null ? null : Number(out.now) };
}

/** @typedef {import("../src/db/d1.ts").D1Database} D1Database */

/** The two local D1s persisted under `root` (ids as scripts/apply-migrations.mjs openLocalD1s); refused when `root` is absent. */
/** @param {string} root */
async function openPersisted(root) {
  if (!existsSync(root)) throw new ConfigError("persist root not found");
  const { Miniflare } = await import("miniflare");
  const mf = new Miniflare({
    modules: true,
    script: "export default { fetch() { return new Response(null, { status: 404 }); } };",
    d1Databases: { members: "local-members", forget_log: "local-forget-log" },
    d1Persist: root,
  });
  /** @type {D1Database} */
  const members = /** @type {any} */ (await mf.getD1Database("members"));
  /** @type {D1Database} */
  const forgetLog = /** @type {any} */ (await mf.getD1Database("forget_log"));
  return { members, forgetLog, dispose: () => mf.dispose() };
}

/** Both D1s must already carry their migrations: miniflare opens a directory without them as fresh, empty databases. */
/** @param {D1Database} db @param {string} table @param {string} name */
async function requireMigrated(db, table, name) {
  const row = (await db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).all()).results[0];
  if (!row || row["n"] !== 1) throw new ConfigError(`${name} D1 is not migrated`);
}

/** A BLOB as D1 returns it (ArrayBuffer, byte array or Uint8Array), or null for any other value. @param {unknown} v */
const blob = (v) => (v instanceof Uint8Array ? v : v instanceof ArrayBuffer ? new Uint8Array(v) : Array.isArray(v) ? Uint8Array.from(v) : null);

/**
 * The guild-hash check (SELECT only): counts of the distinct logged guild hashes, those that match no guild present in
 * the member D1 under `keys` (any stored value that is not 32 bytes counts as unmatched: fail closed), and the guilds.
 * @param {Tenant} tenant @param {D1Database} forgetLog @param {import("../src/crypto/at-rest.ts").HubKeys} keys
 */
async function guildHashCheck(tenant, forgetLog, keys) {
  const logged = (await forgetLog.prepare("SELECT DISTINCT guild_key_hash AS h FROM forget_event").all()).results.map((r) => blob(r["h"]));
  const present = new Set();
  for (let after = null; ; ) {
    /** @type {string[]} */
    const page = await tenant.guildPage(after, GUILD_PAGE);
    for (const g of page) present.add(toHex(await lookupHash(keys, "forget-guild", g)));
    if (page.length < GUILD_PAGE) break;
    after = page.at(-1) ?? null;
  }
  const unmatched = logged.filter((h) => h === null || h.byteLength !== 32 || !present.has(toHex(h))).length;
  return { logged: logged.length, unmatched, guilds: present.size };
}

/** The forget_log copy as given (read before any heal is appended): its event count and newest event time. */
/** @param {D1Database} forgetLog */
async function forgetLogStats(forgetLog) {
  const row = (await forgetLog.prepare("SELECT count(*) AS n, max(at) AS newest FROM forget_event").all()).results[0] ?? {};
  return { events: Number(row["n"] ?? 0), newestAt: typeof row["newest"] === "number" ? row["newest"] : null };
}

/**
 * Counts only: never a guild, member or device id, a hash or a value.
 * @param {{ guilds: number, members: number, fullApplied: number, groupsApplied: number, healed: number, youngOrphans: number, outstanding: number, superseded: number, deferred: boolean, findings: readonly string[] }} r
 */
const counts = (r) => ({
  guilds: r.guilds, members: r.members, fullApplied: r.fullApplied, groupsApplied: r.groupsApplied, healed: r.healed,
  youngOrphans: r.youngOrphans, outstanding: r.outstanding, superseded: r.superseded, deferred: r.deferred, findings: r.findings.length,
});

/**
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @param {() => number} clockNow the wall clock, read once
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, env, clockNow) {
  const args = parseArgs(argv);
  const wall = clockNow();
  const usage = "error" in args ? args.error : args.now !== null && args.now > wall ? "--now may not be after the wall clock" : null;
  if (usage !== null || "error" in args) {
    console.error(`restore-replay: ${usage}\n${USAGE}`);
    return EXIT.usage;
  }
  /** @type {Awaited<ReturnType<typeof openPersisted>> | undefined} */
  let d1;
  try {
    const keys = await importHubKeys({ HUB_DATA_KEY: Buffer.from(randomBytes(32)).toString("base64"), HUB_LOOKUP_KEY: env["HUB_LOOKUP_KEY"] });
    d1 = await openPersisted(args.persistRoot);
    await requireMigrated(d1.members, "member", "members");
    await requireMigrated(d1.forgetLog, "forget_event", "forget_log");
    const now = args.now ?? wall;
    const deps = { tenant: new Tenant(d1.members, fixedClock(now)), forgetLog: d1.forgetLog, keys, members: d1.members };
    const g = await guildHashCheck(deps.tenant, d1.forgetLog, keys);
    if (g.unmatched > 0) {
      console.error(`restore-replay: refused: ${g.unmatched} of ${g.logged} guild hashes in forget_log match no guild in the member D1 under HUB_LOOKUP_KEY (${g.guilds} guilds present). The lookup key may be wrong, or belong to another deployment. Known false-refuse case: the member-D1 restore point is from before a logged guild existed. Stop and ask; keep the hub closed.`);
      return EXIT.keyMismatch;
    }
    const forgetLog = await forgetLogStats(d1.forgetLog);
    const hub = args.hub === "closed" ? HUB_CLOSED : HUB_REACHABLE;
    const head = { mode: args.checkOnly ? "check-only" : "restore-replay", hub: args.hub, now };
    if (args.checkOnly) {
      const check = await reopenCheck(deps, now, hub);
      console.log(JSON.stringify({ ...head, graceMs: check.graceMs, check: counts(check), forgetLog, canReopen: check.canReopen }));
      return check.canReopen ? EXIT.reopen : EXIT.keepClosed;
    }
    const r = await restoreReplay(deps, now, hub);
    console.log(JSON.stringify({ ...head, graceMs: r.graceMs, applied: counts(r.applied), check: counts(r.check), forgetLog, canReopen: r.canReopen }));
    return r.canReopen ? EXIT.reopen : EXIT.keepClosed;
  } catch (e) {
    console.error(`restore-replay: refused: ${e instanceof ConfigError ? e.message.replace(/^hub not configured: /, "") : "error"}`);
    return EXIT.refused;
  } finally {
    await d1?.dispose();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2), process.env, () => Date.now());
}
