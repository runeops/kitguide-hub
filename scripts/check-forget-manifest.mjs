#!/usr/bin/env node
// Forget manifest check (H-03; CI). Applies the migrations to fresh local D1s, reads sqlite_master and
// checks src/forget/manifest.ts against it. Fails closed on: a member-D1 table missing from the manifest,
// a manifest table missing from the DB, a listed column that does not exist, an unlisted Discord column
// (*_enc, *_hmac, or a name mentioning discord, snowflake, token or role_connection), an unlisted member
// key (member_id, *_member_id, *_by), an action that cannot forget what the table holds, or a forget_log
// column that could hold a member id or Discord data (that D1 is never forgotten, so it must hold none).
//   node scripts/check-forget-manifest.mjs [--members DIR] [--forget-log DIR] [--manifest FILE]
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { applyMigrations, argValue, introspect, MIGRATION_DIRS, openLocalD1s, ROOT } from "./apply-migrations.mjs";

export const DISCORD_COLUMN = /(_enc|_hmac)$|discord|snowflake|token|role_connection/i;
export const MEMBER_KEY = /^member_id$|_member_id$|_by$/;
const ACTIONS = ["delete_rows", "keep_hashed", "no_member_data"];

/** @typedef {{ name: string, columns: { name: string }[] }} TableLike */
/** @typedef {Record<string, { action: string, memberKeys: readonly string[], discordColumns: readonly string[] }>} Manifest */

/**
 * Pure: findings for a member-D1 schema, a forget_log schema and a manifest. Empty means pass.
 * @param {TableLike[]} members @param {TableLike[]} forgetLog @param {Manifest} manifest @returns {string[]}
 */
export function checkForgetManifest(members, forgetLog, manifest) {
  const out = [];
  const listed = Object.keys(manifest);
  for (const t of members) {
    const entry = Object.hasOwn(manifest, t.name) ? manifest[t.name] : undefined;
    if (!entry) { out.push(`members.${t.name}: table is not in the forget manifest`); continue; }
    const cols = t.columns.map((c) => c.name);
    if (!ACTIONS.includes(entry.action)) out.push(`members.${t.name}: unknown action ${entry.action}`);
    for (const c of [...entry.memberKeys, ...entry.discordColumns]) {
      if (!cols.includes(c)) out.push(`members.${t.name}.${c}: listed in the manifest but not in the table`);
    }
    for (const c of cols) {
      if (DISCORD_COLUMN.test(c) && !entry.discordColumns.includes(c)) out.push(`members.${t.name}.${c}: Discord column not listed in discordColumns`);
      if (MEMBER_KEY.test(c) && !entry.memberKeys.includes(c)) out.push(`members.${t.name}.${c}: member key not listed in memberKeys`);
    }
    if (entry.action === "delete_rows" && !entry.memberKeys.length) out.push(`members.${t.name}: delete_rows needs at least one member key`);
    if (entry.action !== "delete_rows" && (entry.memberKeys.length || entry.discordColumns.length)) {
      out.push(`members.${t.name}: ${entry.action} tables must hold no member keys or Discord columns (forget would leave them)`);
    }
  }
  for (const name of listed) {
    if (!members.some((t) => t.name === name)) out.push(`members.${name}: in the forget manifest but not in the database`);
  }
  for (const t of forgetLog) {
    for (const c of t.columns.map((x) => x.name)) {
      if (DISCORD_COLUMN.test(c) || MEMBER_KEY.test(c) || c === "guild_id") out.push(`forget_log.${t.name}.${c}: forget_log may hold hashed keys only`);
    }
  }
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  /** @type {Awaited<ReturnType<typeof openLocalD1s>> | undefined} */
  let d1;
  try {
    const argv = process.argv.slice(2);
    const membersDir = argValue(argv, "--members", MIGRATION_DIRS.members);
    const forgetDir = argValue(argv, "--forget-log", MIGRATION_DIRS.forget_log);
    const manifestFile = resolve(argValue(argv, "--manifest", `${ROOT}src/forget/manifest.ts`));
    const mod = await import(pathToFileURL(manifestFile).href);
    /** @type {Manifest | undefined} */
    const manifest = mod.FORGET_MANIFEST;
    if (!manifest || typeof manifest !== "object") throw new Error(`${manifestFile}: no FORGET_MANIFEST export`);
    d1 = await openLocalD1s();
    await applyMigrations(d1.members, membersDir);
    await applyMigrations(d1.forget_log, forgetDir);
    const members = (await introspect(d1.members)).tables;
    const forgetLog = (await introspect(d1.forget_log)).tables;
    const findings = checkForgetManifest(members, forgetLog, manifest);
    for (const f of findings) console.error(`check-forget-manifest: ${f}`);
    if (findings.length) process.exitCode = 1;
    else console.log(`check-forget-manifest: ok (${members.length} member-D1 tables listed; forget_log holds hashed keys only)`);
  } catch (e) {
    console.error(`check-forget-manifest: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exitCode = 1;
  } finally {
    await d1?.dispose();
  }
}
