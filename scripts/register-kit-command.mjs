#!/usr/bin/env node
// Operator /kit registration for ONE guild (docs/runbook.md section 6; usage and exit codes in USAGE). Not a route; it
// imports nothing from src/. Run only by the operator: CI and the tests never call Discord (main takes an injected fetch;
// only the CLI branch below wires the real one). Default: a dry run, no network call. --send: exactly one guild-scoped
// bulk overwrite (PUT; idempotent; it replaces this application's commands in that guild, and only /kit exists), body
// [command.json], redirects refused, a 15 s timeout. The origin and API version are constants: nothing moves them.
// DISCORD_APPLICATION_ID and DISCORD_BOT_TOKEN come from the environment only; the token appears only in the one
// Authorization header. Refused before any request unless web/consent/index.html and docs/privacy-note.md both name /kit
// (Lead ruling 2026-12-06 Q4) and command.json has the pinned shape. Output: one JSON object; never an id, the token or
// Discord's response body.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://discord.com";
const API = "/api/v10";
const USER_AGENT = "DiscordBot (https://github.com/runeops/kitguide-hub, 1)";
const TIMEOUT_MS = 15000;
const COMMAND = "discord/kit/command.json";
const GATE = ["web/consent/index.html", "docs/privacy-note.md"];
const KEYS = "contexts,description,integration_types,name,type";
const SNOWFLAKE = /^[1-9][0-9]{16,19}$/;
const USAGE = [
  "usage: node scripts/register-kit-command.mjs --discord-guild <17 to 20 digits> [--send]",
  "env: DISCORD_APPLICATION_ID, DISCORD_BOT_TOKEN (never arguments). Without --send: a dry run, no network call.",
  "exit: 0 dry run printed or registered, 1 refused, 2 Discord or the network refused, 64 usage",
].join("\n");
export const EXIT = Object.freeze({ ok: 0, refused: 1, discord: 2, usage: 64 });

/**
 * Pure: the parsed arguments, or { error } (usage). A secret-like argument (a flag named like a token, key, secret,
 * password or authorization; any argument of 40 or more characters or holding two dots) is refused first. No error
 * text echoes a value.
 * @param {string[]} argv
 * @returns {{ guild: string, send: boolean } | { error: string }}
 */
export function parseArgs(argv) {
  const secret = argv.findIndex((a) => /^-[\w-]*(token|key|secret|password|passwd|authori[sz]ation)[\w-]*(=|$)/i.test(a) || a.length >= 40 || /\..*\./.test(a));
  if (secret >= 0) return { error: `argument at position ${secret + 1} refused: the token and ids come from the environment only` };
  /** @type {{ guild: string | null, send: boolean }} */
  const out = { guild: null, send: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (a === "--send" && !out.send) out.send = true;
    else if (a === "--discord-guild" && out.guild === null) {
      const v = argv[++i];
      if (v === undefined || !SNOWFLAKE.test(v)) return { error: "--discord-guild must be 17 to 20 digits" };
      out.guild = v;
    } else return { error: `unknown or repeated argument at position ${i + 1}` };
  }
  if (out.guild === null) return { error: "--discord-guild is required" };
  return { guild: out.guild, send: out.send };
}

/** A refusal whose message names a variable or file, never a value. */
class Refusal extends Error {}

/** @param {string} root @param {string} rel */
function read(root, rel) {
  try {
    return readFileSync(join(root, rel), "utf8");
  } catch {
    throw new Refusal(`${rel} is missing or unreadable`);
  }
}

/**
 * The parsed command.json, refused unless it has exactly the pinned shape (test/discord/kit.test.ts).
 * @param {string} root
 * @returns {Record<string, unknown>}
 */
function pinnedCommand(root) {
  /** @type {any} */
  let c;
  try {
    c = JSON.parse(read(root, COMMAND));
  } catch (e) {
    throw e instanceof Refusal ? e : new Refusal(`${COMMAND} is not valid JSON`);
  }
  const ok = c !== null && typeof c === "object" && !Array.isArray(c) && Object.keys(c).sort().join() === KEYS && c.name === "kit" && c.type === 1
    && JSON.stringify(c.contexts) === "[0]" && JSON.stringify(c.integration_types) === "[0]" && typeof c.description === "string" && c.description.length >= 1 && c.description.length <= 100;
  if (!ok) throw new Refusal(`${COMMAND} does not have the pinned /kit shape (name kit, type 1, contexts [0], integration_types [0], a 1 to 100 character description, no id, no options)`);
  return c;
}

/**
 * @typedef {{ fetch: (url: string, init: RequestInit) => Promise<Response>, root: string, out: (line: string) => void, err: (line: string) => void }} Deps
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @param {Deps} deps
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, env, deps) {
  const args = parseArgs(argv);
  if ("error" in args) {
    deps.err(`register-kit-command: ${args.error}\n${USAGE}`);
    return EXIT.usage;
  }
  const [appId, token] = [env["DISCORD_APPLICATION_ID"] ?? "", env["DISCORD_BOT_TOKEN"] ?? ""];
  let body;
  try {
    if (!SNOWFLAKE.test(appId)) throw new Refusal("DISCORD_APPLICATION_ID must be 17 to 20 digits");
    if (!/^[\x21-\x7e]{1,256}$/.test(token)) throw new Refusal("DISCORD_BOT_TOKEN must be 1 to 256 printable ASCII characters, no whitespace");
    for (const f of GATE) if (!read(deps.root, f).includes("/kit")) throw new Refusal(`${f} does not name /kit (the 2026-12-06 gate)`);
    body = JSON.stringify([pinnedCommand(deps.root)]);
  } catch (e) {
    deps.err(`register-kit-command: refused: ${e instanceof Refusal ? e.message : "error"}`);
    return EXIT.refused;
  }
  if (!args.send) {
    const body_sha256 = createHash("sha256").update(body, "utf8").digest("hex");
    deps.out(JSON.stringify({ ok: true, mode: "dry-run", method: "PUT", host: new URL(ORIGIN).host, scope: "guild", commands: ["kit"], body_sha256 }));
    return EXIT.ok;
  }
  /** @type {Response} */
  let res;
  /** @type {unknown} */
  let list;
  try {
    const headers = { Authorization: `Bot ${token}`, "Content-Type": "application/json", "User-Agent": USER_AGENT };
    res = await deps.fetch(`${ORIGIN}${API}/applications/${appId}/guilds/${args.guild}/commands`, { method: "PUT", headers, body, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
    list = res.ok ? await res.json().catch(() => null) : await res.body?.cancel().catch(() => null);
  } catch {
    deps.out(JSON.stringify({ ok: false, status: "network" }));
    return EXIT.discord;
  }
  if (!Array.isArray(list) || !list.some((c) => c?.name === "kit")) {
    deps.out(JSON.stringify({ ok: false, status: res.status }));
    return EXIT.discord;
  }
  deps.out(JSON.stringify({ ok: true, mode: "sent", status: res.status, commands: ["kit"] }));
  return EXIT.ok;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  process.exitCode = await main(process.argv.slice(2), process.env, { fetch: globalThis.fetch, root, out: (l) => console.log(l), err: (l) => console.error(l) });
}
