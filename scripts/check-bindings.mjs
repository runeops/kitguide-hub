#!/usr/bin/env node
// Bindings check (H-01). wrangler.jsonc may declare only the D1 bindings `members` and `forget_log`
// (database_name only), allowlisted top-level keys, and no account or database id anywhere. Wrangler
// environments do not inherit bindings, so every declared env must itself declare both D1s. Fail closed.
// H-07c: the top level may also hold `triggers`, whose only key is `crons`: an array of at most MAX_CRONS (5, the
// Workers Free limit) cron strings of five fields (the scheduled purge and replay). A trigger is not a binding.
// H-09: the top level (never an env) may also hold `rules`, module rules that bundle static text only: each a Text rule
// (keys type, globs, fallthrough) whose globs are **/*.css, **/*.html or **/*.txt. A rule is not a binding.
// H-10b: a D1 entry may also hold `migrations_dir` (wrangler d1 migrations apply), exactly its own binding's directory.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse, printParseErrorCode, visit } from "jsonc-parser";

const TOP_KEYS = ["name", "main", "compatibility_date", "d1_databases", "env", "triggers", "rules"];
const TRIGGER_KEYS = ["crons"];
const RULE_KEYS = ["type", "globs", "fallthrough"];
const TEXT_GLOB = /^\*\*\/\*\.(css|html|txt)$/;
export const MAX_CRONS = 5;
/** Five space-separated fields of digits, `*`, `/`, `,` and `-` (no names, no seconds field, no `@` shorthand). */
const CRON_RE = /^[0-9*/,-]+( [0-9*/,-]+){4}$/;
const ENV_KEYS = ["name", "d1_databases"];
const D1_KEYS = ["binding", "database_name", "migrations_dir"];
/** H-10b: the only migrations_dir each D1 may name (docs/runbook.md); no other string, path or type. @type {Record<string, string>} */
const MIGRATIONS_DIR = { members: "migrations/members", forget_log: "migrations/forget-log" };
const D1_BINDINGS = ["members", "forget_log"];
const ID_KEY = /(^|_)(account|database)_id$/;

/** @param {unknown} v @returns {v is Record<string, unknown>} */
const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * A repeated key would let one copy hide behind another; a `__proto__` key is parsed into the object's
 * prototype, where Object.keys never sees it. @param {string} text
 */
function keyHazards(text) {
  /** @type {string[]} */
  const out = [];
  /** @type {Set<string>[]} */
  const stack = [];
  visit(text, {
    onObjectBegin: () => void stack.push(new Set()),
    onObjectEnd: () => void stack.pop(),
    onObjectProperty: (key, offset) => {
      const keys = stack.at(-1);
      if (key === "__proto__") out.push(`key __proto__ not allowed at offset ${offset}`);
      if (keys?.has(key)) out.push(`duplicate key ${key} at offset ${offset}`);
      keys?.add(key);
    },
  });
  return out;
}

/** @param {unknown} node @param {string} path @param {string[]} out */
function findIds(node, path, out) {
  if (Array.isArray(node)) node.forEach((v, i) => findIds(v, `${path}[${i}]`, out));
  else if (isObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (ID_KEY.test(k)) out.push(`${path}.${k}: ids must never be committed`);
      findIds(v, `${path}.${k}`, out);
    }
  }
}

/** @param {unknown} d1 @param {string} path @param {string[]} out */
function checkD1(d1, path, out) {
  if (!Array.isArray(d1)) return void out.push(`${path}: must be an array`);
  const seen = d1.map((entry, i) => {
    if (!isObject(entry)) return void out.push(`${path}[${i}]: must be an object`);
    for (const k of Object.keys(entry)) {
      if (!D1_KEYS.includes(k)) out.push(`${path}[${i}].${k}: key not allowed`);
    }
    if (typeof entry.database_name !== "string" || !entry.database_name) {
      out.push(`${path}[${i}].database_name: required`);
    }
    if (typeof entry.binding !== "string" || !D1_BINDINGS.includes(entry.binding)) {
      out.push(`${path}[${i}].binding: only ${D1_BINDINGS.join(", ")} allowed`);
    }
    const dir = typeof entry.binding === "string" && Object.hasOwn(MIGRATIONS_DIR, entry.binding) ? MIGRATIONS_DIR[entry.binding] : undefined;
    if (Object.hasOwn(entry, "migrations_dir") && (!dir || entry.migrations_dir !== dir)) out.push(`${path}[${i}].migrations_dir: must be exactly ${dir ?? "its binding's directory"}`);
    return entry.binding;
  });
  for (const b of D1_BINDINGS) {
    const n = seen.filter((s) => s === b).length;
    if (n !== 1) out.push(`${path}: binding ${b} must appear exactly once (found ${n})`);
  }
}

/** H-07c: `triggers` holds `crons` only, at most MAX_CRONS cron strings. @param {unknown} t @param {string} path @param {string[]} out */
function checkTriggers(t, path, out) {
  if (!isObject(t)) return void out.push(`${path}: must be an object`);
  for (const k of Object.keys(t)) {
    if (!TRIGGER_KEYS.includes(k)) out.push(`${path}.${k}: key not allowed (only crons)`);
  }
  if (!Object.hasOwn(t, "crons")) return void out.push(`${path}.crons: required`);
  const crons = t.crons;
  if (!Array.isArray(crons)) return void out.push(`${path}.crons: must be an array`);
  if (crons.length > MAX_CRONS) out.push(`${path}.crons: at most ${MAX_CRONS} crons (Workers Free)`);
  crons.forEach((c, i) => {
    if (typeof c !== "string" || !CRON_RE.test(c)) out.push(`${path}.crons[${i}]: must be a five-field cron string`);
  });
  if (new Set(crons).size !== crons.length) out.push(`${path}.crons: duplicate cron`);
}

/** H-09: `rules` holds Text rules for static text globs only. @param {unknown} rules @param {string} path @param {string[]} out */
function checkRules(rules, path, out) {
  if (!Array.isArray(rules)) return void out.push(`${path}: must be an array`);
  rules.forEach((r, i) => {
    if (!isObject(r)) return void out.push(`${path}[${i}]: must be an object`);
    for (const k of Object.keys(r)) if (!RULE_KEYS.includes(k)) out.push(`${path}[${i}].${k}: key not allowed`);
    if (r.type !== "Text") out.push(`${path}[${i}].type: only Text`);
    if (Object.hasOwn(r, "fallthrough") && typeof r.fallthrough !== "boolean") out.push(`${path}[${i}].fallthrough: must be a boolean`);
    if (!Array.isArray(r.globs) || !r.globs.length) return void out.push(`${path}[${i}].globs: must be a non-empty array`);
    r.globs.forEach((g, j) => {
      if (typeof g !== "string" || !TEXT_GLOB.test(g)) out.push(`${path}[${i}].globs[${j}]: only **/*.css, **/*.html or **/*.txt`);
    });
  });
}

/** @param {Record<string, unknown>} scope @param {string} path @param {string[]} allowed @param {string[]} out */
function checkScope(scope, path, allowed, out) {
  for (const k of Object.keys(scope)) {
    if (!allowed.includes(k)) out.push(`${path}.${k}: key not allowed (bindings other than D1 members/forget_log are refused)`);
  }
  // Required in every scope: Wrangler environments do not inherit d1_databases from the root.
  if (Object.hasOwn(scope, "d1_databases")) checkD1(scope.d1_databases, `${path}.d1_databases`, out);
  else out.push(`${path}.d1_databases: required (${D1_BINDINGS.join(", ")})`);
}

/**
 * Pure: check wrangler.jsonc text. Returns findings; empty means pass.
 * @param {string} text
 * @returns {string[]}
 */
export function checkBindings(text) {
  /** @type {import("jsonc-parser").ParseError[]} */
  const errors = [];
  const config = parse(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length) return errors.map((e) => `parse error ${printParseErrorCode(e.error)} at offset ${e.offset}`);
  if (!isObject(config)) return ["root must be an object"];
  const out = keyHazards(text);
  findIds(config, "$", out);
  checkScope(config, "$", TOP_KEYS, out);
  if (Object.hasOwn(config, "triggers")) checkTriggers(config.triggers, "$.triggers", out);
  if (Object.hasOwn(config, "rules")) checkRules(config.rules, "$.rules", out);
  if (Object.hasOwn(config, "env")) {
    if (!isObject(config.env)) out.push("$.env: must be an object");
    else {
      for (const [name, scope] of Object.entries(config.env)) {
        if (isObject(scope)) checkScope(scope, `$.env.${name}`, ENV_KEYS, out);
        else out.push(`$.env.${name}: must be an object`);
      }
    }
  }
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const file = process.argv[2] ?? "wrangler.jsonc";
  try {
    const findings = checkBindings(readFileSync(file, "utf8"));
    for (const f of findings) console.error(`${file}: ${f}`);
    if (findings.length) process.exit(1);
    console.log(`check-bindings: ${file} ok (D1 members, forget_log only; at most ${MAX_CRONS} crons)`);
  } catch (e) {
    console.error(`check-bindings: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
