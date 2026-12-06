#!/usr/bin/env node
// guildhub-share schema generator (H-02). Builds formats/guildhub/v1/envelope.schema.json from catalog.json,
// deterministically (same catalog bytes in, same schema bytes out). Lints the catalog first.
//   node scripts/gen-schema.mjs [root]          write the schema
//   node scripts/gen-schema.mjs --check [root]  exit 1 if the committed schema differs (or the catalog is bad)
// The schema is necessary, not sufficient: size, duplicate keys, one-per-family/kind and canaries are
// enforced only by the validator (src/validate/), which reads the same catalog.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const CATALOG_PATH = "formats/guildhub/v1/catalog.json";
export const SCHEMA_PATH = "formats/guildhub/v1/envelope.schema.json";

const TOP_KEYS = ["catalog", "catalog_version", "description", "family_prefix", "format", "schema_version", "max_bytes", "vocab", "envelope", "sections"];
const SECTION_KEYS = ["kind", "section_version", "consent_group", "label", "audience", "retention", "fields"];
const META_KEYS = ["path", "type", "label", "example", "group", "audience", "retention"];
const FIELD_KEYS = new Set([...META_KEYS, "nullable", "const", "enum", "ids", "pattern", "format", "max_length", "minimum", "maximum", "min_items", "max_items", "items", "unique_by", "present_iff_null"]);
const TYPES = new Set(["string", "integer", "boolean", "array"]);
const PATH_RE = /^[a-z][a-z0-9_]{0,63}(\[\])?(\.[a-z][a-z0-9_]{0,63}(\[\])?){0,7}$/;
const KIND_RE = /^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$/;
const SECTION_PREFIX = "sections[].";

/** @typedef {Record<string, any>} Field */

const isObj = (/** @type {unknown} */ v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isNat = (/** @type {unknown} */ v) => Number.isSafeInteger(v) && /** @type {number} */ (v) >= 0;

/**
 * Pure: true when a pattern is anchored (^…$) and has no unbounded quantifier (*, +, {n,}) outside a
 * character class, so validation cost is bounded by the field's max_length.
 * @param {string} p
 */
export function isBoundedPattern(p) {
  if (!p.startsWith("^") || !p.endsWith("$") || p.endsWith("\\$")) return false;
  let inClass = false;
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "\\") { i++; continue; }
    if (inClass) { if (c === "]") inClass = false; continue; }
    if (c === "[") inClass = true;
    else if (c === "*" || c === "+") return false;
    else if (c === "{" && /^\{[0-9]+,\}/.test(p.slice(i, i + 12))) return false;
  }
  return !inClass;
}

/**
 * Pure: does an example satisfy its leaf field? Null when it does, else a short reason.
 * @param {Field} f
 * @param {unknown} v
 */
function leafExampleProblem(f, v) {
  if (v === null) return f.nullable ? null : "null but not nullable";
  if (f.type === "boolean") return typeof v === "boolean" ? null : "not a boolean";
  if (f.type === "integer") {
    if (!Number.isSafeInteger(v)) return "not an integer";
    if (f.const !== undefined && v !== f.const) return "not the const";
    if (f.minimum !== undefined && /** @type {number} */ (v) < f.minimum) return "below minimum";
    if (f.maximum !== undefined && /** @type {number} */ (v) > f.maximum) return "above maximum";
    return null;
  }
  if (typeof v !== "string") return "not a string";
  if (f.const !== undefined && v !== f.const) return "not the const";
  if (f.enum && !f.enum.includes(v)) return "not in enum";
  if (f.ids && !f.ids.includes(v)) return "not in ids";
  if (f.max_length !== undefined && v.length > f.max_length) return "longer than max_length";
  if (f.pattern && !new RegExp(f.pattern, "u").test(v)) return "fails pattern";
  return null;
}

/**
 * Pure: lint one list of fields (envelope or one section). Paths are relative to `prefix`.
 * @param {Field[]} fields
 * @param {string} where
 * @param {string} prefix
 * @param {{ group: string, audience: string[], retention: string[] }} ctx
 * @param {string[]} out
 */
function lintFields(fields, where, prefix, ctx, out) {
  if (!Array.isArray(fields) || fields.length === 0) { out.push(`${where}: fields must be a non-empty array`); return; }
  /** @type {Map<string, Field>} */
  const seen = new Map();
  for (const f of fields) {
    if (!isObj(f)) { out.push(`${where}: field is not an object`); continue; }
    const at = `${where}: ${typeof f.path === "string" ? f.path : "?"}`;
    for (const k of Object.keys(f)) if (!FIELD_KEYS.has(k)) out.push(`${at}: unknown key ${JSON.stringify(k)}`);
    for (const k of META_KEYS) if (!(k in f)) out.push(`${at}: missing ${k}`);
    if (typeof f.path !== "string" || !PATH_RE.test(f.path) || f.path.endsWith("[]")) { out.push(`${at}: bad path`); continue; }
    if (!f.path.startsWith(prefix)) { out.push(`${at}: path must start with ${JSON.stringify(prefix)}`); continue; }
    if (seen.has(f.path)) out.push(`${at}: duplicate path`);
    const rel = f.path.slice(prefix.length);
    const cut = rel.lastIndexOf(".");
    if (cut >= 0) {
      const parent = seen.get(prefix + rel.slice(0, cut).replace(/\[\]$/, ""));
      if (!rel.slice(0, cut).endsWith("[]") || !parent || parent.type !== "array" || parent.items !== "object") {
        out.push(`${at}: parent must be an earlier array of objects`);
      }
    }
    seen.set(f.path, f);
    if (!TYPES.has(f.type)) out.push(`${at}: bad type`);
    if (typeof f.label !== "string" || f.label.length < 3) out.push(`${at}: label required`);
    if (f.group !== ctx.group) out.push(`${at}: group must be ${JSON.stringify(ctx.group)}`);
    if (!ctx.audience.includes(f.audience)) out.push(`${at}: audience not in vocab`);
    if (!ctx.retention.includes(f.retention)) out.push(`${at}: retention not in vocab`);
    if (f.nullable !== undefined && (f.nullable !== true || !["string", "boolean"].includes(f.type) || f.const !== undefined || f.enum || f.ids)) {
      out.push(`${at}: nullable must be true, on a string or boolean without const/enum/ids`);
    }
    if (f.type === "array") {
      if (!["object", "section"].includes(f.items)) out.push(`${at}: items must be "object" or "section"`);
      if (f.items === "section" && (prefix !== "" || f.path !== "sections")) out.push(`${at}: only envelope "sections" may hold sections`);
      if (!isNat(f.min_items) || !isNat(f.max_items) || f.min_items > f.max_items) out.push(`${at}: min_items/max_items required, 0 <= min <= max`);
      if (f.unique_by !== undefined && typeof f.unique_by !== "string") out.push(`${at}: unique_by must name a field`);
      for (const k of ["const", "enum", "ids", "pattern", "format", "max_length", "minimum", "maximum", "present_iff_null"]) if (k in f) out.push(`${at}: ${k} not allowed on an array`);
      continue;
    }
    for (const k of ["items", "min_items", "max_items", "unique_by"]) if (k in f) out.push(`${at}: ${k} only allowed on an array`);
    if (f.type === "string") {
      const closed = f.const !== undefined || f.enum !== undefined;
      if (f.const !== undefined && typeof f.const !== "string") out.push(`${at}: const must be a string`);
      for (const k of ["enum", "ids"]) {
        if (f[k] !== undefined && (!Array.isArray(f[k]) || f[k].length === 0 || f[k].some((/** @type {unknown} */ s) => typeof s !== "string") || new Set(f[k]).size !== f[k].length)) {
          out.push(`${at}: ${k} must be a non-empty list of distinct strings`);
        }
      }
      if (!closed && (typeof f.pattern !== "string" || !isNat(f.max_length))) out.push(`${at}: open strings need pattern and max_length`);
      if (f.pattern !== undefined) {
        if (typeof f.pattern !== "string" || !isBoundedPattern(f.pattern)) out.push(`${at}: pattern must be anchored with bounded quantifiers`);
        else try { new RegExp(f.pattern, "u"); } catch { out.push(`${at}: pattern does not compile`); }
      }
      if (f.format !== undefined && (f.format !== "date-time" || f.pattern === undefined)) out.push(`${at}: format must be "date-time", with a pattern`);
      if (f.ids && !f.pattern) out.push(`${at}: ids need a pattern (shape check before the id check)`);
      for (const k of ["minimum", "maximum"]) if (k in f) out.push(`${at}: ${k} not allowed on a string`);
    } else if (f.type === "integer") {
      for (const k of ["enum", "ids", "pattern", "format", "max_length"]) if (k in f) out.push(`${at}: ${k} not allowed on an integer`);
      if (f.const !== undefined && !Number.isSafeInteger(f.const)) out.push(`${at}: const must be an integer`);
      if (f.const === undefined && (!Number.isSafeInteger(f.minimum) || !Number.isSafeInteger(f.maximum))) out.push(`${at}: integers need const or minimum and maximum`);
    } else if (f.type === "boolean") {
      for (const k of ["const", "enum", "ids", "pattern", "format", "max_length", "minimum", "maximum"]) if (k in f) out.push(`${at}: ${k} not allowed on a boolean`);
    }
    if (TYPES.has(f.type)) {
      const problem = leafExampleProblem(f, f.example);
      if (problem) out.push(`${at}: example ${problem}`);
    }
  }
  // Cross-field rules, after every path is known.
  for (const f of seen.values()) {
    const at = `${where}: ${f.path}`;
    const base = f.path.slice(0, f.path.lastIndexOf(".") + 1);
    if (f.unique_by !== undefined && f.items === "object") {
      const key = seen.get(`${f.path}[].${f.unique_by}`);
      if (!key || key.type !== "string" || key.nullable) out.push(`${at}: unique_by must name a non-null string child`);
    }
    if (f.present_iff_null !== undefined) {
      const sib = seen.get(base + f.present_iff_null);
      if (typeof f.present_iff_null !== "string" || !sib || sib.nullable !== true) out.push(`${at}: present_iff_null must name a nullable sibling`);
    }
  }
}

/**
 * Pure: lint a parsed catalog. Returns findings; empty means it may be generated from.
 * @param {any} cat
 * @returns {string[]}
 */
export function lintCatalog(cat) {
  const out = [];
  if (!isObj(cat)) return ["catalog: not an object"];
  for (const k of Object.keys(cat)) if (!TOP_KEYS.includes(k)) out.push(`catalog: unknown key ${JSON.stringify(k)}`);
  for (const k of TOP_KEYS) if (!(k in cat)) out.push(`catalog: missing ${k}`);
  if (out.length) return out;
  if (cat.family_prefix !== "guildhub-") out.push(`catalog: family_prefix must be "guildhub-"`);
  if (typeof cat.format !== "string" || !cat.format.startsWith("guildhub-") || cat.catalog !== cat.format) out.push("catalog: format must be guildhub-* and equal catalog");
  for (const k of ["catalog_version", "schema_version"]) if (!Number.isSafeInteger(cat[k]) || cat[k] < 1) out.push(`catalog: ${k} must be a positive integer`);
  if (cat.max_bytes !== 262144) out.push("catalog: max_bytes must be 262144 (256 KiB, as the exchange files)");
  const vocab = isObj(cat.vocab) && isObj(cat.vocab.audience) && isObj(cat.vocab.retention) ? cat.vocab : null;
  if (!vocab) { out.push("catalog: vocab.audience and vocab.retention required"); return out; }
  const audience = Object.keys(vocab.audience);
  const retention = Object.keys(vocab.retention);

  lintFields(cat.envelope, "envelope", "", { group: "envelope", audience, retention }, out);
  const env = new Map((Array.isArray(cat.envelope) ? cat.envelope : []).filter(isObj).map((/** @type {Field} */ f) => [f.path, f]));
  if (env.get("format")?.const !== cat.format) out.push("envelope: format const must equal catalog format");
  if (env.get("schema_version")?.const !== cat.schema_version) out.push("envelope: schema_version const must equal catalog schema_version");
  if (env.get("sections")?.items !== "section") out.push(`envelope: "sections" must be an array of sections`);
  for (const p of ["generated_by", "generated_at"]) if (!env.has(p)) out.push(`envelope: ${p} required`);
  for (const f of env.values()) if (f.path.includes(".")) out.push(`envelope: ${f.path}: envelope fields are top-level only`);

  if (!Array.isArray(cat.sections) || cat.sections.length === 0) { out.push("sections: must be a non-empty array"); return out; }
  if (cat.sections.length > (env.get("sections")?.max_items ?? 0)) out.push("sections: more kinds than envelope sections.max_items");
  const kinds = new Set();
  for (const s of cat.sections) {
    if (!isObj(s)) { out.push("sections: entry is not an object"); continue; }
    const where = `section ${typeof s.kind === "string" ? s.kind : "?"}`;
    for (const k of Object.keys(s)) if (!SECTION_KEYS.includes(k)) out.push(`${where}: unknown key ${JSON.stringify(k)}`);
    for (const k of SECTION_KEYS) if (!(k in s)) out.push(`${where}: missing ${k}`);
    if (typeof s.kind !== "string" || !KIND_RE.test(s.kind)) out.push(`${where}: bad kind`);
    if (kinds.has(s.kind)) out.push(`${where}: duplicate kind`);
    kinds.add(s.kind);
    if (!Number.isSafeInteger(s.section_version) || s.section_version < 1) out.push(`${where}: section_version must be a positive integer`);
    if (typeof s.consent_group !== "string" || !KIND_RE.test(s.consent_group)) out.push(`${where}: bad consent_group`);
    if (!audience.includes(s.audience) || !retention.includes(s.retention)) out.push(`${where}: audience/retention not in vocab`);
    lintFields(s.fields, where, SECTION_PREFIX, { group: s.consent_group, audience, retention }, out);
    const sf = new Map((Array.isArray(s.fields) ? s.fields : []).filter(isObj).map((/** @type {Field} */ f) => [f.path, f]));
    const need = /** @type {Array<[string, string, unknown]>} */ ([
      ["kind", "const", s.kind],
      ["section_version", "const", s.section_version],
    ]);
    for (const [name, key, want] of need) if (sf.get(SECTION_PREFIX + name)?.[key] !== want) out.push(`${where}: ${name}.${key} must equal the section's ${name}`);
    const cg = sf.get(SECTION_PREFIX + "consent_group");
    if (!cg || !Array.isArray(cg.ids) || cg.ids.length !== 1 || cg.ids[0] !== s.consent_group) out.push(`${where}: consent_group.ids must be exactly [consent_group]`);
    for (const p of ["observed_at", "source", "confidence"]) if (!sf.has(SECTION_PREFIX + p)) out.push(`${where}: ${p} required (KITGUIDE section 6)`);
    if (sf.get(SECTION_PREFIX + "observed_at")?.format !== "date-time") out.push(`${where}: observed_at must be a date-time`);
  }
  return out;
}

/** @param {Field} f */
function leafSchema(f) {
  /** @type {Record<string, unknown>} */
  const s = { description: f.label, type: f.nullable ? [f.type, "null"] : f.type };
  if (f.const !== undefined) s.const = f.const;
  if (f.enum) s.enum = f.enum;
  if (f.ids) s.enum = f.ids;
  if (f.format) s.format = f.format;
  if (f.max_length !== undefined) s.maxLength = f.max_length;
  if (f.pattern) s.pattern = f.pattern;
  if (f.minimum !== undefined) s.minimum = f.minimum;
  if (f.maximum !== undefined) s.maximum = f.maximum;
  s.examples = [f.example];
  return s;
}

/**
 * Pure: build the object schema for one level of fields (paths relative to `prefix`).
 * @param {Field[]} fields
 * @param {string} prefix
 * @param {Record<string, unknown>} itemsForSection
 * @param {string} description
 */
function objectSchema(fields, prefix, itemsForSection, description) {
  const direct = fields.filter((f) => f.path.startsWith(prefix) && !f.path.slice(prefix.length).includes("."));
  /** @type {Record<string, unknown>} */
  const properties = {};
  const required = [];
  const allOf = [];
  for (const f of direct) {
    const name = f.path.slice(prefix.length);
    if (f.type === "array") {
      /** @type {Record<string, unknown>} */
      const s = { description: f.label, type: "array", minItems: f.min_items, maxItems: f.max_items };
      s.items = f.items === "section" ? itemsForSection : objectSchema(fields, `${f.path}[].`, itemsForSection, `One item of ${name}.`);
      properties[name] = s;
    } else {
      properties[name] = leafSchema(f);
    }
    if (f.present_iff_null === undefined) required.push(name);
    else {
      allOf.push({
        if: { properties: { [f.present_iff_null]: { type: "null" } }, required: [f.present_iff_null] },
        then: { required: [name] },
        else: { not: { required: [name] } },
      });
    }
  }
  /** @type {Record<string, unknown>} */
  const s = { description, type: "object", additionalProperties: false, required, properties };
  if (allOf.length) s.allOf = allOf;
  return s;
}

/**
 * Pure: catalog → JSON Schema (2020-12) object. Assumes lintCatalog(cat) returned [].
 * @param {any} cat
 */
export function buildSchema(cat) {
  /** @type {Record<string, unknown>} */
  const defs = {};
  for (const s of cat.sections) {
    defs[`section.${s.kind}`] = objectSchema(s.fields, SECTION_PREFIX, {}, `Section ${s.kind} v${s.section_version}. ${s.label}`);
  }
  const sectionItems = { oneOf: cat.sections.map((/** @type {any} */ s) => ({ $ref: `#/$defs/section.${s.kind}` })) };
  const root = objectSchema(cat.envelope, "", sectionItems, "");
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: `urn:runeops:kitguide-hub:formats:${cat.format}:v${cat.schema_version}`,
    $comment: `GENERATED from catalog.json (catalog_version ${cat.catalog_version}) by scripts/gen-schema.mjs. Do not edit; run npm run gen-schema.`,
    title: `${cat.format} v${cat.schema_version}`,
    description: `${cat.format} share document. Max ${cat.max_bytes} bytes (UTF-8). The validator also refuses duplicate JSON keys, a repeated section kind or addon family, and canary strings (GUIDs, Windows paths, WTF\\Account, BattleTags, emails, runs of 11 or more digits), which JSON Schema cannot express.`,
    type: root.type,
    additionalProperties: root.additionalProperties,
    required: root.required,
    properties: root.properties,
    $defs: defs,
  };
}

/** Pure: catalog text → schema text, or throws with the lint findings. @param {string} catalogText */
export function generate(catalogText) {
  const cat = JSON.parse(catalogText);
  const findings = lintCatalog(cat);
  if (findings.length) throw new Error(`catalog lint failed:\n  ${findings.join("\n  ")}`);
  return JSON.stringify(buildSchema(cat), null, 2) + "\n";
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const check = args.includes("--check");
  const root = args.find((a) => a !== "--check") ?? ".";
  try {
    const want = generate(readFileSync(join(root, CATALOG_PATH), "utf8"));
    if (check) {
      let have = null;
      try { have = readFileSync(join(root, SCHEMA_PATH), "utf8"); } catch { /* missing */ }
      if (have !== want) {
        console.error(`check-schema: ${SCHEMA_PATH} ${have === null ? "is missing" : "differs from catalog.json"}; run npm run gen-schema`);
        process.exit(1);
      }
      console.log(`check-schema: ${SCHEMA_PATH} matches catalog.json`);
    } else {
      writeFileSync(join(root, SCHEMA_PATH), want);
      console.log(`gen-schema: wrote ${SCHEMA_PATH}`);
    }
  } catch (e) {
    console.error(`${check ? "check-schema" : "gen-schema"}: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exit(1);
  }
}
