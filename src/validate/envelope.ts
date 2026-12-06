// H-02: envelope validation. validateShare is the hub's only gate for guildhub-share documents
// (hub MODULE rules 1-4; KITGUIDE section 6). Pure: no clock, no I/O, no logging, no eval.
//
// Order: size cap (before decoding) -> UTF-8 decode + JSON.parse -> top-level object -> family
// (wrong_family / unknown_format) -> schema_version -> catalog walk -> duplicate keys. Each step before the
// walk returns one reason and stops; the walk collects every reason (up to MAX_REASONS). The duplicate-key
// check runs only on a document the walk passed, whose size the catalog bounds. Unknown things are refused,
// never dropped.
//
// Reasons carry a stable code and a JSON Pointer built only from catalog names and array indexes. They
// never contain a value from the document, nor an unknown key (an unknown key is reported at its parent).
// Store and serve the returned `doc` (re-serialized), never the raw request bytes.
import { canaryHit } from "./canary.ts";
import { CATALOG, ENVELOPE, SECTIONS, type ArrayNode, type LeafNode, type Node, type ObjectNode } from "./catalog.ts";
import { isTooLarge } from "./size.ts";

export const REASON_CODES = [
  "too_large",
  "bad_json",
  "duplicate_key",
  "wrong_type",
  "wrong_family",
  "unknown_format",
  "unknown_schema_version",
  "unknown_section_kind",
  "unknown_section_version",
  "unknown_field",
  "missing_field",
  "unexpected_field",
  "free_text",
  "pattern_mismatch",
  "enum_mismatch",
  "id_not_in_catalog",
  "out_of_range",
  "duplicate_entry",
  "canary",
] as const;

export type ReasonCode = (typeof REASON_CODES)[number];

export interface Reason {
  code: ReasonCode;
  /** JSON Pointer ("" is the whole document). Never contains document text. */
  path: string;
}

export interface InventoryEntry {
  family: string;
  version: string | null;
  version_unknown_reason?: "no_version_line" | "not_a_version_token" | "unreadable" | "not_scanned";
  managed: boolean;
  forever_compatible: boolean | null;
  unknown_reason?: "no_interface_line" | "interface_not_recognized" | "unreadable" | "not_scanned";
}

export interface InventorySection {
  kind: "addons.inventory";
  section_version: 1;
  consent_group: "addons.inventory";
  observed_at: string;
  source: "addon_files";
  confidence: "verified" | "likely" | "unverified";
  entries: InventoryEntry[];
}

export interface ShareDoc {
  format: "guildhub-share";
  schema_version: 1;
  generated_by: "addonwell" | "kitguide";
  generated_at: string;
  sections: InventorySection[];
}

export type ValidateResult = { ok: true; doc: ShareDoc } | { ok: false; reasons: Reason[] };

/** Reason lists stop growing here, which also bounds the walk on a hostile document. */
export const MAX_REASONS = 64;

/** Any character outside printable, non-space ASCII marks a string as free text. */
const NOT_TOKEN = /[^\x21-\x7e]/;

const DATE_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})/;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type JsonObject = { [k: string]: Json };

const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const isObject = (v: unknown): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);

class Reasons {
  readonly list: Reason[] = [];
  private readonly seen = new Set<string>();
  get full(): boolean {
    return this.list.length >= MAX_REASONS;
  }
  add(code: ReasonCode, path: string): void {
    const key = `${code} ${path}`;
    if (this.full || this.seen.has(key)) return;
    this.seen.add(key);
    this.list.push({ code, path });
  }
}

const refuse = (code: ReasonCode, path = ""): ValidateResult => ({ ok: false, reasons: [{ code, path }] });

/** True for a real calendar instant with hour <= 23, minute <= 59, second <= 59 (pattern already matched). */
export function isRealDateTime(s: string): boolean {
  const m = DATE_TIME.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1).map(Number) as [number, number, number, number, number, number];
  if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || se > 59) return false;
  return d <= new Date(Date.UTC(y, mo, 0)).getUTCDate();
}

/**
 * Number of object members in the JSON text: ':' outside strings. Compared with the parsed key count, a
 * difference means a duplicate key (JSON.parse keeps the last copy and silently drops the others).
 */
export function countRawMembers(text: string): number {
  let n = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i++;
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x3a) n++;
  }
  return n;
}

/** Number of keys in all objects of a parsed value. Iterative: JSON.parse accepts very deep nesting. */
export function countParsedMembers(root: Json): number {
  let n = 0;
  const stack: Json[] = [root];
  while (stack.length) {
    const v = stack.pop();
    if (Array.isArray(v)) {
      for (const item of v) if (typeof item === "object" && item !== null) stack.push(item);
    } else if (isObject(v)) {
      const values = Object.values(v);
      n += values.length;
      for (const item of values) if (typeof item === "object" && item !== null) stack.push(item);
    }
  }
  return n;
}

function checkLeaf(n: LeafNode, v: Json, path: string, r: Reasons): void {
  if (typeof v === "string" && canaryHit(v)) return r.add("canary", path);
  if (v === null) {
    if (!n.nullable) r.add("wrong_type", path);
    return;
  }
  if (n.type === "boolean") {
    if (typeof v !== "boolean") r.add("wrong_type", path);
    return;
  }
  if (n.type === "integer") {
    if (typeof v !== "number" || !Number.isSafeInteger(v)) return r.add("wrong_type", path);
    if (n.constValue !== undefined && v !== n.constValue) return r.add("enum_mismatch", path);
    if ((n.minimum !== undefined && v < n.minimum) || (n.maximum !== undefined && v > n.maximum)) r.add("out_of_range", path);
    return;
  }
  if (typeof v !== "string") return r.add("wrong_type", path);
  if (NOT_TOKEN.test(v)) return r.add("free_text", path);
  if (n.maxLength !== undefined && v.length > n.maxLength) return r.add("out_of_range", path);
  if (n.constValue !== undefined && v !== n.constValue) return r.add("enum_mismatch", path);
  if (n.enumValues && !n.enumValues.has(v)) return r.add("enum_mismatch", path);
  if (n.pattern && !n.pattern.test(v)) return r.add("pattern_mismatch", path);
  if (n.dateTime && !isRealDateTime(v)) return r.add("pattern_mismatch", path);
  if (n.ids && !n.ids.has(v)) r.add("id_not_in_catalog", path);
}

function checkObject(n: ObjectNode, v: Json, path: string, r: Reasons, skip?: ReadonlySet<string>): void {
  if (!isObject(v)) return r.add("wrong_type", path);
  for (const k of Object.keys(v)) {
    if (n.props.has(k)) continue;
    r.add("unknown_field", path);
    if (canaryHit(k)) r.add("canary", path);
  }
  for (const name of n.required) if (!hasOwn(v, name)) r.add("missing_field", `${path}/${name}`);
  for (const [field, sibling] of n.iffNull) {
    if (!hasOwn(v, sibling)) continue;
    const want = v[sibling] === null;
    if (want && !hasOwn(v, field)) r.add("missing_field", `${path}/${field}`);
    if (!want && hasOwn(v, field)) r.add("unexpected_field", `${path}/${field}`);
  }
  for (const [name, child] of n.props) {
    if (r.full) return;
    if (skip?.has(name) || !hasOwn(v, name)) continue;
    check(child, v[name] as Json, `${path}/${name}`, r);
  }
}

function checkSection(v: Json, path: string, seenKinds: Set<string>, r: Reasons): void {
  if (!isObject(v)) return r.add("wrong_type", path);
  if (!hasOwn(v, "kind")) return r.add("missing_field", `${path}/kind`);
  const kind = v.kind;
  if (typeof kind === "string" && canaryHit(kind)) return r.add("canary", `${path}/kind`);
  if (typeof kind !== "string") return r.add("wrong_type", `${path}/kind`);
  const def = SECTIONS.get(kind);
  if (!def) return r.add("unknown_section_kind", `${path}/kind`);
  if (seenKinds.has(kind)) return r.add("duplicate_entry", path);
  seenKinds.add(kind);
  if (!hasOwn(v, "section_version")) return r.add("missing_field", `${path}/section_version`);
  if (v.section_version !== def.version) return r.add("unknown_section_version", `${path}/section_version`);
  checkObject(def.node, v, path, r, SECTION_KEYS_CHECKED);
}

const SECTION_KEYS_CHECKED: ReadonlySet<string> = new Set(["kind", "section_version"]);

function checkArray(n: ArrayNode, v: Json, path: string, r: Reasons): void {
  if (!Array.isArray(v)) return r.add("wrong_type", path);
  if (v.length < n.min || v.length > n.max) {
    r.add("out_of_range", path);
    if (v.length > n.max) return;
  }
  const seenKinds = new Set<string>();
  const seenKeys = new Set<string>();
  for (let i = 0; i < v.length && !r.full; i++) {
    const item = v[i] as Json;
    const at = `${path}/${i}`;
    if (n.item === "section") {
      checkSection(item, at, seenKinds, r);
      continue;
    }
    checkObject(n.item, item, at, r);
    if (n.uniqueBy !== undefined && isObject(item)) {
      const key = item[n.uniqueBy];
      if (typeof key === "string") {
        if (seenKeys.has(key)) r.add("duplicate_entry", at);
        seenKeys.add(key);
      }
    }
  }
}

function check(n: Node, v: Json, path: string, r: Reasons): void {
  if (n.node === "leaf") checkLeaf(n, v, path, r);
  else if (n.node === "object") checkObject(n, v, path, r);
  else checkArray(n, v, path, r);
}

const ENVELOPE_KEYS_CHECKED: ReadonlySet<string> = new Set(["format", "schema_version"]);

/**
 * Validates one guildhub-share document. Accepts the raw request body (bytes) or a string.
 * Returns the parsed document only when every check passes.
 */
export function validateShare(input: string | Uint8Array | ArrayBuffer): ValidateResult {
  const raw = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  if (isTooLarge(raw)) return refuse("too_large");

  let text: string;
  let parsed: Json;
  try {
    text = typeof raw === "string" ? raw : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    parsed = JSON.parse(text) as Json;
  } catch {
    return refuse("bad_json");
  }
  if (!isObject(parsed)) return refuse("wrong_type");

  const format = parsed.format;
  if (typeof format !== "string" || !format.startsWith(CATALOG.family_prefix)) return refuse("wrong_family", "/format");
  if (format !== CATALOG.format) return refuse("unknown_format", "/format");
  if (parsed.schema_version !== CATALOG.schema_version) return refuse("unknown_schema_version", "/schema_version");

  const r = new Reasons();
  checkObject(ENVELOPE, parsed, "", r, ENVELOPE_KEYS_CHECKED);
  if (r.list.length) return { ok: false, reasons: r.list };
  if (countRawMembers(text) !== countParsedMembers(parsed)) return refuse("duplicate_key");
  return { ok: true, doc: parsed as unknown as ShareDoc };
}
