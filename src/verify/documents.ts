// hub-v-format-verify: the Hub readers for the App-to-Hub guildhub-verify v1 claim and decide (formats/guildhub-verify/v1/
// README.md). Pure; nothing is mounted. First failure answers, in the README's order. A refusal is a stable code and a
// JSON Pointer built from fixed member names and indexes, never a value.
import { countParsedMembers, countRawMembers } from "../validate/envelope.ts";
import { canonicalKey, latinKeyShape } from "./names.ts";

export const VERIFY_CODES = ["malformed", "too_large", "wrong_family", "unknown_format", "schema_version", "wrong_kind", "schema", "too_many_characters", "duplicate_character", "key_invalid", "key_not_canonical"] as const;
export type VerifyCode = (typeof VERIFY_CODES)[number];
export type Refusal = { ok: false; code: VerifyCode; path: string };
export const MAX_CLAIM_BYTES = 4096;
export const MAX_DECIDE_BYTES = 1024;
export const MAX_CLAIM_CHARACTERS = 20;
type Obj = Record<string, unknown>;
const no = (code: VerifyCode, path = ""): Refusal => ({ ok: false, code, path });
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const closed /* exactly these members */ = (o: Obj, names: readonly string[]): boolean => Object.keys(o).length === names.length && names.every((n) => Object.hasOwn(o, n));
function open(input: unknown, max: number, kind: string, members: readonly string[]): Refusal | { ok: true; doc: Obj } {
  if (typeof input !== "string" && !(input instanceof Uint8Array)) return no("malformed");
  // The cap comes before decoding: UTF-16 length first (never more than the UTF-8 length), then bytes.
  if (input.length > max || (typeof input === "string" && new TextEncoder().encode(input).length > max)) return no("too_large");
  let text: string, doc: unknown;
  try { // fatal: bad UTF-8 throws; ignoreBOM keeps a leading BOM in the text, where JSON.parse refuses it
    text = typeof input === "string" ? input : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(input);
    doc = JSON.parse(text);
  } catch { return no("malformed"); }
  if (!isObj(doc) || countRawMembers(text) !== countParsedMembers(doc as Parameters<typeof countParsedMembers>[0])) return no("malformed");
  if (typeof doc.format !== "string" || !doc.format.startsWith("guildhub-")) return no("wrong_family", "/format");
  if (doc.format !== "guildhub-verify") return no("unknown_format", "/format");
  if (doc.schema_version !== 1) return no("schema_version", "/schema_version");
  if (doc.kind !== kind) return no("wrong_kind", "/kind");
  return closed(doc, ["format", "schema_version", "kind", ...members]) ? { ok: true, doc } : no("schema");
}
/** The key as sent when it is canonical; a refusal otherwise (never silently fixed). */
function key(v: unknown, path: string): string | Refusal {
  if (typeof v !== "string") return no("schema", path);
  const k = canonicalKey(v); // a Latin key outside the canonical range (U+024F) is not canonical: fail closed
  return k === v ? k : no(k !== null || latinKeyShape(v) ? "key_not_canonical" : "key_invalid", path);
}

export function validateClaim(input: string | Uint8Array): { ok: true; characters: readonly string[] } | Refusal {
  const r = open(input, MAX_CLAIM_BYTES, "claim", ["characters"]);
  if (!r.ok) return r;
  const list = r.doc.characters;
  if (!Array.isArray(list)) return no("schema", "/characters");
  if (list.length > MAX_CLAIM_CHARACTERS) return no("too_many_characters", "/characters");
  const keys: string[] = [];
  for (const [i, e] of list.entries()) {
    if (!isObj(e) || !closed(e, ["key"])) return no("schema", `/characters/${i}`);
    const k = key(e.key, `/characters/${i}/key`);
    if (typeof k !== "string") return k; // a repeat differing only by case is key_not_canonical first
    if (keys.includes(k)) return no("duplicate_character", `/characters/${i}`);
    keys.push(k);
  }
  return { ok: true, characters: Object.freeze(keys) };
}

export function validateDecide(input: string | Uint8Array): { ok: true; memberId: string; key: string; decision: "approve" | "reject" } | Refusal {
  const r = open(input, MAX_DECIDE_BYTES, "decide", ["member_id", "key", "decision"]);
  if (!r.ok) return r;
  const { member_id: id, decision } = r.doc;
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id)) return no("schema", "/member_id");
  const k = key(r.doc.key, "/key");
  if (typeof k !== "string") return k;
  if (decision !== "approve" && decision !== "reject") return no("schema", "/decision");
  return { ok: true, memberId: id, key: k, decision };
}
