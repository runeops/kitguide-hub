// H-08a: verification library for the signed narrowing config (kill switch). The App vendors this one file.
//
// Self-contained on purpose: no imports, no npm dependency, platform globals only (WebCrypto Ed25519 verify,
// SHA-256, TextEncoder/TextDecoder, atob/btoa). Verify only: it holds no key and cannot make a signature. The
// trusted public key is the caller's argument. The contract (byte format, recipe, bounds, codes) is
// docs/killswitch-config.md.
//
// Order (each gate stops at its first failure): options -> platform (verify_unavailable) -> size -> wire document
// (UTF-8, no BOM, JSON object, no duplicate keys) -> wire `format` member (wrong_family) -> closed wire fields ->
// signature shape -> payload size -> key id (wrong_key) -> Ed25519 over DOMAIN_SEPARATION || the exact received
// payload bytes (bad_signature) -> payload parse (same strictness) -> payload family -> integer-only number literals
// and the closed payload schema -> replay (stale_sequence).
// Nothing from the payload is read before its signature checks. Results carry a code only, never input text, and
// verifyConfig never throws: an unexpected platform failure anywhere is verify_unavailable.

export const CONFIG_FORMAT = "guildhub-config";
export const CONFIG_SCHEMA_VERSION = 1;
/** Signed bytes are this string's UTF-8 bytes followed by the payload bytes. */
export const DOMAIN_SEPARATION = "guildhub-config/v1\0";
/** key_id = lower-case hex of the first 16 bytes of SHA-256(KEY_ID_DOMAIN || raw 32-byte public key). */
export const KEY_ID_DOMAIN = "guildhub-config/key-id/v1\0";

/** The whole wire document, in UTF-8 bytes. */
export const MAX_DOCUMENT_BYTES = 12288;
/** The decoded payload, in bytes. */
export const MAX_PAYLOAD_BYTES = 8192;
export const MAX_KILL_LIST = 64;
export const MAX_READER_ID_LENGTH = 64;

export const CONFIG_CODES = [
  "bad_options",
  "too_large",
  "malformed",
  "wrong_family",
  "missing_signature",
  "malformed_signature",
  "wrong_key",
  "bad_signature",
  "verify_unavailable",
  "schema",
  "stale_sequence",
] as const;
export type ConfigCode = (typeof CONFIG_CODES)[number];

/** Narrowing data only. Absent fields mean "no restriction from this config", never "lift the App's own rules". */
export interface NarrowingConfig {
  readonly sequence: number;
  readonly issued_at: string;
  /** null: this config sets no version floor. */
  readonly min_app_version: string | null;
  readonly reader_kill_list: readonly string[];
  readonly upload_freeze: boolean;
}

export type VerifyResult = { readonly ok: true; readonly config: NarrowingConfig } | { readonly ok: false; readonly code: ConfigCode };

export interface VerifyOptions {
  /** The pinned kill-switch public key: 32 raw Ed25519 bytes. */
  readonly trustedKey: Uint8Array;
  /** The last sequence this install accepted; 0 on a fresh install. */
  readonly lastSequence: number;
}

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type JsonObject = { [k: string]: Json };

const WIRE_KEYS: ReadonlySet<string> = new Set(["payload", "key_id", "signature"]);
const PAYLOAD_KEYS: ReadonlySet<string> = new Set(["format", "schema_version", "sequence", "issued_at", "min_app_version", "reader_kill_list", "upload_freeze"]);
const PAYLOAD_REQUIRED = ["format", "schema_version", "sequence", "issued_at", "reader_kill_list", "upload_freeze"] as const;

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const KEY_ID = /^[0-9a-f]{32}$/;
const VERSION = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const READER_ID = /^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+$/;
const ISSUED_AT = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;

const fail = (code: ConfigCode): VerifyResult => Object.freeze({ ok: false, code });
const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const isObject = (v: unknown): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
const isSeq = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);

/** The promise's value, or `fallback` if it throws or rejects. */
async function settle<T, F>(run: () => Promise<T>, fallback: F): Promise<T | F> {
  try {
    return await run();
  } catch {
    return fallback;
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/** Canonical, padded, standard-alphabet base64 only (one spelling per byte string); null otherwise. */
function fromBase64(s: string): Uint8Array<ArrayBuffer> | null {
  if (!BASE64.test(s)) return null;
  let bin: string;
  try {
    bin = atob(s);
    if (btoa(bin) !== s) return null;
  } catch {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * One pass over JSON text that JSON.parse already accepted. `members`: ':' outside strings (same method as the share
 * validator). `inexact`: some number literal has a fraction or an exponent ('.' outside strings, or 'e'/'E' right after
 * a digit; true/false put 'u'/'s' before their 'e'). JSON.parse rounds such literals, so 1.0000000000000001 would come
 * out as the integer 1; the lexeme is the only place the fraction is still visible.
 */
function scanText(text: string): { members: number; inexact: boolean } {
  let members = 0;
  let inexact = false;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i++;
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x3a) members++;
    else if (c === 0x2e) inexact = true;
    else if (c === 0x65 || c === 0x45) {
      const p = text.charCodeAt(i - 1);
      if (p >= 0x30 && p <= 0x39) inexact = true;
    }
  }
  return { members, inexact };
}

/** Keys in all parsed objects. Iterative, so deep nesting cannot overflow the stack. */
function parsedMembers(root: Json): number {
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

/**
 * Strict UTF-8 JSON object: no BOM, no invalid bytes, no duplicate keys. null when any of that fails. `inexact` is
 * true when any number literal in the text was written with a fraction or an exponent (see scanText).
 */
function parseObject(bytes: Uint8Array): { value: JsonObject; inexact: boolean } | null {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return null;
  let text: string;
  let parsed: Json;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    parsed = JSON.parse(text) as Json;
  } catch {
    return null;
  }
  if (!isObject(parsed)) return null;
  const { members, inexact } = scanText(text);
  return members === parsedMembers(parsed) ? { value: parsed, inexact } : null;
}

function isRealInstant(s: string): boolean {
  const m = ISSUED_AT.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1).map(Number) as [number, number, number, number, number, number];
  if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || se > 59) return false;
  return d <= new Date(Date.UTC(y, mo, 0)).getUTCDate();
}

/** The closed payload schema. Returns the frozen narrowing data, or null on any violation. */
function narrowing(p: JsonObject): NarrowingConfig | null {
  for (const k of Object.keys(p)) if (!PAYLOAD_KEYS.has(k)) return null;
  for (const k of PAYLOAD_REQUIRED) if (!hasOwn(p, k)) return null;
  if (p.schema_version !== CONFIG_SCHEMA_VERSION) return null;
  const { sequence, issued_at, reader_kill_list: list, upload_freeze } = p;
  if (!isSeq(sequence) || sequence < 1) return null;
  if (typeof issued_at !== "string" || !isRealInstant(issued_at)) return null;
  if (typeof upload_freeze !== "boolean") return null;
  let floor: string | null = null;
  if (hasOwn(p, "min_app_version")) {
    const v = p.min_app_version;
    // Absent is the one spelling of "no floor": null and 0.0.0 are refused.
    if (typeof v !== "string" || !VERSION.test(v) || v === "0.0.0") return null;
    floor = v;
  }
  if (!Array.isArray(list) || list.length > MAX_KILL_LIST) return null;
  const ids: string[] = [];
  for (const id of list) {
    if (typeof id !== "string" || id.length > MAX_READER_ID_LENGTH || !READER_ID.test(id)) return null;
    const prev = ids[ids.length - 1];
    if (prev !== undefined && !(prev < id)) return null; // strictly ascending: sorted and unique
    ids.push(id);
  }
  return Object.freeze({ sequence, issued_at, min_app_version: floor, reader_kill_list: Object.freeze(ids), upload_freeze });
}

/** The key id for a raw 32-byte Ed25519 public key (see KEY_ID_DOMAIN). Rejects without WebCrypto; verifyConfig guards it. */
export async function configKeyId(publicKey: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(new TextEncoder().encode(KEY_ID_DOMAIN), publicKey)));
  let hex = "";
  for (const b of digest.subarray(0, 16)) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/** Everything verifyConfig needs from the platform is present (checked up front so a gap is never misreported). */
function platformReady(): boolean {
  const c: unknown = typeof crypto === "undefined" ? undefined : crypto;
  const subtle: unknown = typeof c === "object" && c !== null ? (c as { subtle?: unknown }).subtle : undefined;
  if (typeof subtle !== "object" || subtle === null) return false;
  const s = subtle as { digest?: unknown; importKey?: unknown; verify?: unknown };
  return (
    typeof s.digest === "function" &&
    typeof s.importKey === "function" &&
    typeof s.verify === "function" &&
    typeof TextEncoder === "function" &&
    typeof TextDecoder === "function" &&
    typeof atob === "function" &&
    typeof btoa === "function" &&
    typeof "".isWellFormed === "function"
  );
}

/**
 * Verifies one signed config wire document against the caller's pinned key and last accepted sequence.
 * Fails closed: any doubt returns a code and no config. Never throws or rejects: a missing or failing platform
 * primitive is `verify_unavailable`. Persist `config.sequence` only after `ok`.
 */
export async function verifyConfig(input: string | Uint8Array | ArrayBuffer, options: VerifyOptions): Promise<VerifyResult> {
  try {
    return await verifyUnguarded(input, options);
  } catch {
    return fail("verify_unavailable");
  }
}

async function verifyUnguarded(input: unknown, options: VerifyOptions): Promise<VerifyResult> {
  const trustedKey: unknown = options?.trustedKey;
  const lastSequence: unknown = options?.lastSequence;
  if (!(trustedKey instanceof Uint8Array) || trustedKey.length !== 32) return fail("bad_options");
  if (!isSeq(lastSequence) || lastSequence < 0) return fail("bad_options");
  if (!platformReady()) return fail("verify_unavailable");

  let bytes: Uint8Array;
  if (typeof input === "string") {
    if (input.length > MAX_DOCUMENT_BYTES) return fail("too_large");
    if (!input.isWellFormed()) return fail("malformed");
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array) bytes = input;
  else if (input instanceof ArrayBuffer) bytes = new Uint8Array(input);
  else return fail("malformed");
  if (bytes.length > MAX_DOCUMENT_BYTES) return fail("too_large");

  const wire = parseObject(bytes)?.value;
  if (!wire) return fail("malformed");
  if (hasOwn(wire, "format")) return fail("wrong_family"); // a share, exchange or bare config document
  for (const k of Object.keys(wire)) if (!WIRE_KEYS.has(k)) return fail("malformed");
  const { payload: payloadText, key_id: keyId, signature: sigText } = wire;
  if (typeof payloadText !== "string" || payloadText === "" || typeof keyId !== "string" || !KEY_ID.test(keyId)) return fail("malformed");
  const payload = fromBase64(payloadText);
  if (!payload) return fail("malformed");
  if (sigText === undefined || sigText === null || sigText === "") return fail("missing_signature");
  const sig = typeof sigText === "string" ? fromBase64(sigText) : null;
  if (!sig || sig.length !== 64) return fail("malformed_signature");
  if (payload.length > MAX_PAYLOAD_BYTES) return fail("too_large");

  const expectedId = await settle(() => configKeyId(trustedKey), null);
  if (expectedId === null) return fail("verify_unavailable");
  if (keyId !== expectedId) return fail("wrong_key");
  const key = await settle(() => crypto.subtle.importKey("raw", new Uint8Array(trustedKey), { name: "Ed25519" }, false, ["verify"]), null);
  if (!key) return fail("verify_unavailable");
  const signed = concat(new TextEncoder().encode(DOMAIN_SEPARATION), payload);
  if (!(await settle(() => crypto.subtle.verify({ name: "Ed25519" }, key, sig, signed), false))) return fail("bad_signature");

  const doc = parseObject(payload);
  if (!doc) return fail("malformed");
  if (doc.value.format !== CONFIG_FORMAT) return fail("wrong_family");
  // Every payload number (schema_version, sequence) must be a plain integer literal: no fraction, no exponent.
  if (doc.inexact) return fail("schema");
  const config = narrowing(doc.value);
  if (!config) return fail("schema");
  if (config.sequence < lastSequence) return fail("stale_sequence");
  return Object.freeze({ ok: true, config });
}
