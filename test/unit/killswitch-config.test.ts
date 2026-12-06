// H-08a: the signed narrowing-config verification library (src/killswitch/config.ts) and its App-lane contract
// (docs/killswitch-config.md). Keys are throwaway Ed25519 pairs generated here at run time; the signing helper lives
// only in this test. Nothing here is a real key, id or name.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { checkBindings } from "../../scripts/check-bindings.mjs";
import { checkBundleDeps, specifiers } from "../../scripts/check-bundle-deps.mjs";
import {
  CONFIG_CODES,
  CONFIG_FORMAT,
  CONFIG_SCHEMA_VERSION,
  DOMAIN_SEPARATION,
  KEY_ID_DOMAIN,
  MAX_DOCUMENT_BYTES,
  MAX_KILL_LIST,
  MAX_PAYLOAD_BYTES,
  MAX_READER_ID_LENGTH,
  configKeyId,
  verifyConfig,
  type VerifyResult,
} from "../../src/killswitch/config.ts";
import { validateShare } from "../../src/validate/envelope.ts";
import { ROOT } from "../helpers.ts";

const SRC = readFileSync(join(ROOT, "src/killswitch/config.ts"), "utf8");
const DOC = readFileSync(join(ROOT, "docs/killswitch-config.md"), "utf8");
const enc = new TextEncoder();
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");

type Key = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
interface Pair { priv: Key; pub: Uint8Array; id: string }
async function newPair(): Promise<Pair> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as { privateKey: Key; publicKey: Key };
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { priv: kp.privateKey, pub, id: await configKeyId(pub) };
}

/** Test-only signer: Ed25519 over `prefix || bytes` (the module has no signing code). */
async function sign(p: Pair, bytes: Uint8Array, prefix: string = DOMAIN_SEPARATION): Promise<Uint8Array> {
  const pre = enc.encode(prefix);
  const msg = new Uint8Array(pre.length + bytes.length);
  msg.set(pre);
  msg.set(bytes, pre.length);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, p.priv, msg));
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Obj = Record<string, any>;
const basePayload = (): Obj => ({
  format: "guildhub-config",
  schema_version: 1,
  sequence: 7,
  issued_at: "2026-12-06T12:00:00Z",
  min_app_version: "1.4.0",
  reader_kill_list: ["addons.inventory", "savedvariables.exporter"],
  upload_freeze: false,
});

let trusted: Pair;
let updater: Pair;
beforeAll(async () => {
  trusted = await newPair();
  updater = await newPair();
});

const opts = (lastSequence = 0) => ({ trustedKey: trusted.pub, lastSequence });

/** Wire document (string) for payload bytes, signed by `by` (default trusted) under `prefix`. */
async function wire(payload: Uint8Array | Obj, o: { by?: Pair; keyId?: string; prefix?: string; extra?: Obj } = {}): Promise<string> {
  const bytes = payload instanceof Uint8Array ? payload : enc.encode(JSON.stringify(payload));
  const by = o.by ?? trusted;
  const sig = await sign(by, bytes, o.prefix);
  return JSON.stringify({ payload: b64(bytes), key_id: o.keyId ?? by.id, signature: b64(sig), ...o.extra });
}

const refused = (code: string): VerifyResult => ({ ok: false, code } as VerifyResult);
const codeOf = (r: VerifyResult): string => (r.ok ? "ok" : r.code);

describe("acceptance 1: a pinned-key config verifies and returns only narrowing data", () => {
  it("returns exactly the five narrowing fields, frozen, from string, bytes and ArrayBuffer input", async () => {
    const text = await wire(basePayload());
    const bytes = enc.encode(text);
    for (const input of [text, bytes, bytes.buffer]) {
      const r = await verifyConfig(input, opts());
      expect(r).toEqual({
        ok: true,
        config: { sequence: 7, issued_at: "2026-12-06T12:00:00Z", min_app_version: "1.4.0", reader_kill_list: ["addons.inventory", "savedvariables.exporter"], upload_freeze: false },
      });
      if (!r.ok) continue;
      expect(Object.keys(r.config).sort()).toEqual(["issued_at", "min_app_version", "reader_kill_list", "sequence", "upload_freeze"]);
      expect(Object.isFrozen(r)).toBe(true);
      expect(Object.isFrozen(r.config)).toBe(true);
      expect(Object.isFrozen(r.config.reader_kill_list)).toBe(true);
    }
  });

  it("an absent min_app_version means no floor (null); an empty kill list and a freeze are accepted", async () => {
    const p = basePayload();
    delete p.min_app_version;
    p.reader_kill_list = [];
    p.upload_freeze = true;
    const r = await verifyConfig(await wire(p), opts());
    expect(r).toEqual({ ok: true, config: { sequence: 7, issued_at: "2026-12-06T12:00:00Z", min_app_version: null, reader_kill_list: [], upload_freeze: true } });
  });

  it("is pure: the same input verifies the same way twice", async () => {
    const text = await wire(basePayload());
    expect(await verifyConfig(text, opts())).toEqual(await verifyConfig(text, opts()));
  });

  it("the key id is SHA-256 over the key-id domain and the raw key, first 16 bytes in lower-case hex", async () => {
    const pre = enc.encode(KEY_ID_DOMAIN);
    const msg = new Uint8Array([...pre, ...trusted.pub]);
    const want = Buffer.from(new Uint8Array(await crypto.subtle.digest("SHA-256", msg)).slice(0, 16)).toString("hex");
    expect(trusted.id).toBe(want);
    expect(trusted.id).toMatch(/^[0-9a-f]{32}$/);
    expect(KEY_ID_DOMAIN).toBe("guildhub-config/key-id/v1\0");
  });
});

describe("acceptance 2: signature integrity, each failure its own code", () => {
  it("a one-bit change to the payload is bad_signature", async () => {
    const bytes = enc.encode(JSON.stringify(basePayload()));
    const sig = await sign(trusted, bytes);
    for (const i of [0, 10, bytes.length - 1]) {
      const flipped = bytes.slice();
      flipped[i] = (flipped[i] ?? 0) ^ 0x01;
      const text = JSON.stringify({ payload: b64(flipped), key_id: trusted.id, signature: b64(sig) });
      expect(await verifyConfig(text, opts())).toEqual(refused("bad_signature"));
    }
  });

  it("a one-bit change to the signature is bad_signature", async () => {
    const bytes = enc.encode(JSON.stringify(basePayload()));
    const sig = await sign(trusted, bytes);
    sig[5] = (sig[5] ?? 0) ^ 0x80;
    expect(await verifyConfig(JSON.stringify({ payload: b64(bytes), key_id: trusted.id, signature: b64(sig) }), opts())).toEqual(refused("bad_signature"));
  });

  it("a truncated, over-long or non-base64 signature is malformed_signature", async () => {
    const bytes = enc.encode(JSON.stringify(basePayload()));
    const sig = await sign(trusted, bytes);
    const bad = [
      b64(sig.slice(0, 63)),
      b64(sig.slice(0, 32)),
      b64(new Uint8Array([...sig, 0])),
      b64(sig).slice(0, 80),
      b64(sig).replace(/=+$/, ""),
      b64(sig).replace(/\+/g, "-").replace(/\//g, "_") + "!",
      " " + b64(sig),
      123,
      [b64(sig)],
      { sig: b64(sig) },
      true,
    ];
    for (const signature of bad) {
      const text = JSON.stringify({ payload: b64(bytes), key_id: trusted.id, signature });
      expect(await verifyConfig(text, opts()), JSON.stringify(typeof signature)).toEqual(refused("malformed_signature"));
    }
  });

  it("a missing, null or empty signature is missing_signature", async () => {
    const bytes = enc.encode(JSON.stringify(basePayload()));
    for (const extra of [{}, { signature: null }, { signature: "" }]) {
      const text = JSON.stringify({ payload: b64(bytes), key_id: trusted.id, ...extra });
      expect(await verifyConfig(text, opts())).toEqual(refused("missing_signature"));
    }
  });

  it("the signature is checked over the exact received bytes, not a re-serialization", async () => {
    const spaced = enc.encode('{\r\n  "format": "guildhub-config", "schema_version": 1, "sequence": 7,\r\n  "issued_at": "2026-12-06T12:00:00Z", "reader_kill_list": [], "upload_freeze": true\r\n}');
    const sig = await sign(trusted, spaced);
    const ok = await verifyConfig(JSON.stringify({ payload: b64(spaced), key_id: trusted.id, signature: b64(sig) }), opts());
    expect(ok.ok).toBe(true);
    const compact = enc.encode(JSON.stringify(JSON.parse(new TextDecoder().decode(spaced))));
    expect(await verifyConfig(JSON.stringify({ payload: b64(compact), key_id: trusted.id, signature: b64(sig) }), opts())).toEqual(refused("bad_signature"));
  });

  it("the signature is checked before the payload is parsed: an unsigned hostile payload is bad_signature, not malformed or schema", async () => {
    const goodSig = await sign(trusted, enc.encode(JSON.stringify(basePayload())));
    for (const hostile of ["{not json", '{"format":"guildhub-config","enable":true}', '{"a":1,"a":2}', "\ufeff{}"]) {
      const text = JSON.stringify({ payload: b64(enc.encode(hostile)), key_id: trusted.id, signature: b64(goodSig) });
      expect(await verifyConfig(text, opts())).toEqual(refused("bad_signature"));
    }
  });
});

describe("acceptance 3: wrong key and missing domain separation", () => {
  it("a config signed by another key (updater-key stand-in) under its own key id is wrong_key", async () => {
    expect(await verifyConfig(await wire(basePayload(), { by: updater }), opts())).toEqual(refused("wrong_key"));
  });

  it("the other key's signature under the trusted key id is bad_signature", async () => {
    expect(await verifyConfig(await wire(basePayload(), { by: updater, keyId: trusted.id }), opts())).toEqual(refused("bad_signature"));
  });

  it("a trusted-key signature under a foreign key id is wrong_key", async () => {
    expect(await verifyConfig(await wire(basePayload(), { keyId: updater.id }), opts())).toEqual(refused("wrong_key"));
  });

  it.each([
    ["no prefix", ""],
    ["prefix without the NUL", "guildhub-config/v1"],
    ["another version", "guildhub-config/v2\0"],
    ["another purpose (share)", "guildhub-share/v1\0"],
    ["another purpose (device request)", "KG-SIG-V1\n"],
    ["the key-id domain", "guildhub-config/key-id/v1\0"],
  ])("the same payload signed by the trusted key with %s is bad_signature", async (_name, prefix) => {
    expect(await verifyConfig(await wire(basePayload(), { prefix }), opts())).toEqual(refused("bad_signature"));
  });

  it("the domain-separation prefix is the documented string", () => {
    expect(DOMAIN_SEPARATION).toBe("guildhub-config/v1\0");
  });
});

describe("acceptance 4: sequence and replay", () => {
  const withSeq = (sequence: unknown): Obj => ({ ...basePayload(), sequence });

  it("lower than the last accepted sequence is stale_sequence", async () => {
    expect(await verifyConfig(await wire(withSeq(6)), opts(7))).toEqual(refused("stale_sequence"));
    expect(await verifyConfig(await wire(withSeq(1)), opts(Number.MAX_SAFE_INTEGER))).toEqual(refused("stale_sequence"));
  });

  it("equal or higher passes; a fresh install (0) accepts sequence 1", async () => {
    for (const [seq, last] of [[7, 7], [8, 7], [1, 0], [Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER - 1]] as const) {
      const r = await verifyConfig(await wire(withSeq(seq)), opts(last));
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.config.sequence).toBe(seq);
    }
  });

  it.each([[0], [-1], [1.5], [2 ** 53], [1e300], ["5"], [null], [true], [[1]], [{ n: 1 }]])("sequence %j is schema", async (seq) => {
    expect(await verifyConfig(await wire(withSeq(seq)), opts())).toEqual(refused("schema"));
  });

  it("a big integer literal beyond 2^53 is schema even when it rounds to a safe-looking value", async () => {
    const text = JSON.stringify(basePayload()).replace('"sequence":7', '"sequence":9007199254740993');
    expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("schema"));
  });

  it.each([
    ["1.0000000000000001"], ["9007199254740990.9"], ["7.0"], ["7.00"], ["7e0"], ["7E0"], ["7e+0"], ["70e-1"], ["0.7e1"], ["1.0"],
  ])("a sequence literal %s that JSON.parse would round to a safe integer is schema", async (lit) => {
    expect(JSON.parse(lit)).toSatisfy(Number.isSafeInteger);
    const text = JSON.stringify(basePayload()).replace('"sequence":7', `"sequence":${lit}`);
    expect(text).toContain(lit);
    expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("schema"));
  });

  it.each([["1.0"], ["1e0"], ["10e-1"], ["1.0000000000000001"]])("a schema_version literal %s is schema", async (lit) => {
    const text = JSON.stringify(basePayload()).replace('"schema_version":1', `"schema_version":${lit}`);
    expect(text).toContain(lit);
    expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("schema"));
  });

  it("dots and e's inside strings, true/false and whitespace around integers are not mistaken for inexact numbers", async () => {
    const text =
      '{ "format" : "guildhub-config", "schema_version" : 1 , "sequence" :\n7 , "issued_at" : "2026-12-06T12:00:00Z", "min_app_version" : "1.4.0", "reader_kill_list" : ["a1e.b2e", "addons.v2e"], "upload_freeze" : true }';
    const r = await verifyConfig(await wire(enc.encode(text)), opts());
    expect(r).toEqual({ ok: true, config: { sequence: 7, issued_at: "2026-12-06T12:00:00Z", min_app_version: "1.4.0", reader_kill_list: ["a1e.b2e", "addons.v2e"], upload_freeze: true } });
  });

  it("a missing sequence is schema", async () => {
    const p = basePayload();
    delete p.sequence;
    expect(await verifyConfig(await wire(p), opts())).toEqual(refused("schema"));
  });

  it.each([[-1], [1.5], [Number.NaN], [2 ** 53], ["0"], [null], [undefined], [1n]])("lastSequence %s is bad_options", async (last) => {
    const r = await verifyConfig(await wire(basePayload()), { trustedKey: trusted.pub, lastSequence: last as number });
    expect(r).toEqual(refused("bad_options"));
  });

  it("a trusted key that is not 32 raw bytes is bad_options", async () => {
    const text = await wire(basePayload());
    for (const k of [new Uint8Array(31), new Uint8Array(33), trusted.pub.buffer, b64(trusted.pub), null]) {
      expect(await verifyConfig(text, { trustedKey: k as Uint8Array, lastSequence: 0 })).toEqual(refused("bad_options"));
    }
  });
});

describe("acceptance 5: the closed schema refuses anything that enables or widens", () => {
  it.each([
    ["enable", true], ["enabled_readers", ["addons.inventory"]], ["allow", ["x"]], ["allow_upload", true], ["widen", true],
    ["reader_allow_list", ["addons.inventory"]], ["unkill", ["addons.inventory"]], ["catalog", { fields: ["x"] }],
    ["catalog_fields", ["x"]], ["consent", { "addons.inventory": true }], ["consent_groups", ["x"]],
    ["max_app_version", "9.9.9"], ["min_app_version_override", "0.0.1"], ["install", "x"], ["url", "https://example.com/"],
    ["command", "x"], ["", 1], ["__proto__", { upload_freeze: false }],
  ])("an unknown top-level field %j is schema", async (key, value) => {
    const text = JSON.stringify(basePayload()).slice(0, -1) + `,${JSON.stringify(key)}:${JSON.stringify(value)}}`;
    expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("schema"));
  });

  it("a nested field (an object where a reader id is expected) is schema", async () => {
    for (const entry of [{ id: "addons.inventory", enable: true }, { allow: true }, ["addons.inventory"], 1, null, true]) {
      expect(await verifyConfig(await wire({ ...basePayload(), reader_kill_list: [entry] }), opts())).toEqual(refused("schema"));
    }
  });

  it.each([["false"], [0], [1], [null], ["true"], [[]], [{}]])("a non-boolean upload_freeze %j is schema", async (v) => {
    expect(await verifyConfig(await wire({ ...basePayload(), upload_freeze: v }), opts())).toEqual(refused("schema"));
  });

  it("a missing upload_freeze, kill list, issued_at or schema_version is schema", async () => {
    for (const k of ["upload_freeze", "reader_kill_list", "issued_at", "schema_version"]) {
      const p = basePayload();
      Reflect.deleteProperty(p, k);
      expect(await verifyConfig(await wire(p), opts()), k).toEqual(refused("schema"));
    }
  });

  it.each([[0], [2], ["1"], [1.5], [null]])("schema_version %j is schema", async (v) => {
    expect(await verifyConfig(await wire({ ...basePayload(), schema_version: v }), opts())).toEqual(refused("schema"));
  });

  it.each([
    ["01.2.3"], ["1.02.3"], ["1.2.03"], ["1.2"], ["1.2.3.4"], ["v1.2.3"], ["1.2.3-beta"], ["1.2.3+x"], [" 1.2.3"], ["1.2.3 "],
    ["1..3"], [""], ["0.0.0"], ["1234567890.0.0"], ["１.2.3"], [null], [1], [[1, 2, 3]], [{ major: 1 }],
  ])("min_app_version %j is schema", async (v) => {
    expect(await verifyConfig(await wire({ ...basePayload(), min_app_version: v }), opts())).toEqual(refused("schema"));
  });

  it.each([["0.0.1"], ["0.1.0"], ["10.20.30"], ["999999999.999999999.999999999"]])("min_app_version %j is accepted", async (v) => {
    const r = await verifyConfig(await wire({ ...basePayload(), min_app_version: v }), opts());
    expect(r.ok && r.config.min_app_version).toBe(v);
  });

  it.each([
    ["Addons.inventory"], ["addons"], ["addons."], [".addons"], ["addons..inventory"], ["1addons.inventory"], ["addons.inventory "],
    ["addons/inventory"], ["addons.inventöry"], [""], ["a." + "b".repeat(MAX_READER_ID_LENGTH)],
  ])("kill-list entry %j is schema", async (id) => {
    expect(await verifyConfig(await wire({ ...basePayload(), reader_kill_list: [id] }), opts())).toEqual(refused("schema"));
  });

  it("a reader id at the length cap is accepted", async () => {
    const id = "a." + "b".repeat(MAX_READER_ID_LENGTH - 2);
    expect((await verifyConfig(await wire({ ...basePayload(), reader_kill_list: [id] }), opts())).ok).toBe(true);
  });

  it("duplicate or unsorted kill-list entries are schema", async () => {
    for (const list of [["addons.inventory", "addons.inventory"], ["savedvariables.exporter", "addons.inventory"], ["b.b", "a.a", "c.c"]]) {
      expect(await verifyConfig(await wire({ ...basePayload(), reader_kill_list: list }), opts())).toEqual(refused("schema"));
    }
  });

  it("a kill list at the cap is accepted, one over is schema", async () => {
    const ids = (n: number) => Array.from({ length: n }, (_, i) => `reader.r${String(i).padStart(3, "0")}`);
    expect((await verifyConfig(await wire({ ...basePayload(), reader_kill_list: ids(MAX_KILL_LIST) }), opts())).ok).toBe(true);
    expect(await verifyConfig(await wire({ ...basePayload(), reader_kill_list: ids(MAX_KILL_LIST + 1) }), opts())).toEqual(refused("schema"));
  });

  it("a kill list that is not an array is schema", async () => {
    for (const v of ["addons.inventory", null, {}, 1]) {
      expect(await verifyConfig(await wire({ ...basePayload(), reader_kill_list: v }), opts())).toEqual(refused("schema"));
    }
  });

  it.each([
    ["2026-12-06T12:00:00+00:00"], ["2026-12-06T12:00:00.000Z"], ["2026-12-06T12:00:00z"], ["2026-12-06 12:00:00Z"], ["2026-02-30T00:00:00Z"],
    ["2026-12-06T24:00:00Z"], ["2026-12-06T12:60:00Z"], ["2026-12-06T12:00:60Z"], ["2026-13-01T00:00:00Z"], ["2026-00-01T00:00:00Z"],
    ["2026-12-00T00:00:00Z"], ["2025-02-29T00:00:00Z"], [""], [1765022400], [null],
  ])("issued_at %j is schema", async (v) => {
    expect(await verifyConfig(await wire({ ...basePayload(), issued_at: v }), opts())).toEqual(refused("schema"));
  });

  it("a leap day issued_at is accepted", async () => {
    expect((await verifyConfig(await wire({ ...basePayload(), issued_at: "2028-02-29T23:59:59Z" }), opts())).ok).toBe(true);
  });

  it("the payload must be a JSON object", async () => {
    for (const text of ["[]", "null", "1", '"guildhub-config"', "true"]) {
      expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("malformed"));
    }
  });

  it("a duplicate payload key is malformed, even when the last copy is harmless", async () => {
    const text = JSON.stringify(basePayload()).replace('"upload_freeze":false', '"upload_freeze":true,"upload_freeze":false');
    expect(await verifyConfig(await wire(enc.encode(text)), opts())).toEqual(refused("malformed"));
    const fmt = JSON.stringify(basePayload()).replace('"format":"guildhub-config"', '"format":"guildhub-share","format":"guildhub-config"');
    expect(await verifyConfig(await wire(enc.encode(fmt)), opts())).toEqual(refused("malformed"));
  });

  it("a BOM or invalid UTF-8 in the signed payload is malformed", async () => {
    const bytes = enc.encode(JSON.stringify(basePayload()));
    expect(await verifyConfig(await wire(new Uint8Array([0xef, 0xbb, 0xbf, ...bytes])), opts())).toEqual(refused("malformed"));
    expect(await verifyConfig(await wire(new Uint8Array([...bytes.slice(0, 10), 0xc3, 0x28, ...bytes.slice(10)])), opts())).toEqual(refused("malformed"));
  });

  it("a signed payload over the payload cap is too_large", async () => {
    const pad = " ".repeat(MAX_DOCUMENT_BYTES);
    const bytes = enc.encode(JSON.stringify(basePayload()).slice(0, -1) + pad + "}");
    const text = await wire(bytes);
    expect(enc.encode(text).length).toBeGreaterThan(MAX_DOCUMENT_BYTES);
    expect(await verifyConfig(text, opts())).toEqual(refused("too_large"));
    // Just over the payload cap but under the document cap: still too_large (decoded size).
    const just = enc.encode(JSON.stringify(basePayload()).slice(0, -1) + " ".repeat(MAX_PAYLOAD_BYTES - JSON.stringify(basePayload()).length + 1) + "}");
    expect(just.length).toBe(MAX_PAYLOAD_BYTES + 1);
    const justText = await wire(just);
    expect(enc.encode(justText).length).toBeLessThanOrEqual(MAX_DOCUMENT_BYTES);
    expect(await verifyConfig(justText, opts())).toEqual(refused("too_large"));
  });

  it("a payload exactly at the cap verifies", async () => {
    const base = JSON.stringify(basePayload());
    const bytes = enc.encode(base.slice(0, -1) + " ".repeat(MAX_PAYLOAD_BYTES - base.length) + "}");
    expect(bytes.length).toBe(MAX_PAYLOAD_BYTES);
    expect((await verifyConfig(await wire(bytes), opts())).ok).toBe(true);
  });

  it("the verifier never returns an allow or enable capability", () => {
    expect(SRC).not.toMatch(/\b(allow|enable|widen|grant|unkill|unfreeze)\w*\s*[:=]/i);
  });
});

describe("the wire document is strict", () => {
  it("an oversized document is too_large, checked before decoding (string, bytes and ArrayBuffer)", async () => {
    const big = "x".repeat(MAX_DOCUMENT_BYTES + 1);
    expect(await verifyConfig(big, opts())).toEqual(refused("too_large"));
    expect(await verifyConfig(enc.encode(big), opts())).toEqual(refused("too_large"));
    expect(await verifyConfig(enc.encode(big).buffer, opts())).toEqual(refused("too_large"));
    // Multi-byte characters: under the cap in UTF-16 units, over it in UTF-8 bytes.
    expect(await verifyConfig("é".repeat(MAX_DOCUMENT_BYTES / 2 + 1), opts())).toEqual(refused("too_large"));
  });

  it.each([
    ["empty", ""], ["truncated", '{"payload":'], ["trailing garbage", '{"payload":"","key_id":"","signature":""}x'], ["array", "[]"],
    ["null", "null"], ["number", "1"], ["string", '"x"'], ["single quotes", "{'payload':1}"], ["BOM", "\ufeff{}"], ["lone surrogate", '{"\ud800":1}'],
  ])("%s is malformed", async (_n, text) => {
    expect(await verifyConfig(text, opts())).toEqual(refused("malformed"));
  });

  it("invalid UTF-8 bytes and a byte-order mark are malformed; a non-text input type is malformed", async () => {
    const text = enc.encode(await wire(basePayload()));
    expect(await verifyConfig(new Uint8Array([0xef, 0xbb, 0xbf, ...text]), opts())).toEqual(refused("malformed"));
    expect(await verifyConfig(new Uint8Array([...text.slice(0, 5), 0xff, ...text.slice(5)]), opts())).toEqual(refused("malformed"));
    for (const v of [null, undefined, 1, {}, [], new Uint16Array(4)]) expect(await verifyConfig(v as unknown as string, opts())).toEqual(refused("malformed"));
    expect(await verifyConfig(new Uint8Array(0), opts())).toEqual(refused("malformed"));
  });

  it("a duplicate envelope key (two signatures, two payloads) is malformed", async () => {
    const text = await wire(basePayload());
    const env = JSON.parse(text);
    const other = JSON.parse(await wire({ ...basePayload(), upload_freeze: true }));
    expect(await verifyConfig(`{"payload":"${other.payload}","payload":"${env.payload}","key_id":"${env.key_id}","signature":"${env.signature}"}`, opts())).toEqual(refused("malformed"));
    expect(await verifyConfig(`{"payload":"${env.payload}","key_id":"${env.key_id}","signature":"${other.signature}","signature":"${env.signature}"}`, opts())).toEqual(refused("malformed"));
  });

  it("an unknown envelope field is malformed", async () => {
    for (const extra of [{ enable: true }, { sequence: 9 }, { public_key: "x" }, { kid: "x" }]) {
      expect(await verifyConfig(await wire(basePayload(), { extra }), opts())).toEqual(refused("malformed"));
    }
  });

  it("a bad payload or key_id field is malformed", async () => {
    const env = JSON.parse(await wire(basePayload()));
    const bad: Obj[] = [
      { payload: undefined }, { payload: "" }, { payload: 1 }, { payload: env.payload.replace(/=+$/, "") }, { payload: env.payload + "\n" },
      { payload: env.payload.replace(/\+/g, "-").replace(/\//g, "_") + "*" }, { payload: "QR==" },
      { key_id: undefined }, { key_id: env.key_id.toUpperCase() }, { key_id: env.key_id.slice(1) }, { key_id: env.key_id + "0" }, { key_id: 1 }, { key_id: null },
    ];
    for (const change of bad) {
      const doc = { ...env, ...change };
      for (const k of Object.keys(change)) if (change[k] === undefined) Reflect.deleteProperty(doc, k);
      expect(await verifyConfig(JSON.stringify(doc), opts()), JSON.stringify(Object.keys(change))).toEqual(refused("malformed"));
    }
  });

  it("very deep nesting is refused without a stack overflow", async () => {
    const deep = "[".repeat(5000) + "]".repeat(5000);
    expect(await verifyConfig(`{"payload":${deep}}`, opts())).toEqual(refused("malformed"));
    const bytes = enc.encode(`{"format":"guildhub-config","x":${"[".repeat(3000)}${"]".repeat(3000)}}`);
    expect(await verifyConfig(await wire(bytes), opts())).toEqual(refused("schema"));
  });
});

describe("acceptance 6: family separation", () => {
  const shareDoc = (): Obj => JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8"));
  const exchangeDoc = (): Obj => ({ format: "addon-checks", schema_version: 1, generated_by: "kitguide", generated_at: "2026-12-06T12:00:00Z", checks: [] });

  it("a guildhub-share or exchange-family document given as the wire document is wrong_family", async () => {
    for (const d of [shareDoc(), exchangeDoc(), { ...exchangeDoc(), format: "waypoint-suggestions" }, { format: "guildhub-config" }]) {
      expect(await verifyConfig(JSON.stringify(d), opts())).toEqual(refused("wrong_family"));
    }
  });

  it("a top-level format member makes a signed envelope wrong_family", async () => {
    expect(await verifyConfig(await wire(basePayload(), { extra: { format: "guildhub-config" } }), opts())).toEqual(refused("wrong_family"));
  });

  it("a guildhub-share or exchange-family document signed by the trusted key as the payload is wrong_family", async () => {
    for (const d of [shareDoc(), exchangeDoc(), { ...basePayload(), format: "guildhub-share" }, { ...basePayload(), format: "guildhub-config-v2" }, { ...basePayload(), format: null }]) {
      expect(await verifyConfig(await wire(d), opts())).toEqual(refused("wrong_family"));
    }
    const p = basePayload();
    delete p.format;
    expect(await verifyConfig(await wire(p), opts())).toEqual(refused("wrong_family"));
  });

  it("the guildhub-share validator refuses the config wire document as wrong_family", async () => {
    expect(validateShare(await wire(basePayload()))).toEqual({ ok: false, reasons: [{ code: "wrong_family", path: "/format" }] });
  });

  it("the guildhub-share validator refuses the bare config payload (guildhub-config is a different format inside the guildhub-* family)", () => {
    expect(validateShare(JSON.stringify(basePayload()))).toEqual({ ok: false, reasons: [{ code: "unknown_format", path: "/format" }] });
  });

  it("the format constants name a guildhub-* document that is not guildhub-share", () => {
    expect(CONFIG_FORMAT).toBe("guildhub-config");
    expect(CONFIG_SCHEMA_VERSION).toBe(1);
  });
});

describe("fail closed without echoing input", () => {
  const MARK = "zq7marker";
  it("no result carries more than a stable code, and none contains a fragment of the input", async () => {
    const inputs: Array<string | Uint8Array> = [
      `{"${MARK}":1}`,
      `{"payload":"${MARK}","key_id":"${MARK}","signature":"${MARK}"}`,
      JSON.stringify({ format: MARK }),
      MARK.repeat(MAX_DOCUMENT_BYTES),
      await wire({ ...basePayload(), [MARK]: true }),
      await wire({ ...basePayload(), format: MARK }),
      await wire({ ...basePayload(), reader_kill_list: [`${MARK}.x`, MARK] }),
      await wire({ ...basePayload(), min_app_version: MARK }),
      await wire({ ...basePayload(), issued_at: MARK }),
      await wire(enc.encode(`{${MARK}`)),
      await wire(basePayload(), { prefix: MARK }),
      await wire(basePayload(), { by: updater }),
      await wire({ ...basePayload(), sequence: 1 }),
    ];
    const seen = new Set<string>();
    for (const input of inputs) {
      const r = await verifyConfig(input, opts(5));
      expect(r.ok).toBe(false);
      expect(Object.keys(r).sort()).toEqual(["code", "ok"]);
      expect(CONFIG_CODES).toContain(codeOf(r));
      expect(JSON.stringify(r)).not.toContain(MARK);
      expect(JSON.stringify(r)).not.toContain(trusted.id);
      seen.add(codeOf(r));
    }
    expect(seen.size).toBeGreaterThanOrEqual(6);
  });

  it("codes are stable lower-case snake_case and include every documented reason", () => {
    expect([...CONFIG_CODES].sort()).toEqual([
      "bad_options", "bad_signature", "malformed", "malformed_signature", "missing_signature", "schema", "stale_sequence", "too_large", "verify_unavailable", "wrong_family", "wrong_key",
    ]);
    for (const c of CONFIG_CODES) expect(c).toMatch(/^[a-z]+(_[a-z]+)*$/);
  });

  describe("a missing or failing platform primitive is verify_unavailable, never a throw or rejection", () => {
    afterEach(() => {
      vi.unstubAllGlobals();
    });
    const realSubtle = (): typeof crypto.subtle => globalThis.crypto.subtle;
    const subtleWith = (over: Partial<Record<"digest" | "importKey" | "verify", unknown>>): { subtle: object } => {
      const s = realSubtle();
      return { subtle: { digest: s.digest.bind(s), importKey: s.importKey.bind(s), verify: s.verify.bind(s), ...over } };
    };
    const cases: Array<[string, () => void]> = [
      ["no crypto global", () => vi.stubGlobal("crypto", undefined)],
      ["crypto without subtle", () => vi.stubGlobal("crypto", {})],
      ["no subtle.digest", () => vi.stubGlobal("crypto", subtleWith({ digest: undefined }))],
      ["subtle.digest throws", () => vi.stubGlobal("crypto", subtleWith({ digest: () => { throw new TypeError("x"); } }))],
      ["subtle.digest rejects", () => vi.stubGlobal("crypto", subtleWith({ digest: () => Promise.reject(new TypeError("x")) }))],
      ["subtle.importKey throws", () => vi.stubGlobal("crypto", subtleWith({ importKey: () => { throw new TypeError("x"); } }))],
      ["subtle.verify missing", () => vi.stubGlobal("crypto", subtleWith({ verify: undefined }))],
      ["no TextEncoder", () => vi.stubGlobal("TextEncoder", undefined)],
      ["no TextDecoder", () => vi.stubGlobal("TextDecoder", undefined)],
      ["no atob", () => vi.stubGlobal("atob", undefined)],
      ["no btoa", () => vi.stubGlobal("btoa", undefined)],
      ["no String.prototype.isWellFormed", () => Reflect.deleteProperty(String.prototype, "isWellFormed")],
    ];
    const wellFormed = Object.getOwnPropertyDescriptor(String.prototype, "isWellFormed");
    afterEach(() => {
      if (wellFormed && !Object.getOwnPropertyDescriptor(String.prototype, "isWellFormed")) Object.defineProperty(String.prototype, "isWellFormed", wellFormed);
    });
    it.each(cases)("%s", async (_name, stub) => {
      const text = await wire(basePayload());
      const bytes = enc.encode(text);
      stub();
      for (const input of [text, bytes]) {
        await expect(verifyConfig(input, opts())).resolves.toEqual(refused("verify_unavailable"));
      }
    });

    it("options whose getters throw do not make verifyConfig reject", async () => {
      const text = await wire(basePayload());
      const hostile = Object.defineProperty({}, "trustedKey", { get: () => { throw new Error("zq7marker"); } }) as never;
      const r = await verifyConfig(text, hostile);
      expect(r.ok).toBe(false);
      expect(JSON.stringify(r)).not.toContain("zq7marker");
    });
  });

  it("an all-zero trusted key (not a usable Ed25519 key) fails closed", async () => {
    const zero = new Uint8Array(32);
    const p = await newPair();
    const text = await wire(basePayload(), { by: p, keyId: await configKeyId(zero) });
    const r = await verifyConfig(text, { trustedKey: zero, lastSequence: 0 });
    expect(r.ok).toBe(false);
    expect(["bad_signature", "verify_unavailable"]).toContain(codeOf(r));
  });
});

describe("acceptance 7: one vendorable verify-only file, wired to nothing", () => {
  it("config.ts has no import, export-from, require or dynamic import", () => {
    expect(specifiers("src/killswitch/config.ts", SRC)).toEqual([]);
    expect(SRC).not.toMatch(/^\s*import\b/m);
    expect(SRC).not.toMatch(/\brequire\s*\(/);
    expect(SRC).not.toMatch(/\bimport\s*\(/);
  });

  it("config.ts holds no signing code, key generation, key export, private-key format, env or network", () => {
    for (const banned of [/\.sign\s*\(/, /generateKey/, /exportKey/, /pkcs8/i, /\bjwk\b/i, /\["sign"\]/, /"sign"/, /\bprivate/i, /\benv\b/, /process\./, /\bfetch\s*\(/, /\bDate\.now/, /console\./]) {
      expect(SRC, String(banned)).not.toMatch(banned);
    }
  });

  it("config.ts embeds no key material (no long hex or base64 runs)", () => {
    expect(SRC).not.toMatch(/[0-9a-fA-F]{32,}/);
    expect(SRC).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
  });

  it("no Worker or Discord module imports the config library (no route, no wiring)", () => {
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(ts|mts|js|mjs)$/.test(name)) files.push(p);
      }
    };
    walk(join(ROOT, "src"));
    walk(join(ROOT, "discord"));
    const importers = files
      .filter((f) => relative(ROOT, f).split("\\").join("/") !== "src/killswitch/config.ts")
      .filter((f) => specifiers(f, readFileSync(f, "utf8")).some((s: { spec: string | null }) => s.spec !== null && /killswitch\/config/.test(s.spec)));
    expect(importers).toEqual([]);
  });

  it("the bundle-deps and bindings checks still pass", () => {
    expect(checkBundleDeps(ROOT)).toEqual([]);
    expect(checkBindings(readFileSync(join(ROOT, "wrangler.jsonc"), "utf8"))).toEqual([]);
  });
});

describe("acceptance 8: the App-lane contract doc", () => {
  it("pins the two sentences", () => {
    expect(DOC).toContain("the Worker holds no signing key");
    expect(DOC).toContain("the config can only narrow");
  });

  it("documents the domain-separation and key-id strings, every code and every bound", () => {
    expect(DOC).toContain("`guildhub-config/v1\\0`");
    expect(DOC).toContain("`guildhub-config/key-id/v1\\0`");
    for (const c of CONFIG_CODES) expect(DOC, c).toContain(`\`${c}\``);
    for (const n of [MAX_DOCUMENT_BYTES, MAX_PAYLOAD_BYTES, MAX_KILL_LIST, MAX_READER_ID_LENGTH]) expect(DOC, String(n)).toContain(String(n));
    for (const s of ["offline", "sequence 0", "lastSequence", "verifyConfig", "never in this repo"]) expect(DOC, s).toContain(s);
  });

  it("carries no key material, ids or hostnames", () => {
    expect(DOC).not.toMatch(/[0-9a-fA-F]{32,}/);
    expect(DOC).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
    expect(DOC).not.toMatch(/https?:\/\/(?![a-z0-9.-]*example\.(com|org|net)\b)/);
  });
});
