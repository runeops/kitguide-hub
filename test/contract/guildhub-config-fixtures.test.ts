// H-08-docs contract: the published guildhub-config v1 tree (formats/guildhub-config/v1) agrees with the unchanged
// verifier (src/killswitch/config.ts) and with docs/killswitch-config.md. Keys are throwaway Ed25519 pairs made here at
// run time; the tree holds no key, key id or signature. Nothing here is a real key, id or name.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { CONFIG_TREE, DIGESTS, TREE, TREES, checkDigests, listTree, renderDigests } from "../../scripts/fixtures-digest.mjs";
import { CATALOG_PATH, SCHEMA_PATH } from "../../scripts/gen-schema.mjs";
import { scanFiles } from "../../scripts/secret-scan.mjs";
import {
  CONFIG_CODES,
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
import { keywords, makeValidator } from "./mini-schema.ts";

const DIR = join(ROOT, CONFIG_TREE);
const FIX = join(DIR, "fixtures");
const KINDS = ["valid", "invalid", "refuse-family"] as const;

type Obj = Record<string, unknown>;
type Expected = { ok: true } | { ok: false; code: string };
const readJson = (p: string): Obj => JSON.parse(readFileSync(p, "utf8")) as Obj;
const EXPECTED = (readJson(join(FIX, "EXPECTED.json")) as { fixtures: Record<string, Expected> }).fixtures;
const PAYLOAD_SCHEMA = readJson(join(DIR, "payload.schema.json"));
const WIRE_SCHEMA = readJson(join(DIR, "wire.schema.json"));
const payloadAccepts = makeValidator(PAYLOAD_SCHEMA);
const wireAccepts = makeValidator(WIRE_SCHEMA);

const fixtureFiles = (kind: string): string[] => readdirSync(join(FIX, kind)).filter((f) => f.endsWith(".json")).sort();
const ALL = KINDS.flatMap((k) => fixtureFiles(k).map((f) => `${k}/${f}`));
const read = (rel: string): Buffer => readFileSync(join(FIX, rel));
const byKind = (k: string): string[] => ALL.filter((f) => f.startsWith(`${k}/`));

const DOC = readFileSync(join(ROOT, "docs/killswitch-config.md"), "utf8");
const TREE_README = readFileSync(join(DIR, "README.md"), "utf8");
const ROOT_README = readFileSync(join(ROOT, "README.md"), "utf8");

/** Invalid fixtures payload.schema.json accepts on its own; only verifyConfig refuses them (see the tree README). */
const VERIFIER_ONLY = new Set([
  "invalid/schema_sequence_fraction.json",
  "invalid/schema_issued_at_not_real.json",
  "invalid/schema_kill_list_unsorted.json",
  "invalid/schema_kill_list_duplicate.json",
  "invalid/malformed_duplicate_key.json",
]);
/** Not a JSON object a schema can be evaluated on. */
const NOT_JSON = new Set(["invalid/malformed_bad_json.json", "invalid/malformed_bom.json"]);

// ---- run-time throwaway signing (test only; the repo has no signing code) ----
type Key = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
interface Pair { priv: Key; pub: Uint8Array; id: string }
let trusted: Pair;
beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as { privateKey: Key; publicKey: Key };
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  trusted = { priv: kp.privateKey, pub, id: await configKeyId(pub) };
});

const enc = new TextEncoder();
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
async function signedWire(payload: Uint8Array): Promise<string> {
  const pre = enc.encode(DOMAIN_SEPARATION);
  const msg = new Uint8Array(pre.length + payload.length);
  msg.set(pre);
  msg.set(payload, pre.length);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, trusted.priv, msg));
  return JSON.stringify({ payload: b64(payload), key_id: trusted.id, signature: b64(sig) });
}
const verify = (doc: string | Uint8Array): Promise<VerifyResult> => verifyConfig(doc, { trustedKey: trusted.pub, lastSequence: 0 });
const resultOf = (r: VerifyResult): Expected => (r.ok ? { ok: true } : { ok: false, code: r.code });

/** Every object schema anywhere in `s` (root, properties, items, not, ...). */
function objectSchemas(s: unknown, out: Obj[] = []): Obj[] {
  if (Array.isArray(s)) for (const x of s) objectSchemas(x, out);
  else if (typeof s === "object" && s !== null) {
    const o = s as Obj;
    if (o.type === "object" || "properties" in o || "required" in o) out.push(o);
    for (const [k, v] of Object.entries(o)) if (k !== "const" && k !== "enum" && k !== "required") objectSchemas(v, out);
  }
  return out;
}

describe("tree layout", () => {
  it("is its own sibling tree of formats/guildhub/v1, and both are published", () => {
    expect(CONFIG_TREE).toBe("formats/guildhub-config/v1");
    expect(TREES).toEqual(["formats/guildhub/v1", "formats/guildhub-config/v1", "formats/guildhub-verify/v1"]);
    expect(TREE).toBe("formats/guildhub/v1");
  });

  it("holds exactly the README, both schemas, .gitattributes, DIGESTS.txt and fixtures, and no share-catalog files", () => {
    const list = listTree(DIR, CONFIG_TREE);
    expect(list.filter((p) => !p.startsWith("fixtures/"))).toEqual([".gitattributes", "README.md", "payload.schema.json", "wire.schema.json"]);
    expect(list.filter((p) => p.startsWith("fixtures/") && !/^fixtures\/(valid|invalid|refuse-family)\/[a-z0-9_-]+\.json$/.test(p))).toEqual(["fixtures/EXPECTED.json", "fixtures/refuse-family/SOURCE.txt"]);
    expect(readdirSync(DIR).sort()).toEqual([".gitattributes", DIGESTS, "README.md", "fixtures", "payload.schema.json", "wire.schema.json"]);
    expect(readFileSync(join(DIR, ".gitattributes"), "utf8").split("\n")).toContain("* -text");
  });

  it("check-schema / gen-schema stay share-catalog-only", () => {
    expect(CATALOG_PATH).toBe("formats/guildhub/v1/catalog.json");
    expect(SCHEMA_PATH).toBe("formats/guildhub/v1/envelope.schema.json");
    for (const s of [PAYLOAD_SCHEMA, WIRE_SCHEMA]) {
      expect(String(s.$comment)).toContain("Hand-written");
      expect(String(s.$comment)).not.toMatch(/GENERATED/);
    }
  });

  it("DIGESTS.txt pins every file in the tree, in canonical sha256sum form", () => {
    const text = readFileSync(join(DIR, DIGESTS), "utf8");
    const entries = listTree(DIR, CONFIG_TREE).map((p): [string, Buffer] => [p, readFileSync(join(DIR, p))]);
    expect(checkDigests(text, entries)).toEqual([]);
    expect(text).toBe(renderDigests(entries));
  });

  it("every fixture fits the payload bound, so no expected code is really too_large", () => {
    for (const f of ALL) expect(read(f).length, f).toBeLessThanOrEqual(MAX_PAYLOAD_BYTES);
  });
});

describe("hand-written closed schemas", () => {
  it.each([["payload", PAYLOAD_SCHEMA], ["wire", WIRE_SCHEMA]] as const)("the %s schema is 2020-12 with additionalProperties false on every object", (_n, s) => {
    expect(s.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
    const objects = objectSchemas(s);
    expect(objects.length).toBeGreaterThan(0);
    for (const o of objects) expect(o.additionalProperties).toBe(false);
    // Only keywords the test evaluator knows (it throws on anything else, so nothing is silently ignored).
    expect(() => makeValidator(s)({})).not.toThrow();
    expect([...keywords(s)].filter((k) => !["$schema", "$id", "$comment", "title", "description", "type", "const", "pattern", "maxLength", "minimum", "maximum", "maxItems", "items", "required", "properties", "additionalProperties", "not"].includes(k))).toEqual([]);
  });

  it("the payload schema's fields and required set are exactly the documented payload table", () => {
    const rows = [...DOC.matchAll(/^\| `([a-z_]+)` \| (yes|no) \|/gm)].map((m) => [m[1] as string, m[2] as string] as const);
    expect(rows.length).toBe(7);
    expect(Object.keys(PAYLOAD_SCHEMA.properties as Obj).sort()).toEqual(rows.map(([f]) => f).sort());
    expect([...(PAYLOAD_SCHEMA.required as string[])].sort()).toEqual(rows.filter(([, r]) => r === "yes").map(([f]) => f).sort());
    expect(TREE_README).toContain(DOC.slice(DOC.indexOf("| Field | Required | Value |"), DOC.indexOf("| `upload_freeze` | yes | `true` or `false` |")));
  });

  it("the payload schema's required set matches what verifyConfig refuses when a field is missing", async () => {
    const base = readJson(join(FIX, "valid/config.json"));
    for (const k of Object.keys(PAYLOAD_SCHEMA.properties as Obj)) {
      const p = Object.fromEntries(Object.entries(base).filter(([key]) => key !== k));
      const required = (PAYLOAD_SCHEMA.required as string[]).includes(k);
      expect(payloadAccepts(p), k).toBe(!required);
      expect((await verify(await signedWire(enc.encode(JSON.stringify(p))))).ok, k).toBe(!required);
    }
    const extra = { ...base, reader_allow_list: [] };
    expect(payloadAccepts(extra)).toBe(false);
    expect(await verify(await signedWire(enc.encode(JSON.stringify(extra))))).toEqual({ ok: false, code: "schema" });
  });

  it("the wire schema names exactly payload, key_id and signature, all required, with no format member", async () => {
    expect(Object.keys(WIRE_SCHEMA.properties as Obj).sort()).toEqual(["key_id", "payload", "signature"]);
    expect([...(WIRE_SCHEMA.required as string[])].sort()).toEqual(["key_id", "payload", "signature"]);
    const wire = JSON.parse(await signedWire(read("valid/config.json"))) as Obj;
    expect(wireAccepts(wire)).toBe(true);
    expect(wireAccepts({ ...wire, format: "guildhub-config" })).toBe(false);
    expect(wireAccepts({ ...wire, payload: "" })).toBe(false);
    expect(wireAccepts({ ...wire, key_id: (wire.key_id as string).toUpperCase() })).toBe(false);
    const unsigned = { ...wire };
    delete unsigned.signature;
    expect(wireAccepts(unsigned)).toBe(false);
    // A payload at the 8192-byte bound fits the schema's base64 length (10924). 8193 bytes also encode to 10924
    // characters, so that one byte is the verifier's too_large (decoded size), not the schema's; 8194 is over both.
    expect(wireAccepts({ ...wire, payload: b64(new Uint8Array(MAX_PAYLOAD_BYTES)) })).toBe(true);
    expect(b64(new Uint8Array(MAX_PAYLOAD_BYTES + 1)).length).toBe(10924);
    expect(wireAccepts({ ...wire, payload: b64(new Uint8Array(MAX_PAYLOAD_BYTES + 2)) })).toBe(false);
  });

  it("the wire schema's base64 patterns accept only canonical base64 (the verifier's spelling)", () => {
    const payload = (WIRE_SCHEMA.properties as Record<string, Obj>).payload as Obj;
    const signature = (WIRE_SCHEMA.properties as Record<string, Obj>).signature as Obj;
    const p = new RegExp(payload.pattern as string, "u");
    const s = new RegExp(signature.pattern as string, "u");
    for (let n = 1; n <= 7; n++) {
      const bytes = new Uint8Array(n).fill(0xff);
      expect(p.test(b64(bytes)), String(n)).toBe(true);
    }
    expect(p.test("QQ==")).toBe(true);
    expect(p.test("QR==")).toBe(false); // non-zero trailing bits
    expect(p.test("QUI=")).toBe(true);
    expect(p.test("QUJ=")).toBe(false);
    expect(p.test("QUJD\n")).toBe(false);
    expect(s.test(b64(new Uint8Array(64).fill(0xff)))).toBe(true);
    expect(s.test(b64(new Uint8Array(63)))).toBe(false);
    expect(s.test(b64(new Uint8Array(65)))).toBe(false);
  });
});

describe("fixtures ↔ EXPECTED.json ↔ verifyConfig", () => {
  it("EXPECTED.json lists every fixture and nothing else, with known codes only", () => {
    expect(Object.keys(EXPECTED).sort()).toEqual([...ALL].sort());
    for (const [f, e] of Object.entries(EXPECTED)) {
      if (e.ok) expect(f.startsWith("valid/"), f).toBe(true);
      else expect(CONFIG_CODES as readonly string[], f).toContain(e.code);
    }
  });

  it("invalid fixtures are named by their code, and refuse-family fixtures are wrong_family", () => {
    for (const f of byKind("invalid")) {
      const e = EXPECTED[f] as { ok: false; code: string };
      expect(f.slice("invalid/".length).startsWith(`${e.code}_`), f).toBe(true);
    }
    for (const f of byKind("refuse-family")) expect(EXPECTED[f], f).toEqual({ ok: false, code: "wrong_family" });
  });

  it("covers the required cases", () => {
    expect(byKind("valid")).toEqual(expect.arrayContaining(["valid/config.json", "valid/config_no_min_app_version.json"]));
    expect(readJson(join(FIX, "valid/config.json"))).toHaveProperty("min_app_version");
    expect(readJson(join(FIX, "valid/config_no_min_app_version.json"))).not.toHaveProperty("min_app_version");
    expect(byKind("invalid")).toEqual(expect.arrayContaining([
      "invalid/schema_unknown_field.json",
      "invalid/schema_missing_field.json",
      "invalid/schema_sequence_zero.json",
      "invalid/schema_sequence_fraction.json",
      "invalid/schema_upload_freeze_not_boolean.json",
      "invalid/schema_kill_list_unsorted.json",
      "invalid/schema_kill_list_duplicate.json",
      "invalid/schema_min_app_version_leading_zero.json",
      "invalid/schema_min_app_version_zero.json",
      "invalid/schema_min_app_version_null.json",
    ]));
    expect(byKind("refuse-family")).toEqual(["refuse-family/addon-checks.json", "refuse-family/guildhub-share.json"]);
  });

  it.each(byKind("valid"))("%s, signed at run time with a throwaway key, verifies and returns exactly its narrowing data", async (f) => {
    const bytes = read(f);
    const payload = JSON.parse(bytes.toString("utf8")) as Obj;
    expect(payloadAccepts(payload)).toBe(true);
    const r = await verify(await signedWire(bytes));
    expect(resultOf(r)).toEqual(EXPECTED[f]);
    expect(r).toEqual({
      ok: true,
      config: {
        sequence: payload.sequence,
        issued_at: payload.issued_at,
        min_app_version: payload.min_app_version ?? null,
        reader_kill_list: payload.reader_kill_list,
        upload_freeze: payload.upload_freeze,
      },
    });
  });

  it("the bounds fixture sits exactly on every upper bound", () => {
    const p = readJson(join(FIX, "valid/config_bounds.json")) as { sequence: number; reader_kill_list: string[]; min_app_version: string };
    expect(p.sequence).toBe(Number.MAX_SAFE_INTEGER);
    expect(p.reader_kill_list.length).toBe(MAX_KILL_LIST);
    expect(Math.max(...p.reader_kill_list.map((id) => id.length))).toBe(MAX_READER_ID_LENGTH);
    expect(p.min_app_version).toBe("999999999.999999999.999999999");
  });

  it.each(byKind("invalid"))("%s, signed at run time, is refused with its EXPECTED code", async (f) => {
    const bytes = read(f);
    expect(resultOf(await verify(await signedWire(bytes)))).toEqual(EXPECTED[f]);
    if (NOT_JSON.has(f)) return;
    // The schema is necessary but not sufficient: it refuses every invalid fixture except the documented verifier-only ones.
    expect(payloadAccepts(JSON.parse(bytes.toString("utf8"))), f).toBe(VERIFIER_ONLY.has(f));
  });

  it("the README names exactly the verifier-only invalid fixtures", () => {
    for (const f of VERIFIER_ONLY) if (!f.includes("malformed_")) expect(TREE_README).toContain(`\`${f.slice("invalid/".length, -".json".length)}\``);
    expect(TREE_README).toContain("`malformed_*`");
  });

  it.each(byKind("refuse-family"))("%s is refused as the wire document and when signed as a payload", async (f) => {
    const bytes = read(f);
    expect(bytes.length).toBeLessThanOrEqual(MAX_PAYLOAD_BYTES);
    expect(resultOf(await verify(bytes))).toEqual(EXPECTED[f]);
    expect(resultOf(await verify(bytes.toString("utf8")))).toEqual(EXPECTED[f]);
    expect(resultOf(await verify(await signedWire(bytes)))).toEqual(EXPECTED[f]);
    expect(wireAccepts(JSON.parse(bytes.toString("utf8")))).toBe(false);
    expect(payloadAccepts(JSON.parse(bytes.toString("utf8")))).toBe(false);
  });

  it("refuse-family fixtures are byte copies of their share-tree sources, and the share validator still refuses the config fixtures", () => {
    const source = readFileSync(join(FIX, "refuse-family/SOURCE.txt"), "utf8");
    const copies: Array<[string, string]> = [
      ["guildhub-share.json", "formats/guildhub/v1/fixtures/valid/share.json"],
      ["addon-checks.json", "formats/guildhub/v1/fixtures/refuse-family/addon-checks.json"],
    ];
    for (const [name, src] of copies) {
      expect(source).toContain(`${name}`);
      expect(source).toContain(src);
      expect(read(`refuse-family/${name}`).equals(readFileSync(join(ROOT, src))), name).toBe(true);
    }
    expect(validateShare(read("refuse-family/guildhub-share.json"))).toMatchObject({ ok: true });
    for (const f of byKind("valid")) expect(validateShare(read(f)), f).toEqual({ ok: false, reasons: [{ code: "unknown_format", path: "/format" }] });
  });
});

/** Key-like strings: hex of 32+ (a key id, a raw key), base64 of 40+ (a 44-char key, an 88-char signature), PEM armour. */
function keyLike(text: string): string[] {
  const hex = text.match(/[0-9a-fA-F]{32,}/g) ?? [];
  // A lower-case repo path (SOURCE.txt) is a long base64-alphabet run but not a key.
  const base64 = (text.match(/[A-Za-z0-9+/]{40,}={0,2}/g) ?? []).filter((run) => !/^[a-z0-9/]+$/.test(run));
  const pem = text.match(/-----(BEGIN|END) [A-Z ]*-----/g) ?? [];
  return [...hex, ...base64, ...pem];
}

describe("no key material", () => {
  const files = listTree(DIR, CONFIG_TREE);

  it("the key-material scan catches a real run-time key, key id, signature and wire document", async () => {
    const wire = await signedWire(read("valid/config.json"));
    const w = JSON.parse(wire) as Record<string, string>;
    for (const s of [b64(trusted.pub), Buffer.from(trusted.pub).toString("hex"), trusted.id, w.signature as string, wire]) expect(keyLike(`x ${s} y`).length, s.slice(0, 8)).toBeGreaterThan(0);
    // Built at run time so this source never holds PEM armour that npm run secret-scan flags (CI fixup 3).
    const dashes = "-".repeat(5);
    expect(keyLike(`${dashes}${["BEGIN", "PRIVATE", "KEY"].join(" ")}${dashes}`)).not.toEqual([]);
  });

  it("the repo secret scan finds nothing in this test, the digest tooling or the published config tree", () => {
    const own = ["test/contract/guildhub-config-fixtures.test.ts", "test/contract/fixtures-digest.test.ts", "scripts/fixtures-digest.mjs", "docs/killswitch-config.md", "README.md"];
    const tree = files.map((p) => `${CONFIG_TREE}/${p}`);
    expect(scanFiles(ROOT, [...own, ...tree])).toEqual([]);
  });

  it("no file in the tree (DIGESTS.txt aside) holds a key, key id, signature or signed wire document", () => {
    for (const p of files) {
      const text = readFileSync(join(DIR, p), "latin1");
      expect(keyLike(text), p).toEqual([]);
      if (p.startsWith("fixtures/") && p.endsWith(".json") && !p.includes("malformed_")) {
        const doc = JSON.parse(text) as Obj;
        for (const k of ["payload", "key_id", "signature", "public_key", "private_key", "key"]) expect(Object.hasOwn(doc, k), `${p}: ${k}`).toBe(false);
      }
    }
  });

  it("no fixture verifies unsigned: each needs the run-time key", async () => {
    for (const f of ALL) expect((await verify(read(f))).ok, f).toBe(false);
  });
});

describe("docs", () => {
  it("the tree README documents the byte format, domain separation, bounds, codes and the two sentences", () => {
    for (const s of ["the Worker holds no signing key", "the config can only narrow", "never in this repo", "offline", "`* -text`", "sha256sum", "verifyConfig"]) expect(TREE_README, s).toContain(s);
    expect(TREE_README).toContain("`guildhub-config/v1\\0`");
    expect(TREE_README).toContain("`guildhub-config/key-id/v1\\0`");
    expect(DOMAIN_SEPARATION).toBe("guildhub-config/v1\0");
    expect(KEY_ID_DOMAIN).toBe("guildhub-config/key-id/v1\0");
    for (const c of CONFIG_CODES) expect(TREE_README, c).toContain(`| \`${c}\` |`);
    for (const n of [MAX_DOCUMENT_BYTES, MAX_PAYLOAD_BYTES, MAX_KILL_LIST, MAX_READER_ID_LENGTH]) expect(TREE_README, String(n)).toContain(String(n));
    for (const f of Object.keys(PAYLOAD_SCHEMA.properties as Obj)) expect(TREE_README, f).toContain(`| \`${f}\` |`);
  });

  it("docs/killswitch-config.md points at the published tree and keeps the two pinned sentences", () => {
    expect(DOC).not.toMatch(/not published under/);
    expect(DOC).toContain("`formats/guildhub-config/v1/`");
    expect(DOC).toContain("the Worker holds no signing key");
    expect(DOC).toContain("the config can only narrow");
  });

  it("the root README's check-digests and gen-digests wording names both trees", () => {
    const line = ROOT_README.split("\n").find((l) => l.startsWith("npm run check-digests"));
    expect(line).toBeDefined();
    for (const t of TREES) expect(line, t).toContain(t);
    const after = ROOT_README.split("\n").find((l) => l.startsWith("After editing `formats/"));
    expect(after).toBeDefined();
    for (const t of TREES) expect(after, t).toContain(t);
    expect(after).toContain("npm run gen-digests");
  });

  it("no docs file in this slice carries a non-example URL or a long hex or base64 run", () => {
    for (const text of [TREE_README, DOC]) {
      expect(text).not.toMatch(/[0-9a-fA-F]{32,}/);
      expect(text).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
      expect(text).not.toMatch(/https?:\/\/(?![a-z0-9.-]*example\.(com|org|net)\b)/);
    }
  });
});
