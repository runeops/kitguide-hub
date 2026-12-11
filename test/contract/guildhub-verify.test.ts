// hub-v-format-verify contract: the published guildhub-verify v1 tree (formats/guildhub-verify/v1) agrees with the two
// pure Hub readers (src/verify/documents.ts, src/verify/names.ts). Nothing is mounted. All keys and ids are invented.
import { appendFileSync, cpSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CONFIG_TREE, DIGESTS, TREE, TREES, VERIFY_TREE, checkDigests, listTree, renderDigests } from "../../scripts/fixtures-digest.mjs";
import { scanFiles } from "../../scripts/secret-scan.mjs";
import { MAX_CLAIM_BYTES, MAX_DECIDE_BYTES, VERIFY_CODES, validateClaim, validateDecide } from "../../src/verify/documents.ts";
import { KEY_PATTERN, canonicalKey } from "../../src/verify/names.ts";
import { ROOT, runScript, tempDir } from "../helpers.ts";
import { keywords, makeValidator } from "./mini-schema.ts";

const DIR = join(ROOT, VERIFY_TREE);
const FIX = join(DIR, "fixtures");
type Obj = Record<string, unknown>;
type Expected = { as: string[]; ok: boolean; code?: string; pointer?: string };
const readJson = (p: string): Obj => JSON.parse(readFileSync(p, "utf8")) as Obj;
const EXPECTED = (readJson(join(FIX, "EXPECTED.json")) as { fixtures: Record<string, Expected> }).fixtures;
const KINDS = ["claim", "characters", "queue", "decide", "start"] as const;
const SCHEMAS = Object.fromEntries(KINDS.map((k) => [k, readJson(join(DIR, `${k}.schema.json`))])) as Record<string, Obj>;
const ACCEPTS = Object.fromEntries(KINDS.map((k) => [k, makeValidator(SCHEMAS[k] as Obj)]));
const READERS: Record<string, typeof validateClaim | typeof validateDecide> = { claim: validateClaim, decide: validateDecide };
const ALL = ["valid", "invalid", "refuse-family"].flatMap((k) => readdirSync(join(FIX, k)).filter((f) => f.endsWith(".json")).sort().map((f) => `${k}/${f}`));
const read = (rel: string): Buffer => readFileSync(join(FIX, rel));
const parsed = (rel: string): unknown => { try { return JSON.parse(read(rel).toString("utf8")); } catch { return undefined; } };
const view = (r: { ok: boolean; code?: string; path?: string }) => (r.ok ? { ok: true } : { ok: false, code: r.code, pointer: r.path });
const TREE_README = readFileSync(join(DIR, "README.md"), "utf8");
const doc = (o: Obj): string => JSON.stringify({ format: "guildhub-verify", schema_version: 1, ...o });
const no = (code: string, path = "") => ({ ok: false, code, path });

function objectSchemas /* every schema of type "object" anywhere in `s` */(s: unknown, out: Obj[] = []): Obj[] {
  if (Array.isArray(s)) for (const x of s) objectSchemas(x, out);
  else if (typeof s === "object" && s !== null) {
    if ((s as Obj).type === "object") out.push(s as Obj);
    for (const [k, v] of Object.entries(s)) if (k !== "const" && k !== "enum" && k !== "required") objectSchemas(v, out);
  }
  return out;
}

describe("tree layout and digests (G)", () => {
  it("is the third published tree and holds exactly the README, five schemas, .gitattributes, DIGESTS.txt and fixtures", () => {
    expect([VERIFY_TREE, TREES]).toEqual(["formats/guildhub-verify/v1", [TREE, CONFIG_TREE, VERIFY_TREE]]);
    const list = listTree(DIR, VERIFY_TREE);
    expect(list.filter((p) => p.startsWith("fixtures/") && !/^fixtures\/(valid|invalid|refuse-family)\/[a-z0-9_-]+\.json$/.test(p))).toEqual(["fixtures/EXPECTED.json", "fixtures/refuse-family/SOURCE.txt"]);
    expect(readdirSync(DIR).sort()).toEqual([".gitattributes", DIGESTS, "README.md", "characters.schema.json", "claim.schema.json", "decide.schema.json", "fixtures", "queue.schema.json", "start.schema.json"]);
    const attributes = readFileSync(join(DIR, ".gitattributes"), "utf8");
    expect([attributes === readFileSync(join(ROOT, CONFIG_TREE, ".gitattributes"), "utf8"), attributes.split("\n").includes("* -text")]).toEqual([true, true]);
  });
  it("DIGESTS.txt pins every file but itself, canonically; check-digests fails on a changed schema or an unlisted fixture; secret scan clean", () => {
    const text = readFileSync(join(DIR, DIGESTS), "utf8");
    const entries = listTree(DIR, VERIFY_TREE).map((p): [string, Buffer] => [p, readFileSync(join(DIR, p))]);
    expect(text.trimEnd().split("\n").map((l) => l.slice(66))).toEqual(entries.map(([p]) => p));
    expect([checkDigests(text, entries), text]).toEqual([[], renderDigests(entries)]);
    for (const mutate of [(t: string) => appendFileSync(join(t, "claim.schema.json"), " "), (t: string) => writeFileSync(join(t, "fixtures/invalid/schema_extra.json"), "{}\n")]) {
      const dir = tempDir();
      for (const t of TREES) cpSync(join(ROOT, t), join(dir, t), { recursive: true });
      mutate(join(dir, VERIFY_TREE));
      const r = runScript("fixtures-digest.mjs", ["--check", dir]);
      expect([r.code, r.output.includes(`check-digests: ${VERIFY_TREE}: `), r.output.includes(`match ${CONFIG_TREE}/${DIGESTS}`)]).toEqual([1, true, true]);
    }
    const own = ["src/verify/names.ts", "src/verify/documents.ts", "test/contract/guildhub-verify.test.ts", "test/unit/verify-names.test.ts"]; // and the secret scan is clean
    expect(scanFiles(ROOT, [...own, ...listTree(DIR, VERIFY_TREE).map((p) => `${VERIFY_TREE}/${p}`)])).toEqual([]);
  });
});

describe("hand-written closed schemas (C, F)", () => {
  it.each(KINDS)("the %s schema is closed, uses known keywords only, and pins format, version and kind", (k) => {
    const s = SCHEMAS[k] as Obj;
    expect([s.$schema, s.$id]).toEqual(["https://json-schema.org/draft/2020-12/schema", `urn:runeops:kitguide-hub:formats:guildhub-verify:v1:${k}`]);
    for (const o of objectSchemas(s)) expect(o.additionalProperties).toBe(false);
    expect(() => makeValidator(s)({})).not.toThrow();
    expect([...keywords(s)].filter((w) => !["$schema", "$id", "$comment", "title", "description", "type", "const", "enum", "pattern", "maxLength", "minimum", "maximum", "maxItems", "items", "required", "properties", "additionalProperties", "if", "then", "else"].includes(w))).toEqual([]);
    const p = s.properties as Record<string, Obj>;
    expect([p.format, p.schema_version, p.kind]).toEqual([{ const: "guildhub-verify" }, { type: "integer", const: 1 }, { const: k }]);
    expect([[...(s.required as string[])].sort(), String(s.$comment).includes("Hand-written")]).toEqual([Object.keys(p).sort(), true]);
    expect(String(s.description)).toContain("necessary but not sufficient; the Hub reader is the gate");
    // The family rule, schema side: an App reader built from this schema refuses share, config and exchange documents.
    for (const f of ALL.filter((x) => x.startsWith("refuse-family/"))) expect([f, ACCEPTS[k]?.(parsed(f))]).toEqual([f, false]);
  });
  it("no schema has a name, surname, realm, region, account, path, token, code, battletag or class field; every key pattern is the same", () => {
    const names = KINDS.flatMap((k) => objectSchemas(SCHEMAS[k]).flatMap((o) => Object.keys((o.properties ?? {}) as Obj)));
    expect(names.filter((n) => /^(name|surname|realm|region|account|path|token|code|battletag|class)$/.test(n))).toEqual([]);
    const keys = KINDS.flatMap((k) => objectSchemas(SCHEMAS[k]).map((o) => (o.properties as Record<string, Obj>).key?.pattern).filter(Boolean));
    expect([keys.length, [...new Set(keys)], KEY_PATTERN]).toEqual([4, [KEY_PATTERN], "^[a-z\\u00df-\\u00f6\\u00f8-\\u024f]{2,24}-[a-z\\u00df-\\u00f6\\u00f8-\\u024f]{2,24}$"]);
  });
});

describe("one key pattern: both readers and the four key-bearing schemas agree (F)", () => {
  const base = (n: string): Obj => parsed(`valid/${n}.json`) as Obj;
  const first = (n: string, m: string): Obj => (base(n)[m] as Obj[])[0] as Obj;
  const verdicts = (k: string) => {
    const docs: Record<string, Obj> = { claim: { ...base("claim_one"), characters: [{ key: k }] }, decide: { ...base("decide_approve"), key: k },
      characters: { ...base("characters_states"), characters: [{ ...first("characters_states", "characters"), key: k }] }, queue: { ...base("queue_truncated"), claims: [{ ...first("queue_truncated", "claims"), key: k }] } };
    const readers = [validateClaim, validateDecide].map((r, i) => r(JSON.stringify(docs[i ? "decide" : "claim"]))).map((r) => (r.ok ? "ok" : r.code));
    return { schemas: ["claim", "decide", "characters", "queue"].map((n) => ACCEPTS[n]?.(docs[n])), readers };
  };
  it.each([
    ["a-z", "zorvik-plenth", "ok", true], ["sharp s and o slash", "qua\u00dfel-\u00f8rvel", "ok", true], ["U+024F, the last canonical letter", "\u0142orvel-ash\u024f", "ok", true],
    ["24 and 2 letters", `${"z".repeat(24)}-qa`, "ok", true], ["U+1E01 (beyond the range)", "\u1e01\u1e01-aa", "key_not_canonical", false], ["U+0250 (beyond the range)", "\u0250\u0250-aa", "key_not_canonical", false],
    ["U+00AA, a Latin letter below the range", "\u00aa\u00aa-aa", "key_not_canonical", false], ["an astral Latin letter", "zo-\u{1DF00}\u{1DF00}", "key_not_canonical", false],
    ["upper case a-z", "Zorvik-plenth", "key_not_canonical", false], ["upper case in U+0100 to U+024F (the schemas cannot see case there)", "\u0141orvel-ashpok", "key_not_canonical", true],
    ["NFD", "zorvi\u0301k-plenth", "key_not_canonical", false], ["U+00F7", "\u00f7\u00f7-aa", "key_invalid", false], ["Cyrillic", "z\u043ervik-plenth", "key_invalid", false],
    ["fullwidth", "\uff5a\uff4f-plenth", "key_invalid", false], ["modifier letter", "zor\u02b0ik-plenth", "key_invalid", false], ["digit", "zorvik-plenth2", "key_invalid", false], ["25 letters", `zorvik-${"p".repeat(25)}`, "key_invalid", false],
  ] as const)("%s", (_n, k, want, schemaOk) => {
    expect(verdicts(k)).toEqual({ schemas: [schemaOk, schemaOk, schemaOk, schemaOk], readers: [want, want] });
    expect(canonicalKey(k) === k).toBe(want === "ok");
  });
  it("for every code point to U+02FF and a sample beyond: the schemas accept every key the readers accept, exactly agree on keys already NFC and lower case, and accept no other key the readers call anything but key_not_canonical", () => {
    for (const c of [...Array(0x300).keys(), 0x1e01, 0x1e9e, 0x2c65, 0xa730, 0xab30, 0xff41, 0x1df00, 0x212a, 0x0430]) {
      const k = `${String.fromCodePoint(c).repeat(2)}-aa`, { schemas, readers } = verdicts(k), ok = readers[0] === "ok";
      expect([c, new Set(schemas).size, readers[1]]).toEqual([c, 1, readers[0]]);
      if (ok || k === k.normalize("NFC").toLowerCase()) expect([c, schemas[0]]).toEqual([c, ok]);
      else if (schemas[0]) expect([c, readers[0]]).toEqual([c, "key_not_canonical"]);
    }
  });
});

describe("fixtures, EXPECTED.json, readers and schemas (A, B, C, F)", () => {
  it("EXPECTED.json lists every fixture once, with known codes and kinds, and invalid fixtures are named by their code", () => {
    expect(Object.keys(EXPECTED).sort()).toEqual([...ALL].sort());
    for (const [f, e] of Object.entries(EXPECTED)) {
      expect([f, e.ok, e.ok || (VERIFY_CODES as readonly string[]).includes(e.code ?? ""), e.as.every((k) => (KINDS as readonly string[]).includes(k))]).toEqual([f, f.startsWith("valid/"), true, true]);
      if (f.startsWith("invalid/")) expect([f, f.slice(8).startsWith(`${e.code}_`)]).toEqual([f, true]);
    }
  });
  it.each(ALL)("%s gets exactly its EXPECTED result from each reader, and the schema is consistent with it", (f) => {
    const e = EXPECTED[f] as Expected;
    for (const k of e.as) {
      const schemaOk = ACCEPTS[k]?.(parsed(f));
      if (e.ok || !schemaOk) expect([k, schemaOk, e.ok]).toEqual([k, e.ok, e.ok]); // superset: reader-accepted => schema-accepted
      const reader = READERS[k];
      if (reader) for (const input of [read(f), read(f).toString("utf8")]) expect(view(reader(input))).toEqual({ ok: e.ok, code: e.code, pointer: e.pointer });
    }
  });
  it("the invalid fixtures only the reader refuses are exactly the documented ones", () => {
    const readerOnly = ALL.filter((f) => f.startsWith("invalid/") && (EXPECTED[f] as Expected).as.every((k) => ACCEPTS[k]?.(parsed(f))));
    expect(readerOnly).toEqual(["invalid/duplicate_character_repeat.json", "invalid/malformed_duplicate_member.json"]);
    for (const f of readerOnly) expect(TREE_README).toContain(`\`${f.slice(8, -5)}\``);
  });
  it("covers the required cases and states", () => {
    expect([ALL.filter((f) => f.startsWith("invalid/")).length >= 33, (parsed("valid/claim_bounds.json") as { characters: unknown[] }).characters.length]).toEqual([true, 20]);
    const states = (parsed("valid/characters_states.json") as { characters: Array<{ state: string; verified_at: string | null }> }).characters;
    expect(states.map((c) => [c.state, c.verified_at === null]).sort()).toEqual([["approved", true], ["claimed", true], ["contested", true], ["rejected", true], ["verified", false]]);
    expect(["queue_empty", "queue_truncated"].map((n) => (parsed(`valid/${n}.json`) as { truncated: boolean }).truncated)).toEqual([false, true]);
    // verified_at is null (never absent, never 0) unless verified, and an instant when verified.
    const one = (e: Obj) => ACCEPTS.characters?.({ ...(parsed("valid/characters_states.json") as Obj), characters: [{ key: "zorvik-plenth", state: "claimed", claimed_at: "2026-12-11T09:30:00Z", verified_at: null, ...e }] });
    const at = "2026-12-11T10:00:00Z", got = [one({}), one({ verified_at: 0 }), one({ state: "verified" }), one({ state: "verified", verified_at: at }), one({ verified_at: at })];
    expect(got).toEqual([true, false, false, true, false]);
  });
  it("the copies equal their sources, and each reader refuses the family both ways at /format (C)", () => {
    const source = readFileSync(join(FIX, "refuse-family/SOURCE.txt"), "utf8");
    for (const [name, src] of [["addon-checks.json", `${TREE}/fixtures/refuse-family/addon-checks.json`], ["guildhub-config.json", `${CONFIG_TREE}/fixtures/valid/config.json`]] as const) {
      expect([source.includes(name), source.includes(src), read(`refuse-family/${name}`).equals(readFileSync(join(ROOT, src)))]).toEqual([true, true, true]);
    }
    expect(read("refuse-family/guildhub-share.json").toString()).toBe('{"format": "guildhub-share", "schema_version": 1}\n');
    for (const r of [validateClaim, validateDecide]) {
      for (const fmt of [undefined, 7, "addon-checks", "guildhub", "GUILDHUB-VERIFY", " guildhub-verify"]) expect(r(JSON.stringify({ format: fmt, schema_version: 1 }))).toEqual(no("wrong_family", "/format"));
      for (const fmt of ["guildhub-share", "guildhub-config", "guildhub-verify2", "guildhub-"]) expect(r(JSON.stringify({ format: fmt }))).toEqual(no("unknown_format", "/format"));
    }
    for (const f of ["valid/claim_one.json", "valid/characters_states.json"]) expect(validateDecide(read(f))).toEqual(no("wrong_kind", "/kind"));
    expect(validateDecide(read("refuse-family/addon-checks.json"))).toEqual(no("too_large")); // over 1024 bytes: the cap comes first
  });
});

describe("reader rules", () => {
  it("checks the size cap first, by string length and by UTF-8 bytes", () => {
    const fits = doc({ kind: "claim", characters: [] }).replace("{", `{${" ".repeat(MAX_CLAIM_BYTES - doc({ kind: "claim", characters: [] }).length)}`);
    expect([validateClaim(fits), validateClaim(`${fits} `), validateClaim(new TextEncoder().encode(`${fits} `))]).toEqual([{ ok: true, characters: [] }, no("too_large"), no("too_large")]);
    expect([validateClaim(`${fits.slice(0, -1)}\u00e9`), validateClaim("[".repeat(MAX_CLAIM_BYTES + 1)), validateDecide(" ".repeat(MAX_DECIDE_BYTES + 1))]).toEqual([no("too_large"), no("too_large"), no("too_large")]);
  });
  it.each([
    ["not UTF-8", new Uint8Array([0x7b, 0xff, 0x7d]), "malformed", ""], ["a BOM in a string", `\ufeff${doc({ kind: "claim", characters: [] })}`, "malformed", ""],
    ["empty", "", "malformed", ""], ["an array", "[]", "malformed", ""], ["null", "null", "malformed", ""],
    ["a top-level duplicate", '{"format":"guildhub-verify","format":"guildhub-verify"}', "malformed", ""],
    ["wrong family before a bad version", JSON.stringify({ format: "x", schema_version: 2 }), "wrong_family", "/format"],
    ["a bad version before a bad kind", doc({ schema_version: 1.5, kind: "x" }), "schema_version", "/schema_version"], ["no kind", doc({ characters: [] }), "wrong_kind", "/kind"],
    ["too many entries before a bad entry", doc({ kind: "claim", characters: Array(21).fill("x") }), "too_many_characters", "/characters"],
    ["a bad key before a later repeat", doc({ kind: "claim", characters: [{ key: "zorvik-plenth" }, { key: 7 }, { key: "zorvik-plenth" }] }), "schema", "/characters/1/key"],
  ] as const)("claim: %s", (_n, input, code, path) => {
    expect(validateClaim(input)).toEqual(no(code, path));
  });
  it("never throws, whatever it is fed, and returns the claimed keys frozen, in order, and decide's fields", () => {
    for (const v of [undefined, null, 7, {}, [], new ArrayBuffer(2), "\ud800", "{".repeat(900), `{"a":${"[".repeat(900)}`]) for (const r of [validateClaim, validateDecide]) expect(() => r(v as string)).not.toThrow();
    const r = validateClaim(read("valid/claim_bounds.json"));
    expect(r.ok && [Object.isFrozen(r.characters), r.characters.length, r.characters[1]]).toEqual([true, 20, "qua\u00dfel-dromby"]);
    expect(validateDecide(read("valid/decide_reject.json"))).toEqual({ ok: true, memberId: "a1b2c3d4e5f60718293a4b5c6d7e8f90", key: "qua\u00dfel-dromby", decision: "reject" });
  });
  it("a refusal carries a code and a JSON Pointer, never a value (D)", () => {
    const [KEY, ID] = ["sentinelkey-quorvathmix", "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f"];
    const docs: Array<[string, string[]]> = [
      doc({ kind: "claim", characters: [{ key: KEY.toUpperCase() }] }), doc({ kind: "claim", characters: [{ key: `${KEY}1` }] }), doc({ kind: "claim", characters: [{ key: KEY }, { key: KEY }] }),
      doc({ kind: "claim", characters: [{ key: KEY, [KEY]: 1 }] }), doc({ kind: "claim", characters: [], [KEY]: ID }), doc({ kind: KEY, member_id: ID }), JSON.stringify({ format: KEY, member_id: ID }),
      doc({ kind: "decide", member_id: ID.toUpperCase(), key: KEY, decision: "approve" }), doc({ kind: "decide", member_id: ID, key: `${KEY}-x`, decision: "approve" }),
      doc({ kind: "decide", member_id: ID, key: KEY, decision: KEY }), `{"format":"guildhub-verify","${KEY}":"${ID}","${KEY}":1}`,
    ].map((d) => [d, ["claim", "decide"]]);
    for (const f of ALL.filter((x) => !(EXPECTED[x] as Expected).ok)) docs.push([read(f).toString("utf8"), (EXPECTED[f] as Expected).as]);
    for (const [d, as] of docs) {
      for (const r of as.map((k) => (READERS[k] as typeof validateClaim)(d))) {
        const text = JSON.stringify(r).toLowerCase();
        expect([r.ok, text.includes(KEY), text.includes(ID), text.includes("zorvik")]).toEqual([false, false, false, false]);
        if (!r.ok) expect([Object.keys(r).sort(), (VERIFY_CODES as readonly string[]).includes(r.code), /^(\/(characters(\/\d+(\/key)?)?|format|schema_version|kind|member_id|key|decision))?$/.test(r.path)]).toEqual([["code", "ok", "path"], true, true]);
      }
    }
  });
});

describe("nothing mounted, docs (H, I, J)", () => {
  it("the two readers import only the envelope counters and each other, and reach no network, clock, env or D1", () => {
    const src = (p: string) => readFileSync(join(ROOT, p), "utf8");
    const imports = (p: string) => [...src(p).matchAll(/^\s*(?:import|export)[^"'\n]*from\s+["']([^"']+)["']/gm)].map((m) => m[1]);
    expect([imports("src/verify/names.ts"), imports("src/verify/documents.ts")]).toEqual([[], ["../validate/envelope.ts", "./names.ts"]]);
    expect(src("src/verify/documents.ts")).toContain('import { countParsedMembers, countRawMembers } from "../validate/envelope.ts";');
    for (const p of ["src/verify/names.ts", "src/verify/documents.ts"]) expect([p, /\b(fetch|Date|env|D1|prepare|crypto|console|process)\b/.test(src(p).replace(/^\s*\/\/.*$/gm, ""))]).toEqual([p, false]);
    expect(src("src/index.ts")).not.toMatch(/verify\/(names|documents)/);
  });
  it("the tree README states the key, listing, family, document and vendoring rules", () => {
    for (const s of ["_forever_\\WTF\\Account\\<digits>#1\\<numeric realm dir>\\<Part1>-<Part2>", "opaque", "not a space", "never split", "SavedVariables", "AddOns.txt", "`config-cache.*`", "never touched",
      "numeric realm folder", "account-level `SavedVariables` folder", "no region", "keys only", "reader first", "Hub deploy", "necessary but not sufficient", "`* -text`", "sha256sum", "canonicalKey"]) expect([s, TREE_README.includes(s)]).toEqual([s, true]);
    for (const s of [...VERIFY_CODES.map((c) => `| \`${c}\` |`), ...KINDS.map((k) => `\`${k}.schema.json\``), String(MAX_CLAIM_BYTES), String(MAX_DECIDE_BYTES)]) expect([s, TREE_README.includes(s)]).toEqual([s, true]);
    expect(TREE_README).not.toMatch(/[0-9a-fA-F]{32,}|https?:\/\/(?![a-z0-9.-]*example\.(com|org|net)\b)/);
  });
  it("docs/MODULE.md has exactly one line for this slice, after browser-begin and above the restore-replay entry, which stays last", () => {
    const lines = readFileSync(join(ROOT, "docs/MODULE.md"), "utf8").trimEnd().split("\n");
    const mine = lines.filter((l) => l.startsWith("- 2026-12-11 (hub-v-format-verify): "));
    expect([mine.length, /^- 2026-12-09 \(hub-h-restore-replay-entry\): /.test(lines.at(-1) ?? "")]).toEqual([1, true]);
    expect(lines.indexOf(mine[0] as string)).toBeGreaterThan(lines.findIndex((l) => l.includes("(hub-h-browser-begin)")));
    for (const s of ["formats/guildhub-verify/v1", "Nothing is mounted", "opaque", "no Blizzard call", "region dropped"]) expect([s, (mine[0] as string).includes(s)]).toEqual([s, true]);
  });
});
