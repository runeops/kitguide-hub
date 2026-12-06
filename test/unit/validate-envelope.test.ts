import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MAX_REASONS, REASON_CODES, countParsedMembers, countRawMembers, isRealDateTime, validateShare, type ValidateResult } from "../../src/validate/envelope.ts";
import { ROOT } from "../helpers.ts";

const VALID_TEXT = readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Doc = any;
const doc = (): Doc => JSON.parse(VALID_TEXT);
const run = (d: Doc): ValidateResult => validateShare(JSON.stringify(d));
const refused = (...reasons: Array<[string, string]>) => ({ ok: false, reasons: reasons.map(([code, path]) => ({ code, path })) });
const E = "/sections/0/entries";

describe("validateShare: input and pre-walk gates", () => {
  it("accepts the valid fixture as string, bytes and ArrayBuffer, returning the parsed document", () => {
    const bytes = new TextEncoder().encode(VALID_TEXT);
    for (const input of [VALID_TEXT, bytes, bytes.buffer]) {
      const r = validateShare(input);
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.doc).toEqual(doc());
    }
  });

  it.each([
    ["truncated", VALID_TEXT.slice(0, 50)],
    ["empty", ""],
    ["trailing garbage", VALID_TEXT + "x"],
    ["BOM string", "\ufeff" + VALID_TEXT],
    ["single quotes", "{'format':'guildhub-share'}"],
  ])("bad_json: %s", (_name, text) => {
    expect(validateShare(text)).toEqual(refused(["bad_json", ""]));
  });

  it("bad_json: invalid UTF-8 bytes and a UTF-8 byte-order mark", () => {
    const bytes = new TextEncoder().encode(VALID_TEXT);
    const invalid = new Uint8Array([...bytes.slice(0, 20), 0xc3, 0x28, ...bytes.slice(20)]);
    expect(validateShare(invalid)).toEqual(refused(["bad_json", ""]));
    expect(validateShare(new Uint8Array([0xef, 0xbb, 0xbf, ...bytes]))).toEqual(refused(["bad_json", ""]));
  });

  it.each(["[]", "null", "1", '"guildhub-share"', "true"])("wrong_type at the root for %s", (text) => {
    expect(validateShare(text)).toEqual(refused(["wrong_type", ""]));
  });

  it("duplicate_key anywhere, including the format key itself", () => {
    expect(validateShare(VALID_TEXT.replace('"format": "guildhub-share",', '"format": "addon-checks", "format": "guildhub-share",'))).toEqual(refused(["duplicate_key", ""]));
    expect(validateShare(VALID_TEXT.replace('"source": "addon_files",', '"source": "addon_files", "source": "addon_files",'))).toEqual(refused(["duplicate_key", ""]));
  });

  it("countRawMembers ignores colons and quotes inside strings", () => {
    const text = '{"a:b":"x:\\"y:\\\\","c":[{"d":1},{}],"e":{"f":"::"}}';
    expect(countRawMembers(text)).toBe(5);
    expect(countParsedMembers(JSON.parse(text))).toBe(5);
  });

  it("countParsedMembers is iterative: very deep nesting does not overflow", () => {
    const deep = "[".repeat(100_000) + "]".repeat(100_000);
    expect(countParsedMembers(JSON.parse(deep))).toBe(0);
    const r = validateShare(`{"format":"guildhub-share","schema_version":1,"x":${deep}}`);
    expect(r.ok).toBe(false);
  });

  it.each([
    [undefined], [null], [1], [""], ["guildhub"], ["Guildhub-share"], [" guildhub-share"], ["addon-checks"], ["waypoint-suggestions"], ["feature-owner-map"], ["feature-plan-proposals"],
  ])("wrong_family for format %j", (format) => {
    const d = doc();
    if (format === undefined) delete d.format;
    else d.format = format;
    expect(run(d)).toEqual(refused(["wrong_family", "/format"]));
  });

  it.each(["guildhub-", "guildhub-share-v2", "guildhub-roster", "guildhub-SHARE"])("unknown_format for %j", (format) => {
    expect(run({ ...doc(), format })).toEqual(refused(["unknown_format", "/format"]));
  });

  it.each([[undefined], [0], [2], ["1"], [1.5], [null], [[1]]])("unknown_schema_version for %j", (v) => {
    const d = doc();
    if (v === undefined) delete d.schema_version;
    else d.schema_version = v;
    expect(run(d)).toEqual(refused(["unknown_schema_version", "/schema_version"]));
  });

  it("schema_version 1.0 is the number 1 after parsing, so it is accepted", () => {
    expect(validateShare(VALID_TEXT.replace('"schema_version": 1,', '"schema_version": 1.0,')).ok).toBe(true);
  });
});

describe("validateShare: catalog walk", () => {
  it("unknown_field at the root, a section and an entry, reported at the parent without the key", () => {
    const d = doc();
    d.notes = "x";
    d.sections[0].raw_saved_variables = {};
    d.sections[0].entries[1].title = "Sample Raid Timers";
    const r = run(d);
    expect(r).toEqual(refused(["unknown_field", ""], ["unknown_field", "/sections/0"], ["unknown_field", `${E}/1`]));
    expect(JSON.stringify(r)).not.toMatch(/notes|raw_saved|title/);
  });

  it("a __proto__ key is an unknown field and pollutes nothing", () => {
    const text = VALID_TEXT.replace('"managed": true,', '"managed": true, "__proto__": {"polluted": true},');
    expect(validateShare(text)).toEqual(refused(["unknown_field", `${E}/0`]));
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it.each([
    ["", "generated_by"], ["", "generated_at"], ["", "sections"],
    ["/sections/0", "consent_group"], ["/sections/0", "observed_at"], ["/sections/0", "source"], ["/sections/0", "confidence"], ["/sections/0", "entries"],
    [`${E}/0`, "family"], [`${E}/0`, "version"], [`${E}/0`, "managed"], [`${E}/0`, "forever_compatible"],
  ])("missing_field: %s/%s", (parent, name) => {
    const d = doc();
    const target = parent === "" ? d : parent === "/sections/0" ? d.sections[0] : d.sections[0].entries[0];
    Reflect.deleteProperty(target, name);
    expect(run(d)).toEqual(refused(["missing_field", `${parent}/${name}`]));
  });

  it("missing kind or section_version in a section", () => {
    const a = doc();
    delete a.sections[0].kind;
    expect(run(a)).toEqual(refused(["missing_field", "/sections/0/kind"]));
    const b = doc();
    delete b.sections[0].section_version;
    expect(run(b)).toEqual(refused(["missing_field", "/sections/0/section_version"]));
  });

  it("unknown is null with a reason: null without a reason is missing_field; a reason with a value is unexpected_field", () => {
    const a = doc();
    delete a.sections[0].entries[2].version_unknown_reason;
    delete a.sections[0].entries[3].unknown_reason;
    expect(run(a)).toEqual(refused(["missing_field", `${E}/2/version_unknown_reason`], ["missing_field", `${E}/3/unknown_reason`]));
    const b = doc();
    b.sections[0].entries[0].version_unknown_reason = "unreadable";
    b.sections[0].entries[1].unknown_reason = "not_scanned";
    expect(run(b)).toEqual(refused(["unexpected_field", `${E}/0/version_unknown_reason`], ["unexpected_field", `${E}/1/unknown_reason`]));
  });

  it.each([
    ["managed null", (d: Doc) => { d.sections[0].entries[0].managed = null; }, `${E}/0/managed`],
    ["managed string", (d: Doc) => { d.sections[0].entries[0].managed = "yes"; }, `${E}/0/managed`],
    ["forever_compatible 0", (d: Doc) => { d.sections[0].entries[0].forever_compatible = 0; }, `${E}/0/forever_compatible`],
    ["family null", (d: Doc) => { d.sections[0].entries[0].family = null; }, `${E}/0/family`],
    ["version number", (d: Doc) => { d.sections[0].entries[0].version = 10.2; }, `${E}/0/version`],
    ["entries object", (d: Doc) => { d.sections[0].entries = {}; }, `${E}`],
    ["entry array", (d: Doc) => { d.sections[0].entries[0] = []; }, `${E}/0`],
    ["section string", (d: Doc) => { d.sections[0] = "addons.inventory"; }, "/sections/0"],
    ["kind number", (d: Doc) => { d.sections[0].kind = 1; }, "/sections/0/kind"],
    ["sections object", (d: Doc) => { d.sections = {}; }, "/sections"],
  ])("wrong_type: %s", (_name, mutate, path) => {
    const d = doc();
    mutate(d);
    expect(run(d)).toEqual(refused(["wrong_type", path]));
  });

  it.each(["items.tracked", "addons.enabled", "__proto__", "constructor", "ADDONS.INVENTORY", "addons inventory"])("unknown_section_kind for %j", (kind) => {
    const d = doc();
    d.sections[0].kind = kind;
    expect(run(d)).toEqual(refused(["unknown_section_kind", "/sections/0/kind"]));
  });

  it.each([[0], [2], ["1"], [null]])("unknown_section_version for %j", (v) => {
    const d = doc();
    d.sections[0].section_version = v;
    expect(run(d)).toEqual(refused(["unknown_section_version", "/sections/0/section_version"]));
  });

  it.each([
    ["space", "sample raid"], ["tab", "sample\traid"], ["newline", "sample\nraid"], ["non-ASCII", "sämple"], ["NUL", "a\u0000b"], ["empty is not free text", ""],
  ])("free_text in family: %s", (name, family) => {
    const d = doc();
    d.sections[0].entries[0].family = family;
    expect(run(d)).toEqual(refused([name.startsWith("empty") ? "pattern_mismatch" : "free_text", `${E}/0/family`]));
  });

  it.each([
    ["family uppercase", "family", "Sample"], ["family dot", "family", "sample.raid"], ["version leading dot", "version", ".1"], ["version slash", "version", "1/2"],
    ["version raw TOC markup", "version", "@project-version@"], ["version colour code", "version", "|cff00ff001.0|r"],
  ])("pattern_mismatch: %s", (_name, key, value) => {
    const d = doc();
    d.sections[0].entries[0][key] = value;
    expect(run(d)).toEqual(refused(["pattern_mismatch", `${E}/0/${key}`]));
  });

  it.each([
    ["2026-12-15T23:10:00Z", true], ["2026-12-15T23:10:00.123456789Z", true], ["2024-02-29T00:00:00Z", true],
    ["2026-02-29T00:00:00Z", false], ["2026-12-15T24:00:00Z", false], ["2026-13-01T00:00:00Z", false], ["2026-12-00T00:00:00Z", false],
    ["2026-12-15T23:60:00Z", false], ["2026-12-15T23:10:60Z", false],
  ] as const)("isRealDateTime(%s) is %s", (s, want) => {
    expect(isRealDateTime(s)).toBe(want);
    const d = doc();
    d.generated_at = s;
    expect(run(d).ok).toBe(want);
  });

  it.each(["2026-12-15T23:10:00+00:00", "2026-12-15 23:10:00Z", "2026-12-15T23:10:00z", "2026-12-15T23:10Z", "2026-12-15"])(
    "observed_at must be RFC 3339 UTC ending in Z: %s",
    (s) => {
      const d = doc();
      d.sections[0].observed_at = s;
      expect((run(d) as { reasons: Array<{ code: string }> }).reasons[0]?.code).toMatch(/^(pattern_mismatch|free_text)$/);
    },
  );

  it.each([
    ["generated_by", (d: Doc) => { d.generated_by = "waypoint"; }, "/generated_by"],
    ["source", (d: Doc) => { d.sections[0].source = "saved_variables"; }, "/sections/0/source"],
    ["confidence", (d: Doc) => { d.sections[0].confidence = "Verified"; }, "/sections/0/confidence"],
    ["unknown_reason", (d: Doc) => { d.sections[0].entries[3].unknown_reason = "guess"; }, `${E}/3/unknown_reason`],
    ["version_unknown_reason", (d: Doc) => { d.sections[0].entries[2].version_unknown_reason = "0"; }, `${E}/2/version_unknown_reason`],
  ])("enum_mismatch: %s", (_name, mutate, path) => {
    const d = doc();
    mutate(d);
    expect(run(d)).toEqual(refused(["enum_mismatch", path]));
  });

  it("consent_group: well-formed but unpublished is id_not_in_catalog; malformed is pattern_mismatch", () => {
    for (const [v, code] of [["items.tracked", "id_not_in_catalog"], ["addons.enabled", "id_not_in_catalog"], ["Addons.Inventory", "pattern_mismatch"], ["addons..inventory", "pattern_mismatch"]]) {
      const d = doc();
      d.sections[0].consent_group = v;
      expect(run(d), v).toEqual(refused([code as string, "/sections/0/consent_group"]));
    }
  });

  it("out_of_range: too long, too few, too many", () => {
    const long = doc();
    long.sections[0].entries[0].family = "a".repeat(81);
    // 33 characters with short digit runs: an all-digit run that long would be refused first as canary (long_number).
    long.sections[0].entries[1].version = "1.".repeat(16) + "1";
    expect(run(long)).toEqual(refused(["out_of_range", `${E}/0/family`], ["out_of_range", `${E}/1/version`]));
    const none = doc();
    none.sections = [];
    expect(run(none)).toEqual(refused(["out_of_range", "/sections"]));
    const many = doc();
    many.sections[0].entries = Array.from({ length: 501 }, (_, i) => ({ family: `f${i}`, version: "1", managed: true, forever_compatible: true }));
    expect(run(many)).toEqual(refused(["out_of_range", E]));
    const nine = doc();
    nine.sections = Array.from({ length: 9 }, () => structuredClone(nine.sections[0]));
    expect(run(nine)).toEqual(refused(["out_of_range", "/sections"]));
  });

  it("exactly 500 entries and an empty entries list are both accepted", () => {
    const full = doc();
    full.sections[0].entries = Array.from({ length: 500 }, (_, i) => ({ family: `f${i}`, version: "1", managed: true, forever_compatible: true }));
    expect(run(full).ok).toBe(true);
    const empty = doc();
    empty.sections[0].entries = [];
    expect(run(empty).ok).toBe(true);
  });

  it("duplicate_entry: a second section of a kind, a second entry of a family", () => {
    const d = doc();
    d.sections.push(structuredClone(d.sections[0]));
    d.sections[0].entries[3].family = d.sections[0].entries[0].family;
    expect(run(d)).toEqual(refused(["duplicate_entry", `${E}/3`], ["duplicate_entry", "/sections/1"]));
  });

  it("collects every reason in one pass, in document order", () => {
    const d = doc();
    d.generated_by = "other";
    d.sections[0].confidence = "x y";
    d.sections[0].entries[0].family = "BAD";
    d.sections[0].entries[1].managed = 1;
    expect(run(d)).toEqual(refused(
      ["enum_mismatch", "/generated_by"],
      ["free_text", "/sections/0/confidence"],
      ["pattern_mismatch", `${E}/0/family`],
      ["wrong_type", `${E}/1/managed`],
    ));
  });

  it(`caps reasons at ${MAX_REASONS}`, () => {
    const d = doc();
    d.sections[0].entries = Array.from({ length: 500 }, (_, i) => ({ family: `F${i}`, version: "?", managed: "no", forever_compatible: "x" }));
    const r = run(d);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reasons).toHaveLength(MAX_REASONS);
  });

  it("every reason code is a stable lowercase identifier, listed once", () => {
    expect(new Set(REASON_CODES).size).toBe(REASON_CODES.length);
    for (const c of REASON_CODES) expect(c).toMatch(/^[a-z_]{3,30}$/);
  });
});
