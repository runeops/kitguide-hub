import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CANARIES, canaryHit } from "../../src/validate/canary.ts";
import { validateShare } from "../../src/validate/envelope.ts";
import { ROOT } from "../helpers.ts";

const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8"));
const clone = () => structuredClone(VALID);

// All synthetic. Fake values are assembled at run time where a literal could look like real data.
const HITS: Array<[string, string]> = [
  ["player_guid", "Player-4372-0A1B2C3D"],
  ["player_guid", "player-1-abcdef"],
  ["player_guid", "x Player-12345-00FF y"],
  ["windows_path", "C:\\Games"],
  ["windows_path", "d:/wow/_classic_"],
  ["windows_path", "see C:\\x"],
  ["windows_path", "\\\\sample-pc\\addons"],
  ["windows_path", "\\\\?\\C:\\x"],
  ["wtf_account", "WTF\\Account\\SAMPLE"],
  ["wtf_account", "WTF/Account/SAMPLE"],
  ["wtf_account", "wtf//account/x"],
  ["battletag", "Sample#1234"],
  ["battletag", "Ünïcode#98765"],
  ["battletag", "a1#123456"],
  ["email", "sample@example.com"],
  ["email", "first.last+tag@mail.example.org"],
  ["email", "a@b.co"],
  // H-02 fixup 1 (review-1 High and the audit): each of these missed before the fix.
  ["player_guid", "player-12345678901-abcdef"],
  ["player_guid", "Player-99999999999999-0A1B2C3D"],
  ["player_guid", "pLaYeR-98765432109-0a1B"],
  ["windows_path", "build7C:\\Games"],
  ["windows_path", "//sample-pc/addons"],
  ["windows_path", "\\/sample-pc/addons"],
  ["windows_path", "/\\sample-pc\\addons"],
  ["windows_path", "\\??\\UNC\\sample-pc\\addons"],
  ["wtf_account", "_retail_\\WTF\\Account"],
  ["wtf_account", "WTF/Account"],
  ["wtf_account", "WTF///Account/SAMPLE"],
  ["wtf_account", "wtf/\\/account\\x"],
  ["battletag", "Zoe\u0308#1234"],
  ["battletag", "\u0928\u092e\u0938\u094d\u0924\u0947#1234"],
  ["email", `a@${"b".repeat(64)}.example`],
  ["email", `first.last@${"s".repeat(70)}.${"t".repeat(70)}.example.org`],
  ["email", "\u00e9@example.com"],
  ["email", "sample@b\u00fccher.example"],
  ["email", "\u7528\u6237@\u4f8b\u5b50\u3002\u5e7f\u544a"],
  ["email", "a@b\uff0eco"],
  ["email", '"q"@example.com'],
  // Audit shapes the old patterns already caught; kept so a later edit cannot lose them.
  ["player_guid", "PLAYER-1-ABCDEF"],
  ["player_guid", `Player-4372-${"0".repeat(40)}`],
  ["windows_path", "\\\\.\\pipe\\x"],
  ["windows_path", "\\\\?\\UNC\\sample-pc\\x"],
  ["windows_path", "file:///C:/x"],
  ["wtf_account", "wTf//AcCoUnT/x"],
  ["battletag", "Sample#1234567"],
  ["battletag", "\u0421\u044d\u043c\u043f\u043b#1234"],
  ["battletag", "\uc0d8\ud50c#12345"],
  ["battletag", "\u6837\u672c#1234"],
  ["email", "SAMPLE@EXAMPLE.COM"],
  ["email", "a@mail.sub.example.org"],
  // H-02 fixup 2: game GUIDs other than Player- (hub MODULE rule 4). Each missed before game_guid.
  ["game_guid", "Creature-0-3061-0-11486-155831-00001A2B3C"],
  ["game_guid", "creature-0-3-1-2-3"],
  ["game_guid", "Item-3061-0-4000000123ABCDEF"],
  ["game_guid", "item-3-0-abcdef"],
  ["game_guid", "Cast-3-3061-0-11486-8936-0001A2B3C4"],
  ["game_guid", "BattlePet-0-000005F2D8A4"],
  ["game_guid", "Vignette-0-3061-1642-11486-0-0001A2B3C4"],
  ["game_guid", "GAMEOBJECT-0-3061-0-1-2-0A1B"],
  ["game_guid", "pEt-0-3061-0-11486-1-0A1b2C"],
  ["game_guid", "seen x Transport-0-3061-0-1-2-0A y"],
  ["game_guid", `Creature-${"9".repeat(40)}-a`],
  // H-02 fixup 3: 11 or more consecutive digits (account ids, raw Discord IDs). Longer runs are built at run
  // time below, so no Discord-ID-length literal sits in this file.
  ["long_number", "12345678901"],
  ["long_number", "sample-12345678901"],
  ["long_number", "v12345678901.0"],
  ["long_number", "1.2.12345678901"],
];

/** A synthetic run of n digits: 1234567890 repeated. Never a real id. */
const digits = (n: number): string => Array.from({ length: n }, (_, i) => String((i + 1) % 10)).join("");

// Every type game_guid names, each written three ways.
const GAME_GUID_TYPES = [
  "Creature", "Pet", "GameObject", "Vehicle", "Item", "Vignette", "Cast", "BattlePet", "Corpse", "AreaTrigger", "Scenario",
  "Instance", "Follower", "Transport", "Uniq",
];

// Real addon family keys and versions built from the same words: two hyphen groups after the type are needed
// (the first all digits, the second starting with a hex digit), so none of these is a GUID.
const GAME_GUID_MISSES = [
  "item-rack", "pet-tracker", "creature-codex", "itemrack", "vehicle-ui", "transport-tracker", "battle-pet-breed-id",
  "battlepet-tracker", "cast-bar", "castbar-2", "gameobject-tracker", "vignette-alerts", "corpse-run", "areatrigger-debug",
  "scenario-tracker", "instance-timer", "follower-mission-table", "uniq-ids", "item-level-2", "pet-2", "item-3", "uniq-3",
  "item-3-", "creature-0-", "cast-2-xyz", "pet-1-r2", "item-rack-2", "item_3_0_abc", "item-x3-0-a", "creature0-3-1",
];

// Real version tokens, interface/build numbers, dates and a 10-digit Unix timestamp (seconds): all under 11 digits.
const LONG_NUMBER_MISSES = [
  "11.0.5", "1.2.3-beta4", "20241202", "v110005", "1733130000", "110005", "58238", "1.15.5.58238", "11.0.7.58238",
  "2024.12.02", "r1733130000", "1733130000.123456789", "9999999999-9999999999", digits(10),
];

const MISSES = [
  "10.2.15", "4.1.0-beta2", "1.0.0+build.5", "r1203", "sample-raid-timers", "sample_unit_frames", "addons.inventory",
  "2026-12-15T23:10:00Z", "addon_files", "player-one", "player-1", "https://github.com/sample/repo", "#1234", "a#12",
  "user@localhost", "C:", "ab:/x", "WTF", "account/x", "@example.com",
  "player-1-", "player--abc", "pkg@1.2.3", "v10.2.7-alpha", "1.2.3+build.4", "ftp://sample.example/x", "#12345678",
  ...GAME_GUID_MISSES,
  ...LONG_NUMBER_MISSES,
];

describe("canary", () => {
  it("covers the six shapes (hub MODULE rule 4)", () => {
    expect(CANARIES.map(([name]) => name)).toEqual(["player_guid", "game_guid", "windows_path", "wtf_account", "battletag", "email", "long_number"]);
  });

  it("long_number refuses runs of 11, 17, 19, 20 and 40 digits, alone or inside a token; 1 to 10 digits pass", () => {
    const re = CANARIES.find(([n]) => n === "long_number")?.[1] as RegExp;
    for (const n of [11, 12, 16, 17, 18, 19, 20, 40]) {
      for (const s of [digits(n), `sample-${digits(n)}`, `v${digits(n)}.0`, `1.2.${digits(n)}-beta`, `${digits(n)}x`]) {
        expect(re.test(s), `${n}: ${s}`).toBe(true);
        expect(canaryHit(s), `${n}: ${s}`).toBe("long_number");
      }
    }
    for (let n = 1; n <= 10; n++) {
      for (const s of [digits(n), `sample-${digits(n)}`, `${digits(n)}.${digits(n)}`, `${digits(n)}-${digits(n)}`]) {
        expect(re.test(s), `${n}: ${s}`).toBe(false);
        expect(canaryHit(s), `${n}: ${s}`).toBeNull();
      }
    }
  });

  it("long_number is last: GUIDs with long digit groups keep their own canary name", () => {
    expect(canaryHit(`Player-${digits(11)}-0A`)).toBe("player_guid");
    expect(canaryHit(`player-${digits(20)}-abcdef`)).toBe("player_guid");
    expect(canaryHit(`Creature-0-${digits(17)}-0-1-2-0A`)).toBe("game_guid");
    expect(canaryHit(`Item-${digits(19)}-0-4000000123ABCDEF`)).toBe("game_guid");
    expect(canaryHit(`${digits(17)}@example.com`)).toBe("email");
  });

  // The named pattern itself must match (a shape another pattern also catches still needs its own); canaryHit
  // reports the first hit in CANARIES order, which is what the validator uses.
  it.each(HITS)("%s catches %j", (name, s) => {
    const re = CANARIES.find(([n]) => n === name)?.[1];
    expect(re?.test(s), name).toBe(true);
    expect(canaryHit(s)).not.toBeNull();
  });

  it("player_guid refuses every server-id length the family and version patterns admit, either case", () => {
    // family: ^[a-z0-9_-]{1,80}$; version: ^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$. Both admit GUID shapes.
    for (let digits = 1; digits <= 77; digits++) {
      const family = `player-${"7".repeat(digits)}-a`;
      expect(canaryHit(family), family).toBe("player_guid");
      if (family.length <= 32) expect(canaryHit(`Player-${"7".repeat(digits)}-0A`), `${digits} digits`).toBe("player_guid");
    }
  });

  it.each(GAME_GUID_TYPES)("game_guid refuses %s GUIDs in any case, with any digit count, and needs two groups", (type) => {
    const re = CANARIES.find(([n]) => n === "game_guid")?.[1] as RegExp;
    for (const t of [type, type.toLowerCase(), type.toUpperCase()]) {
      for (const digits of [1, 4, 11, 40]) {
        const guid = `${t}-${"3".repeat(digits)}-0-3061-0A`;
        expect(re.test(guid), guid).toBe(true);
        expect(canaryHit(guid), guid).toBe("game_guid");
      }
      expect(re.test(`${t}-3-a`), `${t}-3-a`).toBe(true);
      // One group, a non-digit first group, or a non-hex second group is not a GUID.
      for (const miss of [`${t}-3`, `${t}-3-`, `${t}-x-0`, `${t}-3-z`, `${t}3-0-a`, `${t}-tracker`]) {
        expect(re.test(miss), miss).toBe(false);
      }
    }
  });

  it("no quantifier in a canary has an upper bound followed by more pattern", () => {
    for (const [name, re] of CANARIES) expect(re.source, name).not.toMatch(/\{[0-9]*,[0-9]+\}./);
  });

  it.each(MISSES)("does not fire on the ordinary token %j", (s) => {
    expect(canaryHit(s)).toBeNull();
  });

  it("every pattern runs in linear time on 256 KiB adversarial strings", () => {
    const adversarial = [
      "a".repeat(262_000),
      "Player-1".repeat(32_000),
      "Player-".repeat(37_000) + "0".repeat(10),
      "a:".repeat(131_000),
      "\\".repeat(1) + "x\\".repeat(130_000),
      "WTF\\".repeat(65_000),
      "a#123".repeat(52_000),
      "a@a".repeat(87_000),
      "a@" + "a".repeat(63) + "-".repeat(1),
      ("a".repeat(64) + "@" + "a".repeat(63)).repeat(2_000),
      "é".repeat(131_000),
      // H-02 fixup 1: the unbounded runs, each with the literal that would end it missing.
      "player-" + "1".repeat(262_000),
      ("player-" + "1".repeat(40)).repeat(5_400),
      "Player-1-".repeat(29_000),
      "wtf" + "\\".repeat(262_000),
      ("WTF/" + "\\".repeat(40)).repeat(5_800),
      ":/".repeat(131_000),
      "a:/".repeat(87_000),
      "\\?".repeat(87_000),
      "a@" + "b".repeat(262_000),
      ("a@" + "b".repeat(40)).repeat(6_000),
      ("a@b." + "1").repeat(52_000),
      "@".repeat(262_000),
      "\u0308#123".repeat(43_000),
      "#".repeat(262_000),
      // H-02 fixup 2 (game_guid): long digit runs with no "-" after them, near-miss type words, and runs of
      // one-group shapes, each repeated to 256 KiB.
      "creature-" + "1".repeat(262_000),
      "BattlePet-" + "0".repeat(262_000) + "x",
      ("item-" + "1".repeat(40)).repeat(5_800),
      "item-1-".repeat(37_000),
      "Pet-0-".repeat(43_000),
      "pet-".repeat(65_000),
      "areatrigge".repeat(26_000),
      "gameobjec-".repeat(26_000),
      "battlepetbattlepet-".repeat(13_000),
      "creature-0-z".repeat(21_000),
      ("transport-" + "9".repeat(30) + "-").repeat(6_000),
      "uniq-1".repeat(43_000),
      // H-02 fixup 3 (long_number): digit runs one short of the threshold, separated by every kind of break,
      // and one all-digit string (hit at once).
      (digits(10) + "a").repeat(23_800),
      (digits(10) + "-").repeat(23_800),
      (digits(10) + ".").repeat(23_800),
      (digits(10) + "\u00e9").repeat(23_800),
      (digits(10) + "a").repeat(23_800) + digits(11),
      "1".repeat(262_000),
      ("Player-" + digits(10) + "z").repeat(14_000),
    ];
    for (const s of adversarial) {
      const t0 = performance.now();
      canaryHit(s);
      // Generous guard against catastrophic backtracking (which would take seconds); not a CPU claim.
      expect(performance.now() - t0).toBeLessThan(250);
    }
  });
});

describe("canary in the validator: every string field", () => {
  const entry = (d: typeof VALID, i: number) => d.sections[0].entries[i];
  const targets: Array<[string, (d: typeof VALID, v: string) => void]> = [
    ["/generated_by", (d, v) => { d.generated_by = v; }],
    ["/generated_at", (d, v) => { d.generated_at = v; }],
    ["/sections/0/kind", (d, v) => { d.sections[0].kind = v; }],
    ["/sections/0/consent_group", (d, v) => { d.sections[0].consent_group = v; }],
    ["/sections/0/observed_at", (d, v) => { d.sections[0].observed_at = v; }],
    ["/sections/0/source", (d, v) => { d.sections[0].source = v; }],
    ["/sections/0/confidence", (d, v) => { d.sections[0].confidence = v; }],
    ["/sections/0/entries/0/family", (d, v) => { entry(d, 0).family = v; }],
    ["/sections/0/entries/0/version", (d, v) => { entry(d, 0).version = v; }],
    ["/sections/0/entries/2/version_unknown_reason", (d, v) => { entry(d, 2).version_unknown_reason = v; }],
    ["/sections/0/entries/3/unknown_reason", (d, v) => { entry(d, 3).unknown_reason = v; }],
    ["/sections/0/entries/0/managed", (d, v) => { entry(d, 0).managed = v; }],
    ["/sections/0/entries/1/forever_compatible", (d, v) => { entry(d, 1).forever_compatible = v; }],
  ];
  const samples = HITS.filter((_, i) => i % 3 === 0).map(([, s]) => s);

  it.each(targets)("a canary at %s is refused as canary, and the value is never echoed", (path, set) => {
    for (const s of samples) {
      const d = clone();
      set(d, s);
      const got = validateShare(JSON.stringify(d));
      expect(got, `${path} ${s}`).toEqual({ ok: false, reasons: [{ code: "canary", path }] });
      expect(JSON.stringify(got)).not.toContain(s);
    }
  });

  it("a canary used as an unknown key is reported as unknown_field and canary at the parent, without the key", () => {
    const d = clone();
    d.sections[0].entries[0]["sample@example.com"] = true;
    const got = validateShare(JSON.stringify(d));
    expect(got).toEqual({ ok: false, reasons: [{ code: "unknown_field", path: "/sections/0/entries/0" }, { code: "canary", path: "/sections/0/entries/0" }] });
    expect(JSON.stringify(got)).not.toContain("example.com");
  });

  // H-02 fixup 1: family and version admit GUID shapes, so before the fix these were accepted (ok: true).
  it.each([
    ["/sections/0/entries/0/family", "player-12345678901-abcdef"],
    ["/sections/0/entries/0/version", "Player-12345678901-0A1B2C"],
    ["/sections/0/entries/0/version", "pLaYeR-98765432109-0a1B"],
  ])("a GUID with an 11+ digit server id at %s is refused as canary", (path, s) => {
    const d = clone();
    entry(d, 0)[path.endsWith("family") ? "family" : "version"] = s;
    expect(validateShare(JSON.stringify(d))).toEqual({ ok: false, reasons: [{ code: "canary", path }] });
  });

  // H-02 fixup 2: family and version admit lowercase / mixed-case game GUIDs, so before game_guid these were accepted.
  it.each([
    ["/sections/0/entries/0/family", "creature-0-3061-0-11486-155831-00001a2b3c"],
    ["/sections/0/entries/0/family", "item-3-0-abcdef"],
    ["/sections/0/entries/0/version", "Item-3061-0-4000000123ABCDEF"],
    ["/sections/0/entries/0/version", "BattlePet-0-000005F2D8A4"],
  ])("a game GUID at %s is refused as canary", (path, s) => {
    const d = clone();
    entry(d, 0)[path.endsWith("family") ? "family" : "version"] = s;
    const got = validateShare(JSON.stringify(d));
    expect(got).toEqual({ ok: false, reasons: [{ code: "canary", path }] });
    expect(JSON.stringify(got)).not.toContain(s);
  });

  // H-02 fixup 3: family (letters required now) and version admitted 11+ digit runs, so before long_number these
  // were accepted (ok: true). The value is never echoed.
  it.each([11, 17, 19, 20, 40].flatMap((n) => [
    ["/sections/0/entries/0/family", `sample-${digits(n)}`],
    ["/sections/0/entries/0/version", digits(Math.min(n, 32))],
    ["/sections/0/entries/0/version", `v${digits(Math.min(n, 30))}.0`],
  ]))("a long number at %s is refused as canary: %s", (path, s) => {
    const d = clone();
    entry(d, 0)[path.endsWith("family") ? "family" : "version"] = s;
    const got = validateShare(JSON.stringify(d));
    expect(got).toEqual({ ok: false, reasons: [{ code: "canary", path }] });
    expect(JSON.stringify(got)).not.toContain(s);
  });

  it.each([17, 19, 20])("an all-digit %i-digit family is refused as canary (the catalog pattern refuses it too)", (n) => {
    const d = clone();
    entry(d, 0).family = digits(n);
    expect(validateShare(JSON.stringify(d))).toEqual({ ok: false, reasons: [{ code: "canary", path: "/sections/0/entries/0/family" }] });
  });

  it.each(["11.0.5", "1.2.3-beta4", "20241202", "v110005", "1733130000", "1.15.5.58238", digits(10)])("the version token %j is still accepted", (s) => {
    const d = clone();
    entry(d, 0).version = s;
    expect(validateShare(JSON.stringify(d)).ok, s).toBe(true);
  });

  it("a long number used as an unknown key is reported as unknown_field and canary at the parent", () => {
    const d = clone();
    const k = digits(17);
    d.sections[0].entries[0][k] = true;
    const got = validateShare(JSON.stringify(d));
    expect(got).toEqual({ ok: false, reasons: [{ code: "unknown_field", path: "/sections/0/entries/0" }, { code: "canary", path: "/sections/0/entries/0" }] });
    expect(JSON.stringify(got)).not.toContain(k);
  });

  it.each(GAME_GUID_MISSES.filter((s) => /^[0-9_-]{0,79}[a-z][a-z0-9_-]{0,79}$/.test(s) && s.length <= 80))("the family key %j is still accepted", (s) => {
    const d = clone();
    entry(d, 0).family = s;
    expect(validateShare(JSON.stringify(d)).ok, s).toBe(true);
  });

  it("the widened shapes used as unknown keys are reported as canary at the parent", () => {
    for (const k of ["player-12345678901-abcdef", "Creature-0-3061-0-1-2-0A", "item-3-0-abcdef", "//sample-pc/x", "_retail_\\WTF\\Account", "Zoe\u0308#1234", `a@${"b".repeat(64)}.example`]) {
      const d = clone();
      d.sections[0].entries[0][k] = true;
      const got = validateShare(JSON.stringify(d));
      expect(got, k).toEqual({ ok: false, reasons: [{ code: "unknown_field", path: "/sections/0/entries/0" }, { code: "canary", path: "/sections/0/entries/0" }] });
      expect(JSON.stringify(got)).not.toContain(k);
    }
  });
});
