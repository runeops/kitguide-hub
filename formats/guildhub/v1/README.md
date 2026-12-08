# guildhub-share v1

The `guildhub-*` contract. This folder in `runeops/kitguide-hub` is the source of truth (KITGUIDE §6; hub MODULE rules 1-4). Other lanes vendor it: they copy it and never edit it.

A share document carries only the fields listed in `catalog.json`, the published field catalog (the allowlist). v1 has two section kinds: `addons.inventory`, the addon matrix, built from addon files only (D-013), and `core.confirmation`, the member's own confirmation of a published core revision (F1, D-022; see below).

## Files

| Path | What it is |
|---|---|
| `catalog.json` | The field catalog. Each field has a path, type, bounds/pattern/enum, label, example, group (consent group), audience and retention. Hand-edited. |
| `envelope.schema.json` | JSON Schema 2020-12, generated from the catalog by `npm run gen-schema` (`additionalProperties: false` on every object). Never hand-edit it; `npm run check-schema` fails if it differs from the catalog. |
| `fixtures/valid/` | Synthetic documents that pass: `share.json` (addons.inventory only), `core_observed.json` (addons.inventory and core.confirmation), `core_pending.json` (core.confirmation alone). |
| `fixtures/invalid/` | One synthetic document per reason code, named `<code>.json`, plus named variants `<code>_<variant>.json` that fail with exactly that code (`pattern_mismatch_digit_family.json`: a family key with no letter; `*_core_*.json`: a core result outside its enum or missing, a core revision of 0 or 10000). |
| `fixtures/canary/` | One document per canary shape (character GUID, other game GUIDs (creature, pet, game object, item, cast, battle pet, vignette), Windows drive path, UNC path, `WTF\Account\` with either slash, BattleTag, email, a run of 11 or more digits in family or version), plus the longer and wider variants each shape must also catch (11+ digit server id, mixed case, glued drive, `//` and `\??\` UNC, any run of slashes, combining marks, 64+ character labels, non-ASCII email). Each one is otherwise valid. |
| `fixtures/refuse-family/` | Byte copies of the four exchange-family examples from kitguide-data `contract/v1/examples` (see `SOURCE.txt`). Each must be refused with `wrong_family`. |
| `fixtures/EXPECTED.json` | The exact expected result (`ok`, or the list of `{code, path}`) for every fixture. |
| `DIGESTS.txt` | sha256 of every file in this folder except itself, in sorted path order (`sha256sum` format). `npm run check-digests` fails on any added, removed or changed file. |
| `.gitattributes` | `* -text`, so no checkout converts line endings and breaks the digests. |

All fixture data is synthetic: no real names, guild data, account names or Discord IDs.

## Document shape

```json
{
  "format": "guildhub-share",
  "schema_version": 1,
  "generated_by": "addonwell",
  "generated_at": "2026-12-15T23:10:00Z",
  "sections": [
    {
      "kind": "addons.inventory",
      "section_version": 1,
      "consent_group": "addons.inventory",
      "observed_at": "2026-12-15T23:09:30Z",
      "source": "addon_files",
      "confidence": "verified",
      "entries": [
        { "family": "sample-raid-timers", "version": "10.2.15", "managed": true, "forever_compatible": true },
        { "family": "sample-bag-tools", "version": null, "version_unknown_reason": "no_version_line", "managed": false, "forever_compatible": true },
        { "family": "sample_unit_frames", "version": "r1203", "managed": false, "forever_compatible": null, "unknown_reason": "interface_not_recognized" }
      ]
    }
  ]
}
```

- Times are RFC 3339 in UTC and end in `Z`. Each section carries `source`, `observed_at` and `confidence` (KITGUIDE §6).
- Every field is required except the two reason fields. `version_unknown_reason` is present only when `version` is null, and `unknown_reason` only when `forever_compatible` is null. Unknown is null with a reason, never 0 or false.
- `family` is a lowercase key with at least one letter (`^[0-9_-]{0,79}[a-z][a-z0-9_-]{0,79}$`, at most 80 characters). A key of only digits, `_` and `-` is refused as `pattern_mismatch` (or as `canary` if it holds 11 or more digits).
- `version` is a short token (`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`), never the raw TOC text. If the TOC has no usable token, send null and a reason.
- Bounds: at most 262,144 bytes (UTF-8); 1 to 8 sections, at most one of each kind; at most 500 entries, at most one per family.

### `core.confirmation` (F1)

```json
{ "kind": "core.confirmation", "section_version": 1, "consent_group": "core.confirmation", "observed_at": "2026-12-15T23:09:30Z",
  "source": "saved_variables", "confidence": "verified", "core_revision": 1, "result": "observed" }
```

- `core_revision` is the published core revision the result is about (an integer, 1 to 9999). `result` is `observed` only when fresh, supported exporter evidence shows that revision ran in game; anything else is `pending`. `source` is always `saved_variables` (D-022: data leaves the game only as SavedVariables the App reads). Every field is required. There is no digest, publisher, family, character, account, path or free-text field.
- Its own consent group, `core.confirmation` (the previewed self-only grant). The section and all its fields have audience `self` in the catalog vocab, and the consent row holds `self` (a consent audience is `guild` or `self`, `src/db/columns.ts` `AUDIENCES`). No guild viewer role sees `self`, so the guild matrix never lists it for any role; only the member's own `GET /v1/me` and `/kit` serve it. Retention `latest_only_30d`, latest-only per kind.
- The App sends it in its own upload, never combined with `addons.inventory` (the measured rows-written budget assumes one section per upload). A hub without this section refuses the whole document as `unknown_section_kind`, so the App producer turns on only after the hub with F1 is running wherever the App uploads.

## Reason codes

`validateShare` (in `src/validate/`) returns `{ ok: true, doc }` or `{ ok: false, reasons: [{ code, path }] }`. `path` is a JSON Pointer built only from catalog names and array indexes. A reason never repeats a value from the document. An unknown key is reported at its parent object. Codes are stable: they may be added, never renamed or reused.

| Code | Meaning |
|---|---|
| `too_large` | Over 262,144 bytes of UTF-8. Checked before decoding or parsing. |
| `bad_json` | Not UTF-8 (a byte-order mark also counts), or not JSON. |
| `duplicate_key` | An object repeats a key. A parser would silently keep only one copy. |
| `wrong_type` | Not the catalog type (including null where null is not allowed, or a top level that is not an object). |
| `wrong_family` | `format` is missing or does not start with `guildhub-`. This covers all four exchange formats. |
| `unknown_format` | `format` is `guildhub-*` but not `guildhub-share`. |
| `unknown_schema_version` | `schema_version` is missing or is not 1. |
| `unknown_section_kind` | `kind` is not in the catalog. |
| `unknown_section_version` | `section_version` is not the catalog's version for that kind. |
| `unknown_field` | A key the catalog does not list. Refused, never dropped. |
| `missing_field` | A required field is absent, including a reason field when its value is null. |
| `unexpected_field` | A reason field is present while its value is not null. |
| `free_text` | A string with whitespace, control or non-ASCII characters. |
| `pattern_mismatch` | A string that fails its pattern, or a time that is not a real UTC instant. |
| `enum_mismatch` | A value outside its enum or const. |
| `id_not_in_catalog` | A well-formed id (such as `consent_group`) that the catalog does not publish for this section. |
| `out_of_range` | A string longer than `max_length`, a number out of bounds, or an array with too few or too many items. |
| `duplicate_entry` | A second section of one kind, or a second entry for one family. |
| `canary` | A string or a refused key looks like a character GUID (`Player-<any number of digits>-<hex>`, any case), another game GUID (`<Type>-<digits>-<hex>…` for Creature, Pet, GameObject, Vehicle, Item, Vignette, Cast, BattlePet, Corpse, AreaTrigger, Scenario, Instance, Follower, Transport or Uniq, any case; family keys such as `item-rack` or `pet-tracker` are not GUIDs), a Windows path (drive, UNC, extended or `\??\`, either slash), `WTF\Account` (any run of either slash), a BattleTag (`Name#1234`, any script), an email (any length or script), or a run of 11 or more consecutive ASCII digits anywhere (`long_number`). |

### Why 11 digits (`long_number`)

Account ids and raw Discord IDs must never enter a share document (hub MODULE rules 4 and 5). Discord IDs (snowflakes) are 17 to 20 digits, and account ids are long numbers. Real values in these fields are far shorter: version tokens such as `11.0.5`, `1.2.3-beta4`, `v110005` or `20241202`, interface and build numbers such as `110005` or `58238`. A 10-digit Unix timestamp in seconds (`1733130000`) is still allowed. So any run of 11 or more consecutive digits in any string, or in a refused key, is refused as `canary`, and a 13-digit millisecond timestamp is refused too. A false refusal is safe; a miss would leak an id. The fixtures use 11- to 16-digit synthetic runs only (`12345678901`…), so no fixture holds a Discord-ID-length run. The 17-, 19-, 20- and 40-digit cases are tested with runs built at test time. The canary list is ordered, and `long_number` comes last, so a GUID with a long digit group is still reported as a GUID. The validator returns the code `canary` either way.

The checks before the field walk stop at the first failure: size, decode/parse, top-level object, family, format, schema version. The walk then reports every reason, up to 64. Duplicate keys are checked last, on a document that passed everything else. The JSON Schema can't express the size cap, duplicate keys, one-per-kind and one-per-family, or canaries, so it is necessary but not sufficient. The validator is the gate.

Store and serve the validator's returned `doc`, re-serialized. Never store the raw request bytes.

## Vendoring (App lane, and any other reader)

1. **Copy** this whole folder unchanged, `DIGESTS.txt` and `.gitattributes` included (for example to `contract/guildhub-v1/` in the app). Record the kitguide-hub commit SHA you copied from.
2. **Verify** the copy against its digests, in CI and before each re-vendor:
   - POSIX: `cd <copy> && sha256sum -c DIGESTS.txt` (exit 0, every line `OK`), and check that no file is unlisted: the file list of the copy, minus `DIGESTS.txt`, must equal the paths in `DIGESTS.txt`.
   - Or port `scripts/fixtures-digest.mjs --check`, which checks both.
   - Then pin the sha256 of `DIGESTS.txt` itself next to the recorded SHA.
3. **Reader first.** A change to this contract is a paired, sequential change (KITGUIDE §6). The reading side lands first and the producing side stays disabled until both have landed. Uploads (App → hub): the hub validator lands first, then the App producer turns on. Data the hub serves (hub → App): the App reader lands first.
4. **Family refusal, both ways.** The hub refuses the exchange family (`fixtures/refuse-family/` → `wrong_family`). The App and Coach importers own the real reverse test. Their exchange-format importers must refuse `fixtures/valid/share.json` (and every other fixture here). `test/contract/exchange-family.test.ts` in this repo is only a minimal stand-in that reads the `format` consts from the vendored exchange schemas.
5. **Use the fixtures.** `fixtures/EXPECTED.json` gives the expected result for every fixture. An App-side preview or builder should produce documents that pass, and should never produce anything a canary fixture contains.

## Versioning

- v1 is immutable once it lands. The one exception is **additive catalog changes**: a new section kind, a new field, a new enum or id value, or a new audience value in the vocab (`self`, with `core.confirmation`). Each is made as a paired change (see "Reader first" above), with the schema regenerated, fixtures added and `DIGESTS.txt` rewritten. `DIGESTS.txt` identifies the catalog revision. `catalog_version` stays 1 for an additive section kind or vocab value (F1 `core.confirmation` and audience `self`, Lead rulings 5a, 2026-12-07, and Q1 a, 2026-12-08); a hub that does not know an audience shows it to nobody: stored rows and consents keep version 1 and are still served, and unknown section kinds stay refused, never dropped. Uploads (App → hub) follow reader first: the hub validator lands first, and the App producer turns on only after both have landed.
- Any other change is breaking: removing or renaming a field, a stricter pattern or bound, a new type or meaning, or a section shape change. A breaking change ships as a new `formats/guildhub/v2/` folder. v1 stays as it is until no reader needs it.
- After any edit: `npm run gen-schema && npm run gen-digests`, then `npm run check-schema && npm run check-digests && npm test`.
