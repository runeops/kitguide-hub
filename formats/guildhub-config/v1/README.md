# guildhub-config v1

The published tree for the signed narrowing config (the kill switch), format `guildhub-config`, schema version 1. It is its own format inside the `guildhub-*` family and its own tree, a sibling of `formats/guildhub/v1/` (the `guildhub-share` contract), never part of it: the share catalog, its generated schema, its fixtures and its digests do not mention this format.

The normative contract is `docs/killswitch-config.md` (H-08a). The verifier is `src/killswitch/config.ts` (`verifyConfig`), one file with no imports that the App lane vendors as is. This folder publishes the same contract as files a reader can vendor and test against: hand-written closed schemas, synthetic unsigned fixtures, the expected result for each, and digests. If this README and `docs/killswitch-config.md` ever disagree, the doc and the verifier win and this folder is wrong.

The config can only narrow (hub MODULE rule 7: the hub may narrow, never widen). In short, the config can only narrow: it may raise the App's version floor, switch off named readers or stop uploads. There is no field that enables a reader, adds a catalog field, widens consent, lifts the App's own rules or points at anything to fetch or install (MODULE rule 8). An unknown field anywhere is refused, never ignored.

## Files

| Path | What it is |
|---|---|
| `payload.schema.json` | JSON Schema 2020-12 for the payload, hand-written (`additionalProperties: false`). Not generated: there is no field catalog for this format, and `npm run gen-schema` / `check-schema` cover only `formats/guildhub/v1/`. |
| `wire.schema.json` | JSON Schema 2020-12 for the wire document, hand-written (`additionalProperties: false`). |
| `fixtures/valid/` | Unsigned synthetic payloads that verify once signed: a full payload (`config.json`), one with `min_app_version` omitted and an empty kill list (`config_no_min_app_version.json`), and one at every upper bound (`config_bounds.json`: 64 reader ids, a 64-character id, the largest safe sequence, the largest version). |
| `fixtures/invalid/` | Unsigned synthetic payloads that are refused once signed, named `<code>_<variant>.json` by the code they get: `schema_*` (unknown field, missing field, schema version, sequence zero, too big, a string or a `7.0` literal, timestamp with an offset or not a real day, non-boolean `upload_freeze`, kill list unsorted, duplicate or too long, reader id too long, upper case or one segment, `min_app_version` with a leading zero, two parts, `0.0.0` or `null`), `malformed_*` (bad JSON, duplicate key, byte-order mark) and `wrong_family_*` (no `format`, `format` of another `guildhub-*` format). |
| `fixtures/refuse-family/` | Byte copies of a `guildhub-share` document and an exchange-family document (see `SOURCE.txt`). Each is refused with `wrong_family`, as the wire document and when signed as a payload. |
| `fixtures/EXPECTED.json` | The exact expected `verifyConfig` result (`ok`, or the refusal `code`) for every fixture, and how each fixture is fed to the verifier. |
| `DIGESTS.txt` | sha256 of every file in this folder except itself, in sorted path order (`sha256sum` format). `npm run check-digests` fails on any added, removed or changed file. |
| `.gitattributes` | `* -text`, so no checkout converts line endings and breaks the digests. |

All fixture data is synthetic: no real names, guild data, account names or Discord IDs.

No key material is published. There is no public key, private key, key id or signature anywhere in this folder, and no signed wire document: a signed fixture would imply a committed key. Tests make throwaway Ed25519 keys at run time, sign each payload fixture, and verify it (`test/contract/guildhub-config-fixtures.test.ts`). The `too_large`, `bad_signature`, `wrong_key` and `stale_sequence` cases need a runtime key or a huge body and are tested in `test/unit/killswitch-config.test.ts`.

## Wire document

UTF-8 JSON, at most 12288 bytes, no byte-order mark, one object, no duplicate keys, exactly these members (any order), and no `format` member:

```json
{"payload": "<base64 of the payload bytes>", "key_id": "<32 lower-case hex>", "signature": "<base64 of 64 bytes>"}
```

- `payload`: the payload bytes in standard base64 (RFC 4648 section 4 alphabet, `=` padding, no line breaks, no whitespace, canonical: zero trailing bits). Decoded, at most 8192 bytes.
- `key_id`: lower-case hex of the first 16 bytes of SHA-256 over the UTF-8 bytes of `guildhub-config/key-id/v1\0` (the last character is one NUL byte) followed by the raw 32-byte Ed25519 public key. It names the key; it is not trusted. The verifier derives the expected id from the caller's pinned key.
- `signature`: the 64-byte Ed25519 signature in the same base64 form (88 characters).

## Signed bytes and domain separation

The signature covers the UTF-8 bytes of the domain-separation string `guildhub-config/v1\0` (19 bytes; the last is one NUL byte) followed by the exact payload bytes carried in `payload`. The verifier checks the signature over the bytes it received, before it parses the payload; it never re-serializes. A signature over the bare payload, or under any other prefix (a device request's `KG-SIG-V1`, a share, another version), does not verify.

## Payload (`guildhub-config`, schema version 1)

UTF-8 JSON, at most 8192 bytes, one object, no byte-order mark, no duplicate keys, closed:

| Field | Required | Value |
|---|---|---|
| `format` | yes | `"guildhub-config"` |
| `schema_version` | yes | `1`, written as a plain integer literal |
| `sequence` | yes | positive safe integer (1 to 2^53 - 1), written as a plain integer literal; raised by the operator on every new config |
| `issued_at` | yes | `"YYYY-MM-DDTHH:MM:SSZ"`, UTC, a real calendar instant, no fractions or offsets; informational |
| `min_app_version` | no | canonical `MAJOR.MINOR.PATCH`: decimal, no leading zeros, at most 9 digits each, not `0.0.0`. Absent means this config sets no floor; `null` is refused |
| `reader_kill_list` | yes | array of at most 64 reader ids, strictly ascending (sorted by code unit, no duplicates); may be empty |
| `upload_freeze` | yes | `true` or `false` |

Every number literal in the payload is a plain integer: digits only, no fraction and no exponent. `7.0` is refused as `schema` even though a JSON parser (and JSON Schema's `integer`) reads it as the integer 7; the check is made on the received text.

A reader id is lower-case and dotted, at most 64 characters: two or more segments, each a lower-case letter followed by lower-case letters, digits, `_` or `-` (for example `addons.inventory`).

`payload.schema.json` cannot express the byte bounds, duplicate keys, the integer-literal rule, strict ascending order of the kill list, or calendar validity of `issued_at`, so it is necessary but not sufficient; `verifyConfig` is the gate. The `invalid/` fixtures the schema alone accepts are `schema_sequence_fraction`, `schema_issued_at_not_real`, `schema_kill_list_unsorted`, `schema_kill_list_duplicate` and the `malformed_*` files.

## Bounds

| Bound | Value |
|---|---|
| Wire document | at most 12288 bytes, checked before decoding |
| Decoded payload | at most 8192 bytes |
| `reader_kill_list` | at most 64 ids |
| Reader id | at most 64 characters |
| `sequence` | 1 to 9007199254740991 (2^53 - 1) |
| `min_app_version` parts | at most 9 digits each |

## Error codes

`verifyConfig(bytes, { trustedKey, lastSequence })` returns `{ ok: true, config }` or `{ ok: false, code }`. Codes are stable and carry no value from the input. Checks run in this order and the first failure answers.

| Code | Meaning |
|---|---|
| `bad_options` | `trustedKey` is not a 32-byte `Uint8Array`, or `lastSequence` is not a non-negative safe integer |
| `too_large` | the wire document is over 12288 bytes (checked before decoding), or the decoded payload is over 8192 bytes |
| `malformed` | the wire document or the signed payload is not strict UTF-8 JSON (BOM, invalid bytes, bad JSON, not an object, duplicate key), has an unknown wire member, or `payload` / `key_id` is missing or badly formed |
| `wrong_family` | the wire document has a `format` member (a guildhub-share, exchange-family or unsigned config document), or the signed payload's `format` is not `guildhub-config` |
| `missing_signature` | `signature` is absent, null or empty |
| `malformed_signature` | `signature` is not canonical base64 of exactly 64 bytes |
| `wrong_key` | `key_id` is not the pinned key's id |
| `bad_signature` | the signature does not verify under the pinned key over the domain-separated received bytes |
| `verify_unavailable` | the runtime lacks a primitive the verifier needs, or a platform call failed |
| `schema` | the payload breaks the closed schema: unknown or missing field, wrong type, a number literal with a fraction or exponent, bad sequence, version, timestamp, reader id or list order, list too long |
| `stale_sequence` | a valid config whose `sequence` is lower than `lastSequence` (an equal sequence passes) |

## Signing (offline, by the operator, never in this repo)

Signing happens on the operator's own machine with the kill-switch key, a second offline key distinct from the updater key. No key, signing tool or signing code lives in this repo or in the Worker, and CI never signs. The Worker serves the signed document as static data (H-08c) and never accepts one over HTTP: the Worker holds no signing key. The recipe is in `docs/killswitch-config.md`.

## Vendoring (App lane, and any other reader)

1. **Copy** this whole folder unchanged, `DIGESTS.txt` and `.gitattributes` included. Record the kitguide-hub commit SHA you copied from.
2. **Verify** the copy against its digests, in CI and before each re-vendor: `cd <copy> && sha256sum -c DIGESTS.txt` (every line `OK`), and check that the file list of the copy, minus `DIGESTS.txt`, equals the paths in `DIGESTS.txt`. Or port `scripts/fixtures-digest.mjs --check`, which checks both.
3. **Use the fixtures** with a key you make at test time: sign each `valid/` and `invalid/` payload as above and check the result against `fixtures/EXPECTED.json`; feed each `refuse-family/` file as the wire document and as a signed payload. Never commit the key.
4. **Family refusal, both ways.** `verifyConfig` refuses share and exchange documents (`wrong_family`), and the share validator refuses a config wire document (`wrong_family`) and a bare config payload (`unknown_format`).

## Versioning

- v1 is immutable once it lands. Any change to the payload, the wire document, the domain-separation string or a code is a new `formats/guildhub-config/v2/` folder with a new domain-separation string, landed reader first (KITGUIDE §6).
- After any edit here: `npm run gen-digests`, then `npm run check-digests && npm test`. Do not run this folder through `npm run gen-schema`.
