# Signed narrowing config (kill switch): verify contract for the App

H-08a. The library is `src/killswitch/config.ts`, one file with no imports, which the App vendors as is. This page is
the byte format, the signing recipe, the bounds, the error codes and the verify contract. Tests:
`test/unit/killswitch-config.test.ts`.

## What it is

A small document, signed offline by the operator, that tells the App to be more careful: refuse to run below a
minimum app version, switch off named readers, or stop uploading.
By construction, the config can only narrow (MODULE rule 7: the hub may narrow, never widen). There is no field that enables a reader, adds a catalog field, widens
consent, lifts the App's own rules or points at anything to fetch or install (MODULE rule 8). An unknown field
anywhere is refused, never ignored.

The signing key is a second offline key held by the operator (RULINGS-2026-12-02 #2), distinct from the D-018 updater
key. The Worker serves the signed document as static data (H-08c) and never accepts one over HTTP.
In short, the Worker holds no signing key.
No secret name is added for it, and this repo holds no key of any kind. Tests make throwaway keys at run time.

## Wire document

UTF-8 JSON, at most 12288 bytes, no byte-order mark, one object, no duplicate keys, exactly these members (any
order), and no `format` member:

```json
{"payload": "<base64 of the payload bytes>", "key_id": "<32 lower-case hex>", "signature": "<base64 of 64 bytes>"}
```

- `payload`: the payload bytes in standard base64 (RFC 4648 section 4 alphabet, `=` padding, no line breaks, no
  whitespace, canonical: zero trailing bits). Decoded, at most 8192 bytes.
- `key_id`: lower-case hex of the first 16 bytes of SHA-256 over the UTF-8 bytes of `guildhub-config/key-id/v1\0`
  (the last character is one NUL byte) followed by the raw 32-byte Ed25519 public key. It names the key; it is not
  trusted. The verifier derives the expected id from the caller's pinned key.
- `signature`: the 64-byte Ed25519 signature in the same base64 form (88 characters).

## Signed bytes and domain separation

The signature covers the UTF-8 bytes of the domain-separation string `guildhub-config/v1\0` (19 bytes; the last is one
NUL byte) followed by the exact payload bytes carried in `payload`. The verifier checks the signature over the bytes
it received, before it parses the payload; it never re-serializes. A signature over the bare payload, or under any
other prefix (a device request's `KG-SIG-V1`, a share, another version), does not verify.

## Payload (`guildhub-config`, schema version 1)

UTF-8 JSON, one object, no byte-order mark, no duplicate keys, closed:

| Field | Required | Value |
|---|---|---|
| `format` | yes | `"guildhub-config"` |
| `schema_version` | yes | `1`, written as a plain integer literal |
| `sequence` | yes | positive safe integer (1 to 2^53 - 1), written as a plain integer literal; raised by the operator on every new config |
| `issued_at` | yes | `"YYYY-MM-DDTHH:MM:SSZ"`, UTC, a real calendar instant, no fractions or offsets; informational |
| `min_app_version` | no | canonical `MAJOR.MINOR.PATCH`: decimal, no leading zeros, at most 9 digits each, not `0.0.0`. Absent means this config sets no floor; `null` is refused |
| `reader_kill_list` | yes | array of at most 64 reader ids, strictly ascending (sorted by code unit, no duplicates); may be empty |
| `upload_freeze` | yes | `true` or `false` |

Every number literal in the payload is a plain integer: digits only, no fraction and no exponent. `1.0`, `1e0` and
`1.0000000000000001` are refused as `schema` even though a JSON parser would read them as the integer 1; the check is
made on the received text, not on the parsed value.

A reader id is lower-case and dotted, at most 64 characters: two or more segments, each a lower-case letter followed by
lower-case letters, digits, `_` or `-` (for example `addons.inventory`).

`guildhub-config` is its own format inside the guildhub-* family. Its published tree is `formats/guildhub-config/v1/`
(H-08-docs): a README, hand-written closed JSON Schemas for the payload and the wire document, synthetic unsigned
fixtures with their expected codes, and `DIGESTS.txt`, pinned by `npm run check-digests`. That tree holds no key, key
id or signature; tests sign its fixtures at run time (`test/contract/guildhub-config-fixtures.test.ts`). It is a sibling
of `formats/guildhub/v1/`, not part of it: the `guildhub-share` catalog, its generated schema and its digests are
unchanged. This page and the verifier stay normative; the tree follows them. The share validator refuses the wire
document as `wrong_family` (it has no `format` member) and a bare payload as `unknown_format`.

## Verify contract

```ts
const r = await verifyConfig(bytes, { trustedKey, lastSequence });
if (r.ok) { apply(r.config); persist(r.config.sequence); } else { keepCurrentRules(r.code); }
```

- `trustedKey`: the pinned kill-switch public key, 32 raw bytes, built into the App release. Never the updater key.
- `lastSequence`: the highest sequence this install has accepted. A fresh install starts at sequence 0.
- Input: the wire document as bytes, an ArrayBuffer or a string.
- On `ok`, `config` is frozen data and nothing else: `sequence`, `issued_at`, `min_app_version` (string or null),
  `reader_kill_list`, `upload_freeze`. The App persists `config.sequence` as its new `lastSequence` only after `ok`,
  and only after it has applied the config.
- Replay: a sequence lower than `lastSequence` is `stale_sequence`. An equal sequence passes, so re-fetching the same
  config is harmless.
- Apply as narrowing on top of the App's own rules: version floor = the higher of the App's own floor and
  `min_app_version`; a killed reader is off even if the App would run it; `upload_freeze: true` stops uploads. An
  absent floor, an empty list or `false` lift only what an earlier config set, never the App's built-in rules.
- `issued_at` is not compared with any clock; freshness rests on `sequence` alone.
- The library keeps no state, logs nothing and makes no network call.
- `verifyConfig` never throws and never rejects. A runtime that lacks WebCrypto (SHA-256, Ed25519 import and verify),
  `TextEncoder`/`TextDecoder`, `atob`/`btoa` or `String.prototype.isWellFormed`, or where one of them fails, gets
  `verify_unavailable`.

## Error codes

Every refusal is `{ ok: false, code }`. Codes are stable and carry no value from the input. Checks run in this order and
the first failure answers.

| Code | Meaning |
|---|---|
| `bad_options` | `trustedKey` is not a 32-byte `Uint8Array`, or `lastSequence` is not a non-negative safe integer |
| `too_large` | the wire document is over 12288 bytes (checked before decoding), or the decoded payload is over 8192 bytes |
| `malformed` | the wire document or the signed payload is not strict UTF-8 JSON (BOM, invalid bytes, bad JSON, not an object, duplicate key), has an unknown wire member, or `payload` / `key_id` is missing or badly formed |
| `wrong_family` | the wire document has a `format` member (a guildhub-share, exchange-family or unsigned config document), or the signed payload's `format` is not `guildhub-config` |
| `missing_signature` | `signature` is absent, null or empty |
| `malformed_signature` | `signature` is not canonical base64 of exactly 64 bytes (truncated, too long, wrong type) |
| `wrong_key` | `key_id` is not the pinned key's id: signed by another key, such as the updater key, that names itself |
| `bad_signature` | the signature does not verify under the pinned key over the domain-separated received bytes: a changed payload, a changed signature, a missing or foreign prefix, or another key's signature carrying the pinned key's id |
| `verify_unavailable` | the runtime lacks a primitive the verifier needs (checked right after the options), the key-id hash failed, the runtime could not import the pinned key for Ed25519 verify (no Ed25519 support, or an unusable key), or any other platform call threw |
| `schema` | the payload breaks the closed schema: unknown or missing field, wrong type, a number literal with a fraction or exponent, bad sequence, version, timestamp, reader id or list order, list too long |
| `stale_sequence` | a valid config whose `sequence` is lower than `lastSequence` |

`wrong_key` is reported only when the key id tells the keys apart. A different key's signature under the pinned key's
id cannot be told apart from a forgery and is `bad_signature`.

## Signing recipe (offline, by the operator, never in this repo)

Signing happens on the operator's own machine with the kill-switch key; no key, signing tool or signing code lives in
this repo or in the Worker, and CI never signs.

1. Write the payload JSON (fields above), raising `sequence` above the last published one. Save its bytes; these
   exact bytes are what gets signed and shipped.
2. Build the signed bytes: the UTF-8 bytes of `guildhub-config/v1\0` followed by the payload bytes.
3. Sign them with the kill-switch Ed25519 key (pure Ed25519, RFC 8032, no pre-hash).
4. Compute `key_id` from the public key as above.
5. Assemble the wire document with base64 `payload` and `signature`, check it locally with `verifyConfig` against the
   public key, then hand it to deploy as a static document (H-08c).

Losing the kill-switch key means a new key in a new App release; the App never learns a key from the config.
