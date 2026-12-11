# guildhub-verify v1

The published tree for the optional character verify feature, format `guildhub-verify`, schema version 1. It is its own format inside the `guildhub-*` family and its own tree, a sibling of `formats/guildhub/v1/` (`guildhub-share`) and `formats/guildhub-config/v1/` (`guildhub-config`), never part of either.

Nothing is mounted yet: no route reads or serves these documents, nothing is stored, and the Hub makes no Blizzard call. This folder and the two pure readers (`src/verify/documents.ts`: `validateClaim`, `validateDecide`; `src/verify/names.ts`: `canonicalKey`) land first, reader first, so the App can vendor the format before any producer exists.

## The character key

A character is one opaque key: the whole character folder name from the game layout, `_forever_\WTF\Account\<digits>#1\<numeric realm dir>\<Part1>-<Part2>` (placeholders only), normalised by NFC and then lower case. Its shape is exactly two parts joined by one hyphen, each part 2 to 24 letters of the Latin script (general category L, no modifier letters, nothing from the Halfwidth and Fullwidth Forms block) within the canonical alphabet `a-z` and U+00DF to U+024F except U+00F7, counted in code points: no digit, space, apostrophe, path separator, control or second hyphen.

The format defines the key's shape only, never its meaning. The hyphen is not a space and is not read as a first name and surname: nothing in the Hub or this format splits the key (it is never split). There is no region, no realm, no name pair and no account id in any document. No account digits, realm number or path is part of a key.

`canonicalKey(raw)` is the only normaliser. A claim must already carry canonical keys: a key with the right shape that is not canonical (upper case, decomposed) is refused `key_not_canonical`, never silently fixed. So is a Latin letter beyond U+024F (for example U+1E01 or U+0250): the readers fail closed, and widening the alphabet is a new format version. The key pattern is defined once (`KEY_PATTERN` in `src/verify/names.ts`, which `canonicalKey` applies) and every key `pattern` in the claim, decide, characters and queue schemas equals it; a contract test runs one table of keys through both readers and all four schemas and requires them to agree.

## What the App may read (the listing rule)

The key is the only character field that ever crosses. Nothing else from the member's game folder is shared: not SavedVariables contents, not AddOns.txt contents, no notes, paths, account digits or realm numbers. Under the game folder the App may list only SavedVariables and AddOns.txt, from any numeric realm folder, and skips the account-level `SavedVariables` folder. `config-cache.*` is never touched. The format cannot enforce this; the App lane owns that code, and this README restates the rule so every vendored copy carries it.

## Documents

Every document is UTF-8 JSON, one object, no byte-order mark, no duplicate members, closed (an unknown member is refused, never ignored), with `format` `"guildhub-verify"`, `schema_version` `1` and a `kind`.

| Kind | Schema | Written by | Read by | Body |
|---|---|---|---|---|
| `claim` | `claim.schema.json` | the App (a member; a later slice's signed body) | `validateClaim` | `characters`: 0 to 20 `{key}`, no repeat |
| `decide` | `decide.schema.json` | the App (an officer; a later slice's signed body) | `validateDecide` | `member_id` (32 lower-case hex), `key`, `decision` (`approve` or `reject`) |
| `characters` | `characters.schema.json` | the Hub (a later slice) | the App | `served_at`, `characters`: 0 to 20 `{key, state, claimed_at, verified_at}` |
| `queue` | `queue.schema.json` | the Hub, for officers (a later slice) | the App | `served_at`, `truncated`, `claims`: 0 to 100 `{member_id, key, state, claimed_at, rivals}` |
| `start` | `start.schema.json` | the Hub (a later slice) | the App | `begin_url` (https, at most 512 characters, no whitespace), `expires_at` |

`state` is one of `claimed`, `verified`, `contested`, `approved`, `rejected` (`queue` holds only `claimed` and `contested`). `verified_at` is an instant only when `state` is `verified`, otherwise `null` (never 0, never absent). Instants are `YYYY-MM-DDTHH:MM:SSZ`, UTC. `rivals` (0 to 99) counts the other members claiming the same key. Officers and the App see keys only.

The schemas are hand-written and closed. Each is necessary but not sufficient: they cannot express the byte caps, duplicate members, a repeated key, NFC, or lower case beyond `a-z` (the schemas accept an upper-case letter in U+0100 to U+024F that the readers refuse as `key_not_canonical`; every key a reader accepts, the schemas accept). The Hub reader is the gate. The `invalid/` fixtures the claim schema alone accepts are `duplicate_character_repeat` and `malformed_duplicate_member`.

## Refusals

A refusal is `{ ok: false, code, path }`: one stable code and one JSON Pointer (`/format`, `/schema_version`, `/kind`, `/characters`, `/characters/<i>`, `/characters/<i>/key`, `/member_id`, `/key`, `/decision`, or `""` for the document). It never carries a value: no key, member id or input text. Checks run in this order and the first failure answers.

| Code | Meaning |
|---|---|
| `too_large` | over 4096 bytes (claim) or 1024 bytes (decide), checked first, before decoding |
| `malformed` | a byte-order mark, not UTF-8, not JSON, not an object, or a duplicate member at any depth |
| `wrong_family` | `format` absent, not a string, or not starting with `guildhub-` (every Waypoint exchange-family document) |
| `unknown_format` | another `guildhub-*` format (`guildhub-share`, `guildhub-config`) |
| `schema_version` | `schema_version` is not exactly the number 1 |
| `wrong_kind` | `kind` is not the one the reader reads |
| `schema` | an unknown or missing member, a wrong type, a bad `member_id` or `decision` (the pointer names the object or member) |
| `too_many_characters` | more than 20 entries in `characters` |
| `duplicate_character` | a key already claimed earlier in the same document |
| `key_invalid` | a key without the key's shape |
| `key_not_canonical` | Latin letters in the key's shape that are not the canonical form (upper case, decomposed, or a letter beyond U+024F) |

## Files

| Path | What it is |
|---|---|
| `*.schema.json` | the five closed schemas, JSON Schema 2020-12, hand-written (not run through `npm run gen-schema`) |
| `fixtures/valid/` | synthetic documents every reader accepts: claims (empty, one, 20 keys at the part bounds), both decisions, `characters` with all five states, `queue` truncated and not, `start` |
| `fixtures/invalid/` | synthetic documents named `<code>_<what>.json` by the code they get |
| `fixtures/refuse-family/` | byte copies of an exchange-family document and a `guildhub-config` payload, and a one-line `guildhub-share` stub (see `SOURCE.txt`; the exchange copy is over decide's cap, so it is fed to `validateClaim` only) |
| `fixtures/EXPECTED.json` | the exact result (`ok`, `code`, `pointer`) per fixture and which reader or schema reads it |
| `DIGESTS.txt` | sha256 of every file here except itself, sorted (`sha256sum` format); `npm run check-digests` fails on any change |
| `.gitattributes` | `* -text`, so no checkout converts line endings and breaks the digests |

All fixture data is synthetic: invented two-part words, no real names, guilds, account digits or realm numbers.

## Vendoring (App lane, reader first)

1. **Copy** this whole folder unchanged, `DIGESTS.txt` and `.gitattributes` included, and record the kitguide-hub commit SHA.
2. **Verify** the copy: `cd <copy> && sha256sum -c DIGESTS.txt`, and check the file list minus `DIGESTS.txt` equals the listed paths (or port `scripts/fixtures-digest.mjs --check`).
3. **Use the fixtures**: feed each one to the reader or schema `fixtures/EXPECTED.json` names and check the result. Port `canonicalKey`'s rule for the keys the App builds.
4. **Family refusal, both ways.** The Hub readers refuse exchange documents (`wrong_family`) and `guildhub-share` and `guildhub-config` documents (`unknown_format`). The App's `guildhub-verify` readers are the mirror image: they refuse a share or config document, and the App's share and config readers refuse a `guildhub-verify` document (the App lane's test).
5. **Producers wait**: App code that sends a claim or decide ships only after the Hub deploy that mounts the routes.

## Versioning

v1 is immutable once it lands. Any change to a document, the key shape or a code is a new `formats/guildhub-verify/v2/` folder, landed reader first. After any edit here: `npm run gen-digests`, then `npm run check-digests`.
