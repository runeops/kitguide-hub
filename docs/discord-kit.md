# Discord interactions and `/kit` (H-12)

The hub's Discord bot is HTTP interactions only (KITGUIDE D-025; MODULE rule 9): no Gateway, no message-content intent, no outbound call, no DM, no role write, no board post, no linked-role call. H-12 adds request verification and one command, `/kit`, on the existing route `POST /discord/interactions`. Code: `discord/index.ts`, `discord/verify.ts`, `discord/kit/kit.ts`. Tests: `test/discord/`. Everything in those tests is synthetic, made at run time (a throwaway Ed25519 key pair, random snowflake-shaped ids, seeded members); no Discord application is created, referenced or contacted.

## Request handling, in order

1. Any method but `POST`: `405` (`Allow: POST`). `GET /health` is unchanged and reads no env.
2. `DISCORD_PUBLIC_KEY` missing or not 64 hex characters: `503 hub_not_configured`, before the body is read and before any D1 access.
3. `X-Signature-Ed25519` or `X-Signature-Timestamp` missing or empty: `401 {"ok":false,"error":"unauthorized"}`.
4. The body is read through a 16 KiB cap: larger is `413 body_too_large`, before verification. A declared `Content-Length` over the cap is refused before any byte is read; otherwise the body is streamed and the read stops (the stream is cancelled) at the first chunk past the cap, so a body with no or a lying `Content-Length` is never buffered beyond about 16 KiB.
5. Signature and timestamp, else the same `401`, before the body is parsed:
   * the signature is 128 hex characters (64 bytes), either case;
   * the timestamp is unix seconds, plain decimal ASCII (no sign, no leading zero, at most 12 digits), within 5 minutes (inclusive) either side of the hub's injected clock;
   * Ed25519 over the UTF-8 bytes of `timestamp + raw body` verifies against `DISCORD_PUBLIC_KEY`. A body that is not valid UTF-8 cannot be verified and is `401`. A verifier that throws or returns anything but `true` is `401`.
6. The verified body must be a JSON object, else `400 bad request`.
7. Dispatch: `PING` (type 1) answers `{"type":1}` and needs only the public key (the hub dependencies are not built). An application command (type 2) named `kit` runs `/kit`. Everything else (components, autocomplete, modal submits, other command names, other types) is `501 not implemented (H-12)`.

Only a verified `/kit` builds the hub dependencies. A missing `members` binding or hub key there is `503 hub_not_configured`; a D1 error is `500 internal_error`. Neither carries any content.

Replays: a signed request can be replayed inside the 5-minute window. `/kit` writes nothing (no nonce table), so a replay gives only the reply the original request got.

## The binding: one Discord guild, one hub guild

Two Worker secrets bind the deployment, as one pair: `KIT_HUB_GUILD_ID` (32 lowercase hex) and `KIT_DISCORD_GUILD_ID` (17 to 20 digits). See `docs/secrets.md`. `hubDeps` carries the binding only when both are well-formed; `/kit` checks both again before comparing. Multi-guild binding is a later slice.

## What `/kit` does

`/kit` is caller-only. It finds the caller only through the keyed login hash the OAuth callback stores (`lookupHash(keys, "discord-login", <Discord user id>)`) and the existing guild-scoped `memberFindByLogin`, in the bound hub guild. Then it runs `guildGet` and `sectionListMember` at one clock reading. These are the only statements it runs, all `SELECT`. It writes nothing (no audit row, no nonce, no reservation), logs nothing, and changes no flag. The raw Discord user id is hashed, never stored, decrypted, logged or returned.

Every reply is ephemeral and content only: `{"type":4,"data":{"content":…,"flags":64,"allowed_mentions":{"parse":[]}}}`. There are no embeds, components, attachments or TTS, and it is never a public channel message.

### Who gets a status

An `active` member of the bound hub guild, while that guild is `active` or `frozen`. A frozen guild still serves, as `GET /v1/me` does. `HUB_UPLOAD_FREEZE` never affects `/kit`.

The content has a header line, then one line per catalog section kind except `core.confirmation`, then the core line (below):

* **observed**: the caller's own live, covered section through `serveSection` (consent guard and expiry as in `GET /v1/me`). It shows `source`, `confidence`, `observed_at`, the age (from `age_ms`, as the largest whole unit) and the stale band (`fresh`, `aging`, `stale`).
* **pending (nothing shared live: not shared, sharing turned off, or expired)**: there is no live section of that kind. The hub cannot tell these three apart on this path, and an old value is never shown.
* **pending (unknown: `<reason>`)**: `serveSection` marked the stored copy unknown (`not_in_catalog`, `unreadable`). It never shows `0` and never an old value.

### The core line (F1, D-022)

`core.confirmation` (the member's own confirmation of a published core revision; `formats/guildhub/v1/README.md`) never gets a generic kind line. One line, after the other kind lines, prints `core_revision` (`<N>`) and `result` from the served section's `data`:

| Case | Line |
|---|---|
| live section, result `observed` | `core: Core <N> observed (source saved_variables, confidence <c>, observed <stamp>, age <age>, <band>)` |
| live section, result `pending` | `core: Core <N> pending (source saved_variables, confidence <c>, observed <stamp>, age <age>, <band>)` |
| no live section | `core: pending (nothing shared live: not shared, sharing turned off, or expired)` |
| stored copy unknown, or a revision, result, source or confidence missing or outside the catalog (enum, minimum, maximum) | `core: pending (unknown: <reason>)` (`not_in_catalog` or `unreadable`) |

"Core N observed" appears only when the stored `result` is exactly `observed` (zero false matches). The stale band is shown, never reinterpreted: a stale `observed` stays observed with its band. The section is self-only: its catalog audience is `self`, which no guild viewer role sees, so `GET /v1/guild/addons` never reads it for any role (`matrixKinds` in `src/routes/read.ts` binds only the kinds the viewer's role may see, so its rows never count toward the 1,000-row cap). `/kit` reads the caller's own sections through the full catalog, so the caller still sees it. Any later board, role or DM code must not list it either.

It never shows entries, addon names or versions, raw SavedVariables, settings, notes, paths, account ids, BattleTags, emails, game GUIDs, member ids, guild ids (hub or Discord), hashes or keys. It shows no "N of M", no coverage count, and no other member. Officers and owners see only their own sections here.

### The one not-available reply

Every other case gets the same reply, byte for byte (status, headers and body). The text is the `NOT_AVAILABLE` string in `discord/kit/kit.ts`. The cases are:

* the caller is not linked or never enrolled;
* the caller forgot themselves (`POST /v1/me/forget`) or was removed by an officer;
* the member is pending or suspended;
* the hub guild is closed or does not exist;
* the interaction comes from another Discord guild or from a DM (no `guild_id`), or its ids are malformed;
* the binding is unset, half set or malformed.

Because the reply is the same, it cannot be used to tell whether someone is enrolled. After a forget, the next `/kit` is exactly the never-enrolled reply. Forget deletes the member row and its login hash, so there is nothing left to find, and the forget verifier still finds nothing.

## Command definition

`discord/kit/command.json` is the static definition: name `kit`, type 1 (chat input), a description, no options, `contexts: [0]` (guild only), `integration_types: [0]`. It has no id. Only the operator registers it, for one guild, with `scripts/register-kit-command.mjs` (a dry run by default; `docs/runbook.md` section 6); that has never been run against live Discord: unverified until H-11.

## Out of scope (H-12)

The following are not part of H-12:

* the board, linked roles, DMs and any other command;
* multi-guild binding, a route to set the binding, and any migration or new query;
* any real Discord call and the operator's application setup (the operator-run registration script came later and is unverified until H-11);
* throttling this route (H-10);
* the D-022 core-revision next-step text: done in F1 (the core line above); the App's paired Today card is the App's slice;
* D-027;
* coverage counts.

Gate (Lead ruling 2026-12-06, Q4): `/kit` may not be registered with Discord or used by any volunteer until `docs/privacy-note.md` and the H-09 page both carry the `/kit` line. Real members wait for G0 (MODULE rule 18).
