# Worker secrets (H-04a; H-04c adds the Discord OAuth names; H-12 the interactions public key and the /kit binding)

Names only. No value of any secret is ever written in this repo, a log, a test, CI, chat or a model run (KITGUIDE §3 rule 4; MODULE rule 14). Nathan sets each one with `wrangler secret put <NAME>` at deploy time (H-10 runbook, H-11). Secrets are **not** declared in `wrangler.jsonc`, so `check-bindings` and the bindings (D1 `members` and `forget_log` only) do not change. Tests make throwaway values at run time. `test/unit/secrets.test.ts` fails if the `Env` type in `src/env.ts` and this table list different names.

| Name | Purpose | Format | Set by |
|---|---|---|---|
| `HUB_DATA_KEY` | AES-256-GCM key for `*_enc` columns: the raw Discord ID and the linked-role connection (D-025) | base64 of 32 random bytes | Nathan |
| `HUB_LOOKUP_KEY` | HMAC-SHA-256 key for keyed hashes, one domain per use: Discord ID lookups, invite codes, the signed-request replay key (H-04b), and (H-04c) client addresses for the attempt limiter, the OAuth state and its browser-binding cookie | base64 of 32 random bytes; must differ from `HUB_DATA_KEY` | Nathan |
| `DISCORD_CLIENT_ID` | The Discord application's OAuth2 client id, put in the authorize URL by the OAuth start routes (H-04c) | the application's numeric id (17 to 20 digits) | Nathan |
| `DISCORD_CLIENT_SECRET` | The Discord application's OAuth2 client secret, sent only by `HttpDiscordIdP` when it exchanges a code (H-04d's callback) | the secret Discord shows, 16 to 128 printable ASCII characters | Nathan |
| `DISCORD_REDIRECT_URI` | The OAuth2 redirect registered with Discord; the authorize URL and the code exchange name it | `https://<hub host>/v1/oauth/callback`, nothing else | Nathan |
| `DISCORD_PUBLIC_KEY` | The Discord application's Ed25519 public key; verifies the signature of every request to `/discord/interactions` (H-12, `discord/verify.ts`) | 64 hex characters (32 bytes), as the application page shows it | Nathan |
| `KIT_HUB_GUILD_ID` | The hub guild `/kit` reads; one pair with `KIT_DISCORD_GUILD_ID` (H-12, one guild per deployment) | the hub guild id: 32 lowercase hex characters | Nathan |
| `KIT_DISCORD_GUILD_ID` | The one Discord guild `/kit` answers in; one pair with `KIT_HUB_GUILD_ID` | the Discord guild id: 17 to 20 digits | Nathan |

The three Discord names are read only when an OAuth start route first asks for the Discord IdP (`hubDeps` in `src/index.ts`, `discordConfig` in `src/auth/discord.ts`). If one is missing or malformed, that route answers `503 hub_not_configured` before any read or write; the signed routes do not need them. The application id is an account identifier: it lives only in the Worker secret, never in this repo (MODULE rule 14). Tests use random values made at run time (`test/fake-discord.ts`) and a fake IdP, so no test reaches Discord.

A missing or malformed `HUB_*` key, or a missing `members` binding, makes the hub factory (`hubDeps` in `src/index.ts`) throw `ConfigError` before any read or write; `failClosed` in `src/http.ts` answers `503 hub_not_configured`. `/health` needs no secret.

H-12: `/discord/interactions` reads `DISCORD_PUBLIC_KEY` before anything else; if it is missing or malformed the route answers `503 hub_not_configured` before the body is read or any D1 is touched. The application's public key is not secret in itself, but it identifies the application, so it is never committed (MODULE rule 14) and lives only in the Worker secret. `KIT_HUB_GUILD_ID` and `KIT_DISCORD_GUILD_ID` bind the deployment to one Discord guild and one hub guild; they are read by `hubDeps` only as a pair, and if either is missing or malformed `/kit` gives its one not-available reply (never a 503 or 500 for the binding, and the other routes are unaffected). Tests make a throwaway Ed25519 key pair and random ids at run time (`test/helpers-discord.ts`). Contract: `docs/discord-kit.md`.

Generate a key with `openssl rand -base64 32`, piped straight into `wrangler secret put`, so the value never lands in a file or the shell history. Rotating `HUB_DATA_KEY` needs a re-encrypt step that does not exist yet. The envelope carries a 4-byte key id, so an old key is detected (`key_mismatch`), never silently misused. Rotating `HUB_LOOKUP_KEY` breaks lookups of existing members until they are re-hashed. Treat both as stable until a rotation slice exists.

## Envelope (`src/crypto/at-rest.ts`)

`version (1 byte, 0x01) ‖ key id (4 bytes) ‖ IV (12 random bytes, fresh per write) ‖ AES-256-GCM ciphertext ‖ 16-byte tag`. The AAD is `"kitguide-hub/at-rest/v1\0" ‖ guild_id ‖ "\0" ‖ member_id ‖ "\0" ‖ column ‖ "\0" ‖ version ‖ key id`, so a ciphertext moved to another row or column does not decrypt. The key id is the first 4 bytes of SHA-256(`"kitguide-hub/data-key-id/v1\0"` ‖ data key). Keyed hashes are HMAC-SHA-256 with `HUB_LOOKUP_KEY` over `"kitguide-hub/<domain>/v1\0" ‖ value`, one domain per purpose. Both keys are imported non-extractable.
