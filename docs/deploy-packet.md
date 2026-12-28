# Hub deploy packet (one sitting, operator only)

One ordered checklist for the Hub deploy sitting: N4 (Cloudflare Worker, the two D1s, secrets), N5 (Discord application and `/kit`), N6 (the H-11 rehearsal), then the #16b origin handoff. It is an index over [docs/runbook.md](runbook.md), [docs/secrets.md](secrets.md) and [docs/rehearsal-evidence.md](rehearsal-evidence.md). Those win over this page. Follow their linked sections for the full text.

- Only the operator runs this, by hand, on their own machine, logged in to their own Cloudflare account. CI, bots and the pipeline never deploy (MODULE rule 14; [runbook section 1](runbook.md#1-who-runs-what)).
- Synthetic data and the operator's own test Discord account only, until G0 and the three volunteers (MODULE rule 18).
- Every step is unverified until the operator has done it and filled in the sheet.
- Wrangler is always `npx wrangler@4.171.1`. Placeholders are in angle brackets. Never write a real value into the repository, a commit, a chat or a log.
- Keep a copy of [docs/rehearsal-evidence.md](rehearsal-evidence.md) open outside the repository and fill it in as you go.

## 0. Before you start ([runbook section 2](runbook.md#2-before-any-deploy))

- [ ] In a clean checkout of the commit to deploy, every check is green:

  ```sh
  npm ci --ignore-scripts
  npm run typecheck && npm run lint && npm test && npm run secret-scan && npm run check-bindings
  npm run check-kitguide-pin && npm run check-tokens && npm run check-schema && npm run check-digests
  npm run check-forget-manifest && npm run check-bundle-deps
  ```

- [ ] Dry-run bundle comparison (no account or login needed):

  ```sh
  npx wrangler@4.171.1 deploy --dry-run --outdir <bundle-dir>
  sha256sum web/consent/index.html web/oauth-callback/index.html web/tokens.css
  sha256sum <bundle-dir>/*.html <bundle-dir>/*.css
  ```

  Each of the three `web/` digests appears in the bundle exactly once, with no other `.html` or `.css` file. The bindings printed are exactly `env.members` and `env.forget_log`. Any mismatch stops the sitting.

## N4. Cloudflare

1. [ ] **Account** ([section 3](runbook.md#3-account-and-databases-the-operators)): a Workers Free account. Needing a paid plan is a hard stop (MODULE rule 16). Log in interactively and never paste a token:

   ```sh
   npx wrangler@4.171.1 login
   npx wrangler@4.171.1 d1 create kitguide-hub-members
   npx wrangler@4.171.1 d1 create kitguide-hub-forget-log
   ```

2. [ ] **Deploy config:** copy `wrangler.jsonc` to `wrangler.deploy.jsonc` (git-ignored). Add `"account_id": "<account-id>"` at the top level, `"database_id": "<members-db-id>"` on `members` and `"database_id": "<forget-log-db-id>"` on `forget_log`. Never add them to `wrangler.jsonc`.
3. [ ] **Migrations** ([section 4](runbook.md#4-migrations)), `members` first, then `forget_log`:

   ```sh
   npx wrangler@4.171.1 d1 migrations apply members --remote --config wrangler.deploy.jsonc
   npx wrangler@4.171.1 d1 migrations apply forget_log --remote --config wrangler.deploy.jsonc
   npx wrangler@4.171.1 d1 migrations list members --remote --config wrangler.deploy.jsonc
   npx wrangler@4.171.1 d1 migrations list forget_log --remote --config wrangler.deploy.jsonc
   ```

   Both `list` results are empty after a good apply.
4. [ ] **Frozen first deploy** ([section 6](runbook.md#6-first-deploy-frozen), step 1):

   ```sh
   npx wrangler@4.171.1 deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:on
   ```

5. [ ] **Secrets, by name** ([section 5](runbook.md#5-secrets); formats in [docs/secrets.md](secrets.md)). No value ever lands in a file, the terminal or the shell history.
   - [ ] `HUB_DATA_KEY`:

     ```sh
     openssl rand -base64 32 | npx wrangler@4.171.1 secret put HUB_DATA_KEY --config wrangler.deploy.jsonc
     ```

   - [ ] `HUB_LOOKUP_KEY`, with its offline copy, in one bash session: (1) `read -rs HUB_LOOKUP_KEY < <(openssl rand -base64 32)`; (2) save it to the password manager from that variable, without displaying it; (3) `printf '%s\n' "$HUB_LOOKUP_KEY" | npx wrangler@4.171.1 secret put HUB_LOOKUP_KEY --config wrangler.deploy.jsonc`; (4) `unset HUB_LOOKUP_KEY`.
6. [ ] **Smoke checks** (section 6, step 3), against `https://<hub-host>`:
   - `curl -si https://<hub-host>/health` answers 200.
   - `curl -si https://<hub-host>/consent/` and `curl -si https://<hub-host>/tokens.css` answer 200 with the CSP (`default-src 'self'`) and `X-Content-Type-Options: nosniff` headers.
   - `curl -si https://<hub-host>/v1/me` (no signature) answers 401.

## N4. First guild and owner, then guild B ([First guild and owner](runbook.md#first-guild-and-owner-the-operator); [section 15](runbook.md#15-h-11-rehearsal-operator), step 1)

The first guild is H-11 guild A. Guild B is the one extra rehearsal guild.

1. [ ] Read `HUB_LOOKUP_KEY` back hidden from the password-manager copy. It must be the very key the Worker holds. Then set the owner's Discord ID without typing it on a command line:

   ```sh
   read -rs HUB_LOOKUP_KEY
   export HUB_LOOKUP_KEY
   read -rs HUB_BOOTSTRAP_OWNER_DISCORD_ID
   export HUB_BOOTSTRAP_OWNER_DISCORD_ID
   node scripts/bootstrap-guild.mjs --emit-sql <emit-file> --label <label-a>
   node scripts/bootstrap-guild.mjs --emit-sql <emit-file> --label <label-b> --allow-additional-guild
   unset HUB_LOOKUP_KEY
   ```

   Use a new `<emit-file>` outside the repository each time (it is never overwritten). Each run prints `"mode":"emit"`, `"created":false`, `"guilds":null` and the `guildId`: note guild A's and guild B's. Exit `0` is good, `2` means stop and ask, and `64` or `1` is a refusal that writes nothing.
2. [ ] Apply each file by hand, A first, and check the count after each one (`1` after A, `2` after B):

   ```sh
   npx wrangler@4.171.1 d1 execute members --remote --file <emit-file> --config wrangler.deploy.jsonc
   npx wrangler@4.171.1 d1 execute members --remote --command "SELECT count(*) AS guilds FROM guild" --config wrangler.deploy.jsonc
   ```

   A file that fails applies nothing, and re-applying adds nothing. Delete each emit file after use: it holds the owner's keyed login hash. Sheet line 1.

## N5. Discord ([section 13](runbook.md#13-discord-application-setup-the-operator), in order)

1. [ ] Check that `docs/privacy-note.md` and `web/consent/index.html` carry the `/kit` line, and that guild A exists in the deployed hub (above).
2. [ ] **Create the application** in the Discord developer portal.
3. [ ] **OAuth2 redirect:** `https://<hub-host>/v1/oauth/callback`, exactly as `DISCORD_REDIRECT_URI` holds it. The hub asks only for `identify`.
4. [ ] **Worker secrets, by name:** `npx wrangler@4.171.1 secret put <NAME> --config wrangler.deploy.jsonc`, with the value entered at wrangler's prompt. The names are `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_REDIRECT_URI` (`https://<hub-host>/v1/oauth/callback`), `DISCORD_PUBLIC_KEY`, `KIT_HUB_GUILD_ID` (guild A's `guildId`; member B is forgotten later) and `KIT_DISCORD_GUILD_ID` (the one test Discord guild).
5. [ ] **Interactions endpoint:** set `DISCORD_PUBLIC_KEY` and deploy first (section 6; while frozen, a redeploy restates `--var HUB_UPLOAD_FREEZE:on`). Then set the Interactions Endpoint URL to `https://<hub-host>/discord/interactions`.
6. [ ] **Install** to the one test Discord guild with the `applications.commands` scope and no bot permissions.
7. [ ] **Register `/kit`** ([Register `/kit`](runbook.md#register-kit-operator)): run the dry run, then `--send`:

   ```sh
   read -rs DISCORD_APPLICATION_ID
   read -rs DISCORD_BOT_TOKEN
   export DISCORD_APPLICATION_ID DISCORD_BOT_TOKEN
   node scripts/register-kit-command.mjs --discord-guild <guild-id>
   node scripts/register-kit-command.mjs --discord-guild <guild-id> --send
   unset DISCORD_BOT_TOKEN
   ```

   Exit `0` is good, `1` means refused, `2` means Discord or the network refused, and `64` is a usage error. Sheet lines 2 and 3. Leave the `/kit` smoke check for N6.

## N6. Uploads on, then the H-11 rehearsal ([section 15](runbook.md#15-h-11-rehearsal-operator))

1. [ ] **Uploads on**, only when every check above passed (section 6, step 4). Sheet line 5.

   ```sh
   npx wrangler@4.171.1 deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:off
   ```

2. [ ] **Log in, A then B,** in a browser: `https://<hub-host>/v1/login/begin?guild_id=<guild-id>` (a `302` to Discord). Approve as the test account and read the pairing code. A code lives 10 minutes and works once. Sheet line 6.
3. [ ] **Pair (smoke)** ([Rehearsal client](runbook.md#rehearsal-client-operator)): exit `0`. Sheet line 7.

   ```sh
   read -rs HUB_REHEARSAL_GUILD_A
   read -rs HUB_REHEARSAL_GUILD_B
   read -rs HUB_REHEARSAL_PAIRING_CODE_A
   read -rs HUB_REHEARSAL_PAIRING_CODE_B
   export HUB_REHEARSAL_GUILD_A HUB_REHEARSAL_GUILD_B HUB_REHEARSAL_PAIRING_CODE_A HUB_REHEARSAL_PAIRING_CODE_B
   node scripts/rehearsal-client.mjs --base-url https://<hub-host> --phase pair
   unset HUB_REHEARSAL_PAIRING_CODE_A HUB_REHEARSAL_PAIRING_CODE_B
   ```

4. [ ] **Evidence run:** log in to both guilds again and set the two fresh codes the same way. Then run `node scripts/rehearsal-client.mjs --base-url https://<hub-host> --phase forget`. Expect exit `0`, `ok` true and 29 checks, every one `pass` (`share` and `tenancy` give 22 of them). Keep the JSON object in your sheet copy. Sheet lines 8 and 9. Forget is one shot per rehearsal hub (section 15, step 8).
5. [ ] **`/kit` smoke check** (section 13, step 8) in the test Discord guild. A caller who is not enrolled gets the one not-available reply. An enrolled caller who shares gets their own data. Sheet line 4.
6. [ ] **Hub-close and restore-replay drill (manual and unverified):** close the hub ([section 10, step 1](runbook.md#step-1-close-the-hub-before-any-restore); how to close it is itself an H-11 line item, so stop and ask if it is unclear). Take a drill copy of both D1s under `<persist-root>` as [section 10](runbook.md#10-never-restore-forget_log-restoring-the-member-d1) says. With `HUB_LOOKUP_KEY` read back hidden and exported, run:

   ```sh
   node scripts/restore-replay.mjs --persist-root <persist-root> --hub closed --check-only
   ```

   Exit `0` means `canReopen` is true. Exit `3` means keep the hub closed. Exit `5` means stop and ask. `unset HUB_LOOKUP_KEY` afterwards. Record the exit code, `canReopen` and the counts, and reopen only on `canReopen` true. Sheet lines 10 to 12.
7. [ ] **Close the sheet:** mark each line `pass`, `fail` or `not run`, with the UTC date and the hub commit.

## #16b handoff: the Hub origin

- [ ] Once the smoke checks pass, record outside the repository two things for Kitguide Lead to pin in kitguide-app (#16b):
  - the exact deployed origin, in the form `https://<hub-host>`: scheme and lower-case host only, with no path and no trailing `/`. It is the same value you give `--base-url`.
  - the deployed commit: the clean checkout from step 0, the sheet's "Hub commit".
- [ ] Hand both to Kitguide Lead. The origin is not a secret, but it is never written into this repository.

## If something fails

- Stop and ask. Do not improvise.
- Bad Worker code or a bad var: `npx wrangler@4.171.1 rollback <version-id> --config wrangler.deploy.jsonc`, then check `HUB_UPLOAD_FREEZE` ([section 8](runbook.md#8-rollback)). Migrations are forward-only.
- A D1 or Workers limit hit: freeze uploads first (deploy with `--var HUB_UPLOAD_FREEZE:on`), then find the cause ([section 7](runbook.md#7-budget-watch)).
- Never restore `forget_log` (section 10).

## Where the details live

- [docs/runbook.md](runbook.md): every command, step and exit code (sections 2 to 8, 10, 13 and 15).
- [docs/secrets.md](secrets.md): secret names and formats.
- [docs/rehearsal-evidence.md](rehearsal-evidence.md): the blank H-11 sheet. Copy it outside the repository.
- [docs/discord-kit.md](discord-kit.md): the `/kit` replies.
- [docs/budget.md](budget.md): Free limits, throttles and day budgets.
- Battle.net verify (runbook section 16) is optional and not part of this sitting.
