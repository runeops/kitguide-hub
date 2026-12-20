# Deploy runbook (operator only)

H-10 (G1-SLICES "H-10"; Kitguide Lead rulings 2026-12-08 Q2 a, Q3 a, Q4 a). A document, not a script. Every command here is run by hand by the operator. Wrangler is not a dependency of this repo: every wrangler command is `npx wrangler@4.171.1` (the pinned version). Placeholders are in angle brackets; never write a real value into this file, a commit, a chat or a log.

## 1. Who runs what

- The operator runs every command in this file, on their own machine, logged in to their own Cloudflare account.
- CI, bots, the pipeline and this lane never deploy, never migrate, and never touch a database, an account or a secret (MODULE rule 14). Nothing here is run by the pipeline.

## 2. Before any deploy

1. In a clean checkout of the commit to deploy:

   ```sh
   npm ci --ignore-scripts
   npm run typecheck && npm run lint && npm test && npm run secret-scan && npm run check-bindings
   npm run check-kitguide-pin && npm run check-tokens && npm run check-schema && npm run check-digests
   npm run check-forget-manifest && npm run check-bundle-deps
   ```

   Every check must be green.
2. Dry-run bundle comparison (needs no account or login):

   ```sh
   npx wrangler@4.171.1 deploy --dry-run --outdir <bundle-dir>
   sha256sum web/consent/index.html web/oauth-callback/index.html web/tokens.css
   sha256sum <bundle-dir>/*.html <bundle-dir>/*.css
   ```

   - Each of the three `web/` digests appears in the bundle exactly once, and the bundle holds no other `.html` or `.css` file.
   - The bindings the dry run prints are exactly `env.members` and `env.forget_log`, and nothing else.
   - `wrangler.jsonc` still has no account id or database id (`npm run check-bindings` above).

   Any mismatch stops the deploy.

## 3. Account and databases (the operator's)

- A Workers Free account. No payment method is needed; needing a paid plan is a hard stop (MODULE rule 16).
- Log in interactively; never paste, store or commit a token:

  ```sh
  npx wrangler@4.171.1 login
  ```

- Create the two databases once:

  ```sh
  npx wrangler@4.171.1 d1 create kitguide-hub-members
  npx wrangler@4.171.1 d1 create kitguide-hub-forget-log
  ```

- The untracked deploy config: copy `wrangler.jsonc` to `wrangler.deploy.jsonc` (git-ignored) and add the ids there only, never in `wrangler.jsonc`: `"account_id": "<account-id>"` at the top level, `"database_id": "<members-db-id>"` on the `members` entry and `"database_id": "<forget-log-db-id>"` on the `forget_log` entry. Every command below that needs the real databases takes `--config wrangler.deploy.jsonc`. Copy it again after any change to `wrangler.jsonc`.

## 4. Migrations

```sh
npx wrangler@4.171.1 d1 migrations apply members --remote --config wrangler.deploy.jsonc
npx wrangler@4.171.1 d1 migrations apply forget_log --remote --config wrangler.deploy.jsonc
npx wrangler@4.171.1 d1 migrations list members --remote --config wrangler.deploy.jsonc
npx wrangler@4.171.1 d1 migrations list forget_log --remote --config wrangler.deploy.jsonc
```

- Apply `members` first, then `forget_log`. The `migrations_dir` lines in `wrangler.jsonc` point wrangler at `migrations/members` and `migrations/forget-log`.
- Expect the files applied in name order, each recorded once. `d1 migrations list` lists the files not yet applied: empty after a good apply.
- Forward-only: never edit an applied file. The ADD COLUMN statements of 0005, 0007 and 0010 cannot be re-run. A fix is a new numbered migration.

## 5. Secrets

- Names and formats: `docs/secrets.md`. Names only here; no value is ever written down.
- Set each with `secret put`. The first time, do it right after step 1 of section 6 (the frozen deploy), before the smoke checks. Generate `HUB_DATA_KEY` with `openssl rand -base64 32` piped straight in, so no value lands in a file, the terminal or the shell history; never echo, paste or commit a value:

  ```sh
  openssl rand -base64 32 | npx wrangler@4.171.1 secret put HUB_DATA_KEY --config wrangler.deploy.jsonc
  ```

- `HUB_LOOKUP_KEY` is needed again later, outside the Worker: restore-replay (section 10) and the first-guild bootstrap (section 6) read it from the environment. So it keeps an offline copy in the operator's password manager, with the same custody as the kill-switch key. In one bash session on the operator's own machine, by hand:
  1. Generate it into a protected shell variable, without printing it: `read -rs HUB_LOOKUP_KEY < <(openssl rand -base64 32)`.
  2. Save it offline to the operator's password manager, taken from that variable without displaying it.
  3. Put it to Cloudflare through stdin: `printf '%s\n' "$HUB_LOOKUP_KEY" | npx wrangler@4.171.1 secret put HUB_LOOKUP_KEY --config wrangler.deploy.jsonc`.
  4. Clear the variable: `unset HUB_LOOKUP_KEY`.

  It is never written to a file, never echoed or displayed, and never typed as a literal at the prompt, so it never reaches the shell history. To use it later, read the password-manager copy back hidden (`read -rs HUB_LOOKUP_KEY`, then `export HUB_LOOKUP_KEY`), and `unset HUB_LOOKUP_KEY` after use.

- The Discord names (`docs/secrets.md`) belong to the Discord application; its setup is section 13.
- `HUB_DATA_KEY` rotation has no re-encrypt step yet, so do not rotate it; treat `HUB_LOOKUP_KEY` as stable too (`docs/secrets.md`).
- The kill-switch signing key is a second offline key held by the operator and is NOT the updater key (D-018). The Worker never holds it (`docs/killswitch-config.md`); it is never a Worker secret.

## 6. First deploy, frozen

1. Deploy with uploads frozen:

   ```sh
   npx wrangler@4.171.1 deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:on
   ```

2. Put the secrets (section 5).
3. Smoke checks, against `https://<hub-host>`:
   - `curl -si https://<hub-host>/health` answers 200.
   - `curl -si https://<hub-host>/consent/` and `curl -si https://<hub-host>/tokens.css` answer 200 with the CSP (`default-src 'self'`) and `X-Content-Type-Options: nosniff` headers.
   - `curl -si https://<hub-host>/v1/me` (no signature) answers 401.
   - No real member and no real data before G0 (MODULE rule 18); synthetic only.

### First guild and owner (the operator)

`scripts/bootstrap-guild.mjs` creates the first guild and its owner in a local members D1 that miniflare persists under `<persist-root>`, already migrated. It is not a route, applies no migration and never creates one: a root without the members D1 is refused and left as it was. It writes only that local D1, in one batch: the guild (active), the owner (role owner, status active, the keyed login hash only, no raw Discord ID) and two audit rows. At most 2 guilds: a second, for the H-11 rehearsal, only with `--allow-additional-guild`.

`HUB_LOOKUP_KEY` must be set in the environment. Set the owner's Discord ID without it reaching the shell history (never type the ID on a command line), then run:

```sh
read -rs HUB_BOOTSTRAP_OWNER_DISCORD_ID
export HUB_BOOTSTRAP_OWNER_DISCORD_ID
node scripts/bootstrap-guild.mjs --persist-root <persist-root> [--label <label>] [--allow-additional-guild]
```

It prints one JSON object: `mode`, `created`, `guildId` (the hub guild id), `ownerMemberId`, `guildStatus`, `guilds`; never the label, a key, a hash or the Discord ID. Exit codes: `0` created or unchanged (a re-run writes nothing); `2` refused because of existing guilds, another owner, or a forgotten owner for this label (stop and ask); `64` usage (including a Discord ID given as an argument); `1` any other refusal (key or ID missing or malformed, no members D1, not migrated, the write failed). A refusal writes nothing.

For the **deployed** members D1, give `--emit-sql <emit-file>` instead of `--persist-root` (exactly one of the two; the other flags and the environment are the same). It opens no D1: it writes five plain statements, one per line, to a new file of mode `0600` outside the repository, never overwritten: the cap assertion (one guild, or two with `--allow-additional-guild`), then the guild, the owner and the two audit rows the persisted batch writes. It prints `"mode":"emit"`, `"created":false` and `"guilds":null`, and no path. If a step after the file is created fails, it removes the file (exit `1`); only when that removal fails too does the error name the leftover file, which the operator then deletes. The file holds no key, no Discord ID and no label, but it does hold the owner's keyed login hash: keep it out of the repository, chat and logs, and delete it after use. `HUB_LOOKUP_KEY` must be the very key the Worker holds, read back from the offline copy as section 5 describes, or the owner can never log in.

Only the operator applies it, by hand (the tests, CI, bots and the pipeline never do), then checks the count, which must equal the guilds meant to exist (`1`, or `2` after a rehearsal guild):

```sh
npx wrangler@4.171.1 d1 execute members --remote --file <emit-file> --config wrangler.deploy.jsonc
npx wrangler@4.171.1 d1 execute members --remote --command "SELECT count(*) AS guilds FROM guild" --config wrangler.deploy.jsonc
```

A file that fails applies nothing: D1 takes `d1 execute --remote --file` all-or-nothing (the operator's probe on 2026-12-11 with wrangler 4.173.1: a two-statement file whose second insert failed on a primary key left no rows). That is D1's property, not the script's, which writes no transaction and no guard. The cap assertion fails the file when the deployed D1 already holds that many guilds, and a repeated guild fails on its primary key, so re-applying adds nothing. The file's own statements were not part of that probe: the first live apply is unverified until the H-11 rehearsal, which lists it.

The owner then signs in through the normal login (login start for `guildId`, then the callback), gets a pairing code and uses it to pair a device in the App. Synthetic IDs or the operator's own test account only until G0 and the three volunteers (MODULE rule 18).

4. Only when every check passes, redeploy with uploads on:

   ```sh
   npx wrangler@4.171.1 deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:off
   ```

Every later deploy restates the var (`--var HUB_UPLOAD_FREEZE:off`, or `:on` to stay frozen). Wrangler deletes vars the deploy does not give (unless `--keep-vars`), so a deploy that omits it leaves the var unset and uploads frozen (fail closed, MODULE rule 19). Secrets are never deleted by a deploy.

### Register `/kit` (operator)

`scripts/register-kit-command.mjs` registers `discord/kit/command.json` with Discord for one guild. Only the operator runs it; CI and the tests never call Discord, and it is not a route. Run it only after the Discord application, the Worker's secrets and the interactions endpoint are set up (the application setup checklist, a later section). It refuses unless `docs/privacy-note.md` and `web/consent/index.html` both name `/kit` (the 2026-12-06 gate) and `command.json` keeps its pinned shape.

Set `DISCORD_APPLICATION_ID` (the same value as `DISCORD_CLIENT_ID`) and `DISCORD_BOT_TOKEN` (the bot token; not a Worker secret) so they stay out of the shell history; never paste them anywhere or give them as arguments. A dry run first, then `--send`:

```sh
read -rs DISCORD_APPLICATION_ID
read -rs DISCORD_BOT_TOKEN
export DISCORD_APPLICATION_ID DISCORD_BOT_TOKEN
node scripts/register-kit-command.mjs --discord-guild <guild-id>
node scripts/register-kit-command.mjs --discord-guild <guild-id> --send
unset DISCORD_BOT_TOKEN
```

The dry run (the default) checks everything, makes no network call and prints the method, host, scope, command name and the sha256 of the request body. `--send` makes one request, Discord's bulk overwrite (`PUT`) for that guild: it replaces this application's commands there with the file's list, and only `/kit` exists, so a re-run changes nothing. It prints only the status and `kit`, never an id, the token or Discord's reply. Exit codes: `0` dry run printed or registered; `1` refused (environment, gate, command file); `2` Discord or the network refused (the status, or `network`); `64` usage (including any token-like argument or a host flag). It has never been run against live Discord: unverified, an H-11 line item. Synthetic or the operator's own test account only until G0 and the three volunteers (MODULE rule 18).

### Rehearsal client (operator)

`scripts/rehearsal-client.mjs` pairs one synthetic member in each of two rehearsal guilds and confirms both. Only the operator runs it, against a rehearsal hub; the tests and CI never do, and it is not a route. Each guild gets a fresh device key held in memory only, so nothing is written to any file. Both guilds are paired first, then `GET /v1/devices/me` confirms each device. It never retries. Only a pair the hub accepted spends its code, and the key ends with the run, so after a stop read a new code for each guild it reports paired or whose pair ended in `network`, then run again.

`HUB_REHEARSAL_GUILD_A` and `HUB_REHEARSAL_GUILD_B` are the hub guild ids from the bootstrap output. `HUB_REHEARSAL_PAIRING_CODE_A` and `HUB_REHEARSAL_PAIRING_CODE_B` are the codes the callback page shows. A code lives 10 minutes, so set all four and run at once. Never type a code on a command line:

```sh
read -rs HUB_REHEARSAL_GUILD_A
read -rs HUB_REHEARSAL_GUILD_B
read -rs HUB_REHEARSAL_PAIRING_CODE_A
read -rs HUB_REHEARSAL_PAIRING_CODE_B
export HUB_REHEARSAL_GUILD_A HUB_REHEARSAL_GUILD_B HUB_REHEARSAL_PAIRING_CODE_A HUB_REHEARSAL_PAIRING_CODE_B
node scripts/rehearsal-client.mjs --base-url https://<hub-host> --phase pair
unset HUB_REHEARSAL_PAIRING_CODE_A HUB_REHEARSAL_PAIRING_CODE_B
```

`--base-url` is exactly `https://<hub-host>` or `https://<hub-host>:<port>`: a lower-case DNS name, no trailing `/`, path, query or user; anything else is exit `64`. It prints one JSON object. For each guild it gives the guild id, device id, member id, `created`, `active` and the member status. On a refusal it gives the step, the HTTP status and the hub's error code. It never prints a code, a key or a reply. Exit codes: `0` both paired and confirmed; `1` the hub refused or answered an unexpected shape; `2` network; `64` usage or environment (including a code or id given as an argument). It is unverified until the H-11 rehearsal. Synthetic members only (MODULE rule 18).

`--phase share` runs the whole pair step first, so every run spends both codes: read two fresh codes each time and never reuse a spent one. Then, for guild A and then guild B, it grants `addons.inventory`, uploads the committed synthetic share fixture with its two stamps reset to the run's clock, and reads the member's own data and the guild matrix. Both members must be active: an owner who has logged in, not an invite-enrolled member awaiting approval (the hub answers `member_pending`). The rehearsal hub's uploads must be unfrozen (the uploads-on redeploy earlier in this section); a frozen hub answers `upload_frozen`. The hub takes one upload per member per 15 minutes, so a second run by the same members inside that slot is refused `upload_throttled`; it is never retried. Each guild's row adds `granted`, `stored` or `kept_newer`, `ok` and `self_listed`. It is unverified until the H-11 rehearsal. `--phase tenancy` runs the whole share step first (so again two fresh codes, two active members and unfrozen uploads), then for each guild checks that its device naming the other guild is refused `auth_invalid` for the member's own data and the matrix, that a signed re-grant is accepted once and the same bytes sent again are refused `auth_replayed`, and that the guild's matrix lists only its own member. `--phase forget` runs the whole tenancy step, then member B leaves and forgets themselves: the receipt must name no id of B, every B route is then refused `auth_invalid` (the hub confirms nothing), and A's data and matrix are unchanged. It is destructive for member B and for rehearsal guilds only; a rerun needs member B to exist again and fresh codes. For these two phases the JSON object adds `at` (the run's time, UTC) and `checks` (each completed step with its guild and `pass`, a refused step last as `fail`): the H-11 evidence, ids and status words only. The hub-close and restore-replay check (`scripts/restore-replay.mjs` on a drill copy) stays a manual H-11 step. Both phases are unverified until the H-11 rehearsal.

## 7. Budget watch

- Free limits: 5,000,000 rows read and 100,000 rows written per day (D1), 100,000 requests per day (Workers); they reset at 00:00 UTC. Sources, assumptions and results: `docs/budget.md`.
- Watch Metrics > Row Metrics for each database in the Cloudflare dashboard.
- A limit hit looks like D1 errors: requests that touch D1 fail closed until 00:00 UTC; no data is served stale.
- What to do: freeze uploads first (deploy with `--var HUB_UPLOAD_FREEZE:on`), then find the cause. The throttles and day budgets are in `docs/budget.md`.
- Not bounded in code, stated plainly: the signed writes with no throttle (consent grant and revoke, officer invite and approve, member removal, self-forget) and requests per day (anyone who finds the hostname can spend the 100,000 Workers requests).

## 8. Rollback

| Mistake | What applies |
|---|---|
| Bad Worker code or a bad var | Roll back the Worker: `npx wrangler@4.171.1 rollback <version-id> --config wrangler.deploy.jsonc` (the version id is optional; without it, the previous version). It brings back that version's code and vars, so check `HUB_UPLOAD_FREEZE` afterwards. It touches no database. |
| Bad schema (a migration) | Forward-only: fix forward with a new numbered migration. Never edit or drop an applied one. A Worker rollback does not undo a migration. |
| Bad data in the member D1 | Time Travel, member D1 only, after closing the hub (section 10). Never `forget_log`. |

## 9. Time Travel disclosure

- D1 keeps a 7-day Time Travel window on the Free plan: for 7 days, a database can be restored to an earlier point in time.
- A restore brings back everything forgotten since the restore point. Kitguide cannot erase backups; it can only replay the forgets (`docs/privacy-note.md`, "Backups").
- Time Travel is for the member D1 only, and only in the order of section 10: close the hub first, then restore.

## 10. Never restore forget_log; restoring the member D1

NEVER restore `forget_log`. It is append-only and is the record that lets forgets be applied again (`docs/restore-policy.md`).

Restore-replay's operator entry point is `node scripts/restore-replay.mjs --persist-root <persist-root> --hub closed|reachable [--check-only] [--now <epoch-ms>]`: `restoreReplay`, or with `--check-only` the reopen check `reopenCheck` alone, which writes nothing (both in `src/forget/replay.ts`, unchanged). It runs on local D1s that miniflare persists under `<persist-root>`, a drill or rehearsal copy of both D1s; copy `forget_log` into it only after step 1 (the hub closed), so the copy holds every forget. It is no route: nothing reaches it over HTTP, and the cron is unchanged. `--hub closed` (no request reaches the Worker) gives zero grace; `--hub reachable` keeps the 15-minute grace. It needs only the deployment's own `HUB_LOOKUP_KEY` in its environment (`HUB_DATA_KEY` is not used) and never prints it; `--now` may not be in the future. Running it against the live D1s is unverified, an H-11 line item: until H-11 verifies it, stop and ask before starting a live restore.

Before replaying, in both modes, its guild-hash check refuses unless every guild hash in `forget_log` is the keyed hash of a guild present in the member D1 under that key. It prints one JSON object: counts, the `forget_log` event count and newest event time (compare them with the live `forget_log`) and `canReopen`; never an id, hash or key. Exit codes: 0 `canReopen` true; 3 `canReopen` false (keep the hub closed); 5 the guild-hash check refused (the lookup key is wrong or another deployment's; known false refusal: the restore point is from before a logged guild existed): stop and ask; 64 a usage error; 1 refused (no persist root, an unmigrated database, a missing or malformed key, or an error). The signed offline export still has no operator entry point (section 11).

A member-D1 restore runs in this order, and never in another:

### Step 1: close the hub, before any restore

No restore may start while requests can reach the Worker: a restore brings forgotten rows back, and an open hub would serve them. Closed means no request reaches the Worker, and requests in flight have finished (drained). A guild status of `closed` is not enough (`docs/restore-policy.md` step 3), and `HUB_UPLOAD_FREEZE` freezes uploads only. The mechanism for closing the hub is unverified here, unverified until the H-11 rehearsal: it is a line item of that rehearsal.

### Step 2: restore the member D1

Only once step 1 holds. Find a restore point, then restore, member D1 only:

```sh
npx wrangler@4.171.1 d1 time-travel info members --timestamp <rfc3339-time> --config wrangler.deploy.jsonc
npx wrangler@4.171.1 d1 time-travel restore members --timestamp <rfc3339-time> --config wrangler.deploy.jsonc
```

(`--bookmark <bookmark>` instead of `--timestamp` restores to a bookmark the info command printed.)

### Steps 3 to 5: replay forgets, run the verifier, reopen

3. **Replay forgets** from `forget_log`, with the hub still closed: restore-replay (`restoreReplay` in `src/forget/replay.ts`, with the hub stated closed): `node scripts/restore-replay.mjs --persist-root <persist-root> --hub closed`, on a local copy (against the live D1s unverified, H-11).
4. **Run the verifier**: restore-replay verifies each forget it applies, then runs the reopen check (`reopenCheck`).
5. **Reopen only when `canReopen` is true**: every forget applied and verified. Otherwise keep the hub closed and run restore-replay again.

## 11. If forget_log itself is damaged

Replay from the operator's signed offline export instead (rulings of 2026-12-02). No export or import tooling exists yet: there is no operator entry point for the signed export. Stop and ask; do not improvise. Never delete, edit or restore `forget_log`.

## 12. Kill switches and the keys

- `HUB_UPLOAD_FREEZE` (MODULE rule 19): the operator's hub-wide upload freeze, set at deploy, exactly `on` or `off`; anything else freezes.
- The per-guild freeze: an officer or owner calls `POST /v1/admin/freeze` or `POST /v1/admin/unfreeze` (signed, from the App) for their own guild; it is separate from `HUB_UPLOAD_FREEZE` and the signed config, and lifts neither.
- The signed config (`docs/killswitch-config.md`): signed offline by the operator with the kill-switch key and deployed by the operator; the Worker accepts no config over HTTP.
- The kill-switch key is not the updater key. Never sign with one in place of the other.

## 13. Discord application setup (the operator)

The operator sets up the Discord application by hand, in the Discord developer portal, on their own machine. This lane, CI, bots and the pipeline never create or change the Discord application and never call Discord (MODULE rule 14). Names only: no value, id or token is ever written into this file, a commit, a chat or a log. Every step here is unverified until the H-11 rehearsal: a line item of it. Synthetic accounts or the operator's own test account only, until G0 and the three volunteers (MODULE rule 18).

Do these in order:

1. **Before you start:** the hub is deployed (section 6), and `docs/privacy-note.md` and `web/consent/index.html` both carry the `/kit` line (the 2026-12-06 gate). `scripts/bootstrap-guild.mjs` (section 6) prints the `guildId`: the guild exists in the deployed hub only after the operator applies the file `--emit-sql` wrote (section 6); the local `--persist-root` path never creates it there.
2. **Create the application** in the Discord developer portal. Only the operator does this.
3. **OAuth2:** register the redirect `https://<hub-host>/v1/oauth/callback`, exactly as `DISCORD_REDIRECT_URI` holds it. The hub asks only for `identify`; `role_connections.write` is only for linked roles, which are not part of this setup.
4. **Worker secrets, by name** (`docs/secrets.md`). Put each with `npx wrangler@4.171.1 secret put <NAME> --config wrangler.deploy.jsonc`; the value is entered at wrangler's prompt, never on a command line:
   - `DISCORD_CLIENT_ID`: the application's id.
   - `DISCORD_CLIENT_SECRET`: the application's OAuth2 client secret.
   - `DISCORD_REDIRECT_URI`: `https://<hub-host>/v1/oauth/callback`.
   - `DISCORD_PUBLIC_KEY`: the application's public key.
   - `KIT_HUB_GUILD_ID`: the hub guild id, the `guildId` from step 1 (it exists in the deployed hub once step 1 is done).
   - `KIT_DISCORD_GUILD_ID`: the id of the one test Discord guild.
5. **Interactions endpoint:** set `DISCORD_PUBLIC_KEY` and deploy first (section 6), because Discord pings the endpoint and the hub can answer only with the public key set. Then set the Interactions Endpoint URL to `https://<hub-host>/discord/interactions`.
6. **Install to one test Discord guild:** add the application to that one guild with the `applications.commands` scope and no bot permissions.
7. **Register `/kit`:** the dry run, then `--send`, as in "Register `/kit` (operator)" (section 6). Only the operator runs `--send`, by hand; CI, the tests, bots and the pipeline never run it.
8. **`/kit` smoke check,** in that test guild: a caller who is not enrolled gets the one not-available reply. The enrolled check needs the applied file from step 1: an enrolled caller who shares gets the reply with their own data (`docs/discord-kit.md`).

## 14. What is not here

- The live rehearsal itself (H-11; the operator runs it, by section 15).
- The board and DMs (H-13).
- Anything that needs a paid plan.

## 15. H-11 rehearsal (operator)

The operator runs the H-11 rehearsal by hand, against a rehearsal hub, with synthetic data and the operator's own test Discord account only (MODULE rule 18). This lane, CI, bots and the pipeline never run it, and every step here is unverified until the operator has done it and filled the sheet. Fill in a copy of `docs/rehearsal-evidence.md` kept outside the repository as you go; never write an id, code, key or output into the repository. Before you start: the hub deployed frozen (section 6) and the secrets (section 5). Two hub guilds, A and B, are used.

1. **Create the two guilds.** Run `scripts/bootstrap-guild.mjs` with `--emit-sql` (the deployed-hub path of section 6) for guild A with its own `--label`, then for guild B with another `--label` and `--allow-additional-guild`. Apply each file by hand and check the guild count is `2`, both as section 6 says. Note both `guildId` values. The plan is that the one test Discord account owns both guilds; that is unverified until H-11.
2. **Discord application and `/kit`.** Do section 13 up to its step 7, using the guild ids noted in step 1; the hub guild id for `/kit` is guild A's, because member B is forgotten in the evidence run (step 6). Do not run section 13's `/kit` smoke check yet: it needs share data.
3. **Uploads on.** Redeploy with uploads on (section 6, step 4): `share`, and so `tenancy` and `forget`, need an unfrozen hub.
4. **Log in to each guild in a browser,** A then B: open `https://<hub-host>/v1/login/begin?guild_id=<guild-id>` (the browser entry, which answers `302` to Discord; not an API call), approve as the test account and read the pairing code the callback page shows. A code lives 10 minutes and works once, so read both and go straight to the next step.
5. **Pair (smoke).** `node scripts/rehearsal-client.mjs --base-url https://<hub-host> --phase pair`, with the guild ids and codes set as "Rehearsal client (operator)" (section 6) says: exit `0`. Each run spends both codes, so log in to both guilds again for fresh codes before every later run.
6. **The evidence run.** With fresh codes, `--phase forget`: it runs `share` and `tenancy` first (22 checks), then member B leaves and forgets themselves. Evidence is exit `0`, `ok` true and 29 checks, every one `pass`. Keep the JSON object it prints in your copy of the sheet. If you ran `tenancy` on its own first, its uploads hold the 15-minute upload slot: wait 15 minutes and log in again before `forget`. The client's `forget` is evidence only for what a client can see.
7. **`/kit` smoke check.** Now that share data exists, run section 13's `/kit` smoke check (its step 8) in the test Discord guild.
8. **Forget is one shot per rehearsal hub.** Member B, the owner of guild B, is now forgotten: `scripts/bootstrap-guild.mjs` refuses that label (exit `2`) and a third guild (at most two), and the client needs one sharer in each guild. Repeating `forget` needs a fresh rehearsal hub. `pair`, `share` and `tenancy` can be repeated with fresh codes, minding the 15-minute slot.
9. **Hub-close and restore-replay: manual and unverified.** The client cannot check this step. Close the hub (section 10, step 1; how is itself an H-11 line item), take a drill copy of both D1s under `<persist-root>` as section 10 says, then run `node scripts/restore-replay.mjs --persist-root <persist-root> --hub closed --check-only`. exit `0`: `canReopen` true; exit `3`: keep the hub closed; exit `5`: stop and ask. Write the exit code, `canReopen` and the counts in the sheet, and reopen only on `canReopen` true (section 10).
10. **Close the sheet.** Mark each line `pass`, `fail` or `not run`, with the date. Nothing in this section is verified until the operator has filled that sheet.

## 16. Battle.net client (the operator)

The operator sets up the Battle.net client for the optional "Verify with Battle.net" (KG D-034) by hand, in Blizzard's developer portal, on their own machine. This lane, CI, bots and the pipeline never create or change the client and never call Battle.net (MODULE rule 14). Names only: no value, id or secret is ever written into this file, a commit, a chat or a log. Every step is unverified until the live check (step 7). Synthetic accounts or the operator's own account only, until G0 and the three volunteers (MODULE rule 18).

1. **Prerequisites:** the hub is deployed on its real origin (section 6), so the redirect URI is known. The Battle.net account that will own the client has an authenticator (Blizzard requires one for any API use) and has accepted the Developer API Terms.
2. **Client name:** users see it and it must be globally unique. KITGUIDE §1 forbids WoW, Warcraft or Forever in a product name or domain, so use the Kitguide name.
3. **Create New Client** in the developer portal: Redirect URI exactly `https://<hub-host>/v1/verify/bnet/callback`; Service URL the hub's consent page, `https://<hub-host>/consent/` (the privacy policy Blizzard requires); intended use in one sentence ("lets a guild member prove which World of Warcraft characters are theirs; the hub keeps only the character name, a verified flag and its date until the member unticks it, unlinks or asks to be forgotten"). Use a new client, never the data repo's client-credentials client.
4. **The three secrets** (`docs/secrets.md`): generate the client secret in the portal, then put each with `npx wrangler@4.171.1 secret put <NAME> --config wrangler.deploy.jsonc`; the value is entered at wrangler's prompt, never on a command line, never in chat:
   - `BNET_CLIENT_ID`: the client id the portal shows.
   - `BNET_CLIENT_SECRET`: the client secret.
   - `BNET_REDIRECT_URI`: `https://<hub-host>/v1/verify/bnet/callback`.

   Rotation: generate a new secret in the portal with an expiry for the old one, put it with `npx wrangler@4.171.1 secret put BNET_CLIENT_SECRET --config wrangler.deploy.jsonc`, confirm one verification succeeds, then let the old one lapse.
5. **Go-live:** the KITGUIDE amendment is merged and the Lead's rulings are approved; the deployed consent page (`web/consent/index.html`, the same facts as `docs/privacy-note.md`) carries the Battle.net verify disclosures before any volunteer verifies.
6. **Switch off:** `npx wrangler@4.171.1 secret delete BNET_CLIENT_SECRET --config wrangler.deploy.jsonc` (any one of the three names works). Every Battle.net route (start, begin, callback) then answers `503 hub_not_configured` before any read or write, and nothing else changes: claim, unlink, the member's own read, the officer queue and decide keep working. To stop all use at Blizzard, delete the client in the portal.
7. **Live check** (first use, the operator's own account only, counts only): run one verification and record only the HTTP status classes, whether the account list's wrapper matches the adapter, and the number of characters matched. Never paste a token, a code, a response body or a character name into chat, a log or this repository.
8. **Calendar:** none. The badge does not expire, so there is no re-verify cadence. The operator reads Blizzard's terms page only when notified; a change to the 30-day rule, or to whether derived facts count as Data, is a re-plan for the operator.
