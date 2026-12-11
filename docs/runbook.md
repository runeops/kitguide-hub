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
- Set each with `secret put`. The first time, do it right after step 1 of section 6 (the frozen deploy), before the smoke checks. Generate the two keys with `openssl rand -base64 32` piped straight in, so no value lands in a file, the terminal or the shell history; never echo, paste or commit a value:

  ```sh
  openssl rand -base64 32 | npx wrangler@4.171.1 secret put HUB_DATA_KEY --config wrangler.deploy.jsonc
  openssl rand -base64 32 | npx wrangler@4.171.1 secret put HUB_LOOKUP_KEY --config wrangler.deploy.jsonc
  ```

- The Discord names (`docs/secrets.md`) belong to the Discord application, which is not in this runbook (section 13).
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

Between steps 3 and 4. Only `scripts/bootstrap-guild.mjs` creates a guild and its owner: an operator script, not a route; it never runs wrangler or reaches Cloudflare. MODULE rule 18 holds: until G0 and the three named volunteers, the owner is synthetic or the operator's own test account.

- Inputs come from the environment only, never the command line: `HUB_LOOKUP_KEY` (section 5) and `HUB_BOOTSTRAP_OWNER_DISCORD_ID` (the owner's Discord ID, 17 to 20 digits). Keep the ID out of shell history: `read -rs HUB_BOOTSTRAP_OWNER_DISCORD_ID`, then `export HUB_BOOTSTRAP_OWNER_DISCORD_ID` (or a protected env file that is never committed); never type `export VAR=<id>` at the prompt. An ID-like argument is refused (exit 64).
- Run one mode:

  ```sh
  node scripts/bootstrap-guild.mjs --persist-root <persist-root> [--label <label>] [--allow-additional-guild]
  node scripts/bootstrap-guild.mjs --emit-sql <sql-file> [--label <label>] [--allow-additional-guild]
  ```

  `--persist-root` writes a local persisted D1 copy (a rehearsal). `--emit-sql` writes the same rows as a new 0600 SQL file outside the repository; it reads no D1, so each insert in it is guarded instead: the guild only while its id is free and fewer guilds exist than allowed (1, or 2 with `--allow-additional-guild`), the owner only into that new guild while it has no member and no activity (a forgotten owner never comes back), each audit row once. Re-applying the file, also after a partial failure, completes the rest and never duplicates a row; a refused case is a silent no-op, so check. Apply it, then verify, then delete the file:

  ```sh
  npx wrangler@4.171.1 d1 execute members --remote --config wrangler.deploy.jsonc --file <sql-file>
  npx wrangler@4.171.1 d1 execute members --remote --config wrangler.deploy.jsonc --command "SELECT (SELECT count(*) FROM guild) AS guilds, (SELECT count(*) FROM member WHERE guild_id = '<guildId>' AND member_id = '<ownerMemberId>' AND role = 'owner') AS owner, (SELECT count(*) FROM audit WHERE guild_id = '<guildId>') AS audit_rows"
  ```

  Expect `guilds` 1 (2 for the rehearsal's second), `owner` 1 and `audit_rows` 2; anything else: stop and ask. That live run is unverified (an H-11 line item).
- Output: one JSON object, `mode`, `created`, `guildId` (for the start page and `KIT_HUB_GUILD_ID`; not a secret), `ownerMemberId`, `guildStatus`, `guilds` (null in emit mode). The label (default `first`) only feeds the keyed guild id; it is never printed or stored.
- Exit 0: created, or unchanged (a re-run with the same key, label and ID writes nothing). Exit 2: refused, nothing written, because another guild exists (a second needs `--allow-additional-guild`; never more than 2) or the label's guild has another owner (or a forgotten one), or a concurrent run took the place: stop and ask. Exit 64: usage. Exit 1: any other refusal (key, ID, persist root, unmigrated, existing file).
- The owner row is role owner, status active, with the keyed login hash only: no raw Discord ID (rule 5; the encrypted ID waits for the owner's own opt-in). The owner then signs in through the normal login (`POST /v1/login/start` for the guild id, then the callback) and pairs a device in the App (`POST /v1/devices/pair`).

4. Only when every check passes, redeploy with uploads on:

   ```sh
   npx wrangler@4.171.1 deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:off
   ```

Every later deploy restates the var (`--var HUB_UPLOAD_FREEZE:off`, or `:on` to stay frozen). Wrangler deletes vars the deploy does not give (unless `--keep-vars`), so a deploy that omits it leaves the var unset and uploads frozen (fail closed, MODULE rule 19). Secrets are never deleted by a deploy.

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

## 13. What is not here

- The live rehearsal (H-11; the operator runs it).
- The Discord application and its secrets.
- The board and DMs (H-13).
- Anything that needs a paid plan.
