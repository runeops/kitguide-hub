# Kitguide Hub

Part of [Kitguide](https://github.com/runeops/kitguide)

## Intent

This is Kitguide's guild hub. The addon manager stays first; the hub grows out of the guild core addon set and recipes. It is a preview, starting with one small guild.

What it is meant to do (planned, not shipped):

- Run on Cloudflare Workers + D1. The Discord bot lives in this repo under `discord/`, not in a separate repo.
- Bring Discord in from the start (D-025): a `/kit` command only the caller can see, a live guild board, linked roles, and opt-in DMs. HTTP interactions only, no Gateway. No DMs or other contact until the member opts in to that kind, each kind separately, with a one-step stop.
- Share by push only: opt-in, previewed and revocable. The hub never pulls other players' data.
- Let a member "forget me". That deletes their stored Discord IDs (encrypted at rest), with a disclosed 7-day recovery window. Kitguide cannot recall copies already posted to Discord, and says so.
- Keep versioned core-recipe and pin history where useful; member rows stay latest-only (D-024).
- Fill in offline guildmates' addon versions from their last consented App sync, each shown with its sync age (D-027). The hub does not receive live in-game version messages.
- Never automate gameplay. Nothing arriving from the hub installs or changes addons without the player's click.

## Branches

The trunks are `main` and `build/integration`. Slices land fast-forward on `build/integration`; merges to `main` need the owner. Never force-push.

## Status

On `build/integration`; `main` still holds only the initial commit. Nothing is deployed, and CI never deploys. Synthetic data only: no real members before G0.

Scaffold (H-01): the Worker serves `GET /health` and a fail-closed Discord interactions stub.

Formats (H-02): the `guildhub-share` v1 contract lives in `formats/guildhub/v1/`. It holds the field catalog (only `addons.inventory`), a schema generated from it, synthetic fixtures and digests. The App lane vendors it reader-first; see that folder's README. The pure validator in `src/validate/` refuses unknown fields and kinds, the exchange family, free text and canaries, each with a stable reason code. `POST /v1/upload` runs it (H-05b2). The signed narrowing config (`guildhub-config` v1, H-08a) is published as its own tree, `formats/guildhub-config/v1/` (H-08-docs): a README, hand-written closed schemas, unsigned synthetic fixtures and digests, with no key of any kind; the contract is [docs/killswitch-config.md](docs/killswitch-config.md).

D1 (H-03): the member and `forget_log` D1 schemas as numbered, forward-only migrations, the guild-scoped tenant layer (`src/db/tenant.ts`, the only member-D1 query path), the forget manifest, and an insert-only forget log.

Enroll (H-04): Discord `identify` OAuth start and callback, officer invite and approve routes, per-device Ed25519 keys with signed requests, device pairing (one active device per member) and `GET /v1/devices/me`. Discord IDs are encrypted at rest. The App-lane contract is [docs/device-auth.md](docs/device-auth.md). `GET /v1/enroll/begin` and `GET /v1/login/begin` are the browser's way into the two starts: a `302` to Discord with the start's cookie, no page.

Upload (H-05a, H-05b1, H-05b2): exact catalog stamps (`src/validate/stamp.ts`) and member migration 0007's one atomic upload batch (consent, newest wins, the 15-minute slot shared with the heartbeat, a per-device timestamp mark). `POST /v1/upload` (H-05b2) mounts `commitUpload`: signed, 262,144-byte cap, the H-02 validator and stamp bounds, a pinned check order with replays first, `429` with `Retry-After`, and refused uploads in a frozen guild audited at most once per device per 15 minutes. Consent grant and heartbeat (H-05c): `POST /v1/consent/grant` is a member's signed self-grant of one catalog consent group at the current catalog and section versions, audited as `consent_grant`; grant then upload works end to end. `POST /v1/heartbeat` mounts `commitHeartbeat`: it shares the member's 15-minute slot with uploads, refreshes only live, covered sections, and in a used slot is a `200` no-op that writes nothing (never `429`). The App's producer stays off until H-07b (leave-and-forget) lands; revoke alone (H-07a) is not enough. *(H-07b adds it, below.)*

Read (H-06a): every signed route refuses any `?` in its URL, a bare trailing one included, through one shared check before anything is read. `GET /v1/me` (my sharing) is a signed read of the member's own live, covered sections (catalog fields only, each with source, observed_at, confidence, age and a fresh / aging / stale band) and active consent grants; it writes nothing, is uncached, and is pinned by a cross-tenant isolation harness (two guilds, every identity). It also lists the member's contact opt-ins and whether a Discord ID is linked (a boolean only; H-06b).

Guild addon matrix (H-06b): `GET /v1/guild/addons` is a signed read of the live, covered addon sections of the active members of the signer's guild who share them, cut to what the viewer's role may see (catalog audience `guild` for everyone, `officers` for officers and owners, `hub` and `self` for nobody in the matrix). Members who share nothing are not listed at all. It writes nothing, is uncached, and runs under the same cross-tenant harness. There is no pagination: a guild large enough to hit the 1,000-row cap gets `500 matrix_too_large` rather than a truncated list.

Consent revoke (H-07a): `POST /v1/consent/revoke` is a member's signed turn-off of one of their own consent groups (the grant's body and checks). In one batch it marks the consent revoked, deletes that group's sections (member migration 0002's trigger) and audits `consent_revoke`. Around that batch it appends two events to the separate `forget_log` D1: `requested` before and `completed` after it commits (Kitguide Lead option B; forget_log migration 0002 adds a nullable, catalog-key-only `consent_group`; hashed keys only, no hub or Discord id). It returns the `completed` receipt id with no member data. A retry after a failed request finishes the cycle without a second `requested`, and an already-revoked `200` appends a missing `completed`. A SELECT-only lookup on the keyed hashes and the group drives this. A second revoke of a completed cycle is a `200` no-op. The forget verifier (`src/forget/verify.ts`: a group-off, and a full-member walk of the forget manifest) lands unmounted for H-07b and H-07c.

Forget (H-07b): `POST /v1/me/forget` lets a member (active, pending or suspended) leave and be forgotten, in an active, frozen or closed guild; `POST /v1/admin/members/remove` lets an officer remove a plain member, or the owner an officer or member, of the same guild. Each deletes, in one batch, every row naming the member in every forget-manifest table (consents, sections, contact opt-ins, devices, pairing, invites, audit rows, replay rows, and the member row with the encrypted Discord ID and linked-role connection), and leaves one keyed-hash tombstone that expires after 30 days and one audit row with no actor or subject. forget_log gets `requested` before the members batch and `completed` only after it commits (option B, strict write-ahead, consent group NULL). A failed batch leaves the member able to retry: no second `requested`, the batch runs again, `completed` once. A failed `completed` append comes after the data is gone: a self-forget retry is `401` and confirms nothing, a removal of that id appends the missing `completed`, and otherwise replay (H-07c) finds nothing to apply, since the member is gone. The `200` is a receipt (`kind`, `receipt_id`, `at`) with no member data. Member migration 0008 replaces the signed-write guard with v2 (by `guard_policy`, no DROP): a closed guild still refuses every signed write except the member's own forget. The App producer may turn on only after H-07b lands.

Freeze (hub-h-guild-freeze-routes): `POST /v1/admin/freeze` and `POST /v1/admin/unfreeze` let an active officer or owner freeze and unfreeze their own guild (signed, body `{}`); a frozen guild refuses every signed write but self-forget and unfreeze, and `HUB_UPLOAD_FREEZE` is separate.

Replay and the expiry purge (H-07c): a cron (`wrangler.jsonc`, every 15 minutes) runs the Worker's `scheduled` handler. Each tick deletes every guild's expired rows (sections 30 days after the last successful upload or heartbeat, expired tombstones, ended limiter counters and OAuth states; never the `request_nonce` backlog, which is H-10's) and replays `forget_log` against the member D1: a completed forget or group-off whose rows are back (after a member-D1 restore) is applied again at once, and an orphan `requested` older than a 15-minute grace window is applied and healed with one `completed`. Work per tick is bounded (one forget_log read per 50 members, however long their history); the rest goes on the next tick, and replay never starves the purge: every guild is purged at least once every 2N ticks for N guilds (90 minutes at 3 guilds), and on every visit while no forget is waiting to be applied. A file snapshot of the member D1 stands in for Time Travel in the restore-then-replay tests. Privacy facts: `docs/privacy-note.md`; restore policy: `docs/restore-policy.md`. No route was added. The operator entry point for restore-replay is a script, `scripts/restore-replay.mjs`: `restoreReplay`, or with `--check-only` the reopen check alone, which writes nothing, on local D1s that miniflare persists (a drill or rehearsal copy), never over HTTP; it needs only `HUB_LOOKUP_KEY` and exits 5 (stop and ask) if a guild hash in `forget_log` matches no guild in the member D1 under that key. Its command and exit codes are in [docs/runbook.md](docs/runbook.md) section 10; running it against the live D1s is unverified (H-11).

Character claims (hub-v-claim-routes): the `guildhub-verify` v1 contract lives in `formats/guildhub-verify/v1/` (hand-written closed schemas, synthetic fixtures and digests). A character is one opaque key, the normalised character folder name. `POST /v1/verify/bnet/claim` is an active member's signed claim of their own characters: the listed keys (0 to 20 per request) are the whole claim set, and a refused document is `422 invalid_claim`. `POST /v1/verify/bnet/unlink` deletes all of a member's claims and is allowed while the guild is frozen, like self-forget. `GET /v1/me/characters` is a signed read of the member's own claims. Forget deletes claims with the rest. The optional "Verify with Battle.net" (KITGUIDE D-034) lets a member prove which characters are theirs: the hub reads the member's character list from Battle.net once, on explicit click, and keeps only the matched names, the verified flag and its date; see [docs/privacy-note.md](docs/privacy-note.md) and [docs/device-auth.md](docs/device-auth.md). Contract: [docs/device-auth.md](docs/device-auth.md).

`/kit` (H-12, synthetic proof): `POST /discord/interactions` verifies every request's Ed25519 signature and 5-minute timestamp against `DISCORD_PUBLIC_KEY`, then answers `/kit` with an ephemeral reply only the caller sees. It shows the observed-or-pending status of their own shared catalog sections in the one hub guild the deployment is bound to (two Worker secrets). Every refusal gets one identical not-available reply. It reads only and calls nothing outbound. It is not registered with Discord: only the operator registers it, for one guild, with `scripts/register-kit-command.mjs` (not a route; a dry run by default, one guild-scoped `PUT` with `--send`; `DISCORD_APPLICATION_ID` and `DISCORD_BOT_TOKEN` from the environment only; never run by CI or the tests against Discord), which has not been run against live Discord: unverified until H-11. See [docs/discord-kit.md](docs/discord-kit.md).

Budget and deploy (H-10): a per-member login throttle (6 callback logins per member per UTC day, member migration 0010), the Free-tier budget in [docs/budget.md](docs/budget.md) (checked by `test/integration/budget.test.ts`), and the operator's deploy runbook [docs/runbook.md](docs/runbook.md), a document only: nothing here deploys. Runbook section 6 also covers `scripts/bootstrap-guild.mjs`, the operator's script (not a route) that creates the first guild and its owner, and for the H-11 rehearsal at most one more guild, in one batch in a local members D1 that miniflare persists and that already exists; the owner's Discord ID and `HUB_LOOKUP_KEY` come from the environment only, and it does not create the guild in the deployed hub: with `--emit-sql` it writes a plain SQL file instead, which the operator applies to the deployed members D1 by hand. Runbook section 13 is the operator's ordered checklist for the Discord application setup (names only, unverified until H-11), and section 5 keeps an offline copy of `HUB_LOOKUP_KEY` in the operator's password manager. Section 15 is the operator's ordered H-11 rehearsal, run with `scripts/rehearsal-client.mjs` (phases `pair`, `share`, `tenancy` and `forget`, synthetic rehearsal guilds only, device keys in memory only; operator-run, never by CI or the tests against a host) and recorded on the blank sheet [docs/rehearsal-evidence.md](docs/rehearsal-evidence.md), copied outside the repository; nothing is verified until the operator fills it in.

Pages (H-09): besides data, the hub serves only the following, none with script. Three static resources, by `GET` and `HEAD` (`src/web.ts`): the consent notice at `/consent/`, the OAuth callback landing page at `/oauth-callback/`, and the vendored front-door `tokens.css` they link at `/tokens.css`. And one server-rendered page: `GET /v1/oauth/callback` answers the one-time pairing code or a fixed error message as HTML, with the same CSP and `tokens.css` (`src/callback-page.ts`), when `text/html`'s effective q is above 0 and strictly above `application/json`'s, each from the most specific matching media range (RFC 9110 §12.5.1); otherwise it answers JSON. Every other response is data only, and no other web page, dashboard or browser view is served (D-029, MODULE rule 8).

Not built yet: the meta route, the kill switch, the board, linked roles and DMs. Each is an empty placeholder naming the slice that fills it.

Rules: `docs/KITGUIDE.md` (pinned project reference), then `docs/MODULE.md` (hub lane rules).

## Commands

Node 24+.

```sh
npm ci --ignore-scripts
npm run typecheck           # tsc, strict
npm run lint                # eslint
npm test                    # vitest
npm run secret-scan         # git-tracked files; or: node scripts/secret-scan.mjs <dir>
npm run check-bindings      # wrangler.jsonc: D1 members + forget_log only, no ids
npm run check-kitguide-pin  # docs/KITGUIDE.md matches docs/KITGUIDE.pin
npm run check-tokens        # web/tokens.css matches web/TOKENS.sha256
npm run check-schema        # formats/guildhub/v1/envelope.schema.json is what catalog.json generates
npm run check-digests       # formats/guildhub/v1, formats/guildhub-config/v1 and formats/guildhub-verify/v1: each DIGESTS.txt matches every file in its tree
npm run check-forget-manifest  # every member-D1 table and Discord column is in src/forget/manifest.ts (local D1)
npm run check-bundle-deps   # the Worker's import graph is relative-only; no runtime dependencies (miniflare stays test-only)
npm run apply-migrations    # apply migrations/ to fresh in-memory local D1s (miniflare)
```

After editing `formats/guildhub/v1/` (catalog, fixtures or README), run `npm run gen-schema` and then `npm run gen-digests`. After editing `formats/guildhub-config/v1/` or `formats/guildhub-verify/v1/` (schemas, fixtures or README), run `npm run gen-digests` only: those trees' schemas are hand-written, never generated. `npm run gen-digests` rewrites the DIGESTS.txt of all three trees, formats/guildhub/v1, formats/guildhub-config/v1 and formats/guildhub-verify/v1.
