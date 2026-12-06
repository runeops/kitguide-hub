# ADR 0001: D1 schema, tenant layer and local D1 (H-03)

- Status: accepted for H-03 (2026-12-02), under KITGUIDE @`58a92e2` (D-024, D-025), MODULE rules 5, 10, 12, 16 and RULINGS-2026-12-02 #3, #5.
- Scope: `migrations/`, `src/db/`, `src/forget/manifest.ts`, `src/forget/log.ts`, `scripts/apply-migrations.mjs`, `scripts/check-forget-manifest.mjs`; fixup 1 adds the `Clock` interface in `src/time.ts`.

## Local D1: miniflare

Tests and `check-forget-manifest` run against **miniflare** (exact-pinned devDependency). It runs workerd's real D1 (SQLite) in memory, on loopback only, so STRICT tables, triggers, foreign keys, `json_valid` and the `rows_read` / `rows_written` meta behave as in D1. It installs and runs under `npm ci --ignore-scripts`: the workerd binary arrives as a platform optional dependency, so no install script is needed. It also runs with no network beyond loopback. The `node:sqlite` fallback the packet allowed was not needed.

- No wrangler and no `@cloudflare/vitest-pool-workers` (incompatible with the pinned vitest 5). No Cloudflare account, no remote D1, no ids. `wrangler.jsonc` is unchanged.
- miniflare is test-only. It is never bundled into the Worker. `npm audit` reports advisories in its pinned `sharp`, `undici` and `ws`. They are reachable only while a test runs a local workerd on loopback. Re-pin when miniflare publishes fixed versions.
- H-04a: `npm run check-bundle-deps` (CI) proves miniflare stays test-only. It walks the static import graph from `src/index.ts` and `discord/index.ts` and fails on any non-relative import (bare package, `node:` built-in, devDependency) and on any package.json `dependencies` entry (the allowlist is empty). **Re-run `npm audit` on any miniflare bump** and record the result in that slice.
- Row counts in `docs/budget-rows.json` are local measurements over a fixed seed. Real D1 may differ slightly; H-10 owns the budget test.

## Migrations

- `migrations/members/NNNN_name.sql` and `migrations/forget-log/NNNN_name.sql` are numbered from 0001 with no gaps. They are forward-only: no DROP, transaction control, PRAGMA or ATTACH. `scripts/apply-migrations.mjs` lints them and applies each file atomically in one D1 batch, recording it in `d1_migrations` as wrangler does.
- Real databases are Nathan's: `wrangler d1 migrations apply` per the H-10 runbook. Wrangler reads `migrations_dir` per D1 from `wrangler.jsonc`, which `check-bindings` does not allow today, so H-10 must widen it.
- Because DROP is banned, a SQL `IN (…)` enum cannot be widened later without a table rebuild. SQL enums are therefore used only for small, closed sets (guild and member status, role, key algorithm, forget action). Growing sets (contact kind, audit action, tombstone kind, audience) are `code_enum`: SQL enforces the `[a-z][a-z0-9_]{0,31}` shape, and `src/db/columns.ts` holds the values, which the tenant layer enforces.

## Schema rules

- Every table is STRICT. Every member-D1 table has `guild_id NOT NULL` and an index leading with it. Every column has an inline CHECK.
- `src/db/columns.ts` lists every column of both D1s. TEXT is limited to hub ids (32 lowercase hex), enums, code enums, catalog keys, and `section.body`. `section.body` is one guildhub-share section as a JSON object of at most 262144 bytes. H-02's validator accepts it before write, and H-05 wires that in.
- Times are INTEGER epoch milliseconds.
- D-025: the Discord ID and the linked-role connection are stored only as `*_enc` BLOB ciphertext; H-04 writes the AES-GCM envelope. Lookups use the `*_hmac` BLOB keyed hash. Other hashes are `*_hash`. A column whose name suggests a Discord ID, token or secret must end in `_enc` or `_hmac` and be a BLOB.
- Retention (RULINGS #3): `section.refreshed_at` is the last successful upload or heartbeat, and `refreshed_at >= received_at`. A CHECK holds `expires_at` within `(refreshed_at, refreshed_at + 30 days]`. Without a heartbeat, `refreshed_at = received_at`, which is the packet's bound. A heartbeat moves expiry on without a re-upload. Both times are the tenant clock's `now` (fixup 1), so a caller cannot push expiry past now + 30 days. The purge (H-07) and the throttle (H-05; `member.last_upload_at`) are not built here.
- Contact opt-ins (D-025) live in `contact_consent`, one row per kind with a one-step `stopped_at`. They sit beside `consent`, which holds share consent per catalog group with versions and audience.

## Tenant layer

`src/db/tenant.ts` is the only code that prepares member-D1 statements, and `src/forget/log.ts` is the only forget_log writer. The one exception (H-07a) is the read-only forget verifier, `src/forget/verify.ts` (see "Forget"). A type-aware test enforces this over `src/` and `discord/`; `RegExp#exec` stays allowed. Statements are pre-declared in `src/db/queries.ts`, single-table, with `?` binds only. They are checked when the module loads:

- every statement binds `guild_id = ?` as a top-level AND conjunct of its WHERE clause (or inserts it);
- only member-scope statements bind `member_id`, also as a top-level conjunct, and every write to a member-owned table is member-scoped;
- `guild_id` and `member_id` come from the `TenantContext`, never from params;
- no OR, NOT, CASE, BETWEEN, JOIN, literal, `*`, unnamed `?` or SET of a tenant key, and no sub-select except the two forms below (`INSERT … SELECT` and `CONSENT_GUARD`).

Bound values are checked against the column allowlist. `*_enc` and `*_hmac` take bytes only.

### Consent, expiry and the clock (fixup 1)

The first review found that revoking a share consent left its sections readable and writable, and that expired sections stayed readable (`sectionGet` had no expiry; `sectionListGuild` took a caller cutoff that could be 0). KITGUIDE §2 and MODULE rule 7 require push only, opt-in, revocable sharing, and refusal of a section whose consent group or versions are missing. The fix is in the statements and the schema, so no caller can skip it:

- **Clock.** `Tenant` takes an injected `Clock` (`src/time.ts`). A bind named `now` sits at a time column; the tenant layer fills it from the clock, once per query or batch, and never from params (`ctx_only`). It refuses a clock value that is not a safe integer in [2026-01-01, 2100-01-01] (`bad_clock`). The checker refuses any `<`, `<=`, `>` or `>=` comparison on a time column in a WHERE that does not bind `now`.
- **Write.** `sectionUpsert` is `INSERT INTO section … SELECT … FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL ON CONFLICT … DO UPDATE`. The tenant keys, group and versions are copied from that consent row. With no active, matching row the statement writes 0 rows; callers (H-05) check `rowsWritten`/`changes` and refuse. The checker accepts `INSERT … SELECT` only with bare `?` or same-named column entries, one source table, and the tenant keys copied from a source row the WHERE pins. A section insert must come from `consent` with all five keys copied and pinned and `revoked_at IS NULL` as a top-level conjunct. Its DO UPDATE may set those columns only from `excluded`.
- **Read and refresh.** Every SELECT or UPDATE of `section` must end its WHERE with `expires_at > ?` (bound to `now`) `AND CONSENT_GUARD`. `CONSENT_GUARD` is one fixed, bind-free `EXISTS` over `consent` that correlates on guild, member, group and both versions and requires `revoked_at IS NULL`. It is the only `EXISTS` the dialect allows. The checker strips the exact text, and only when it is the last top-level conjunct. A section UPDATE may not SET the group or versions. A heartbeat therefore cannot revive an expired row or extend one without consent.
- **Revoke.** Member migration 0002 adds two triggers. `AFTER UPDATE ON consent` deletes the member's sections in that group that the new row no longer covers: the group is revoked, or it is re-granted at other versions. `AFTER DELETE ON consent` deletes the group's sections. The removal happens in the same statement as the revoke, so it is atomic, and `tenant.ts` stays the only prepare path. H-07a adds the forget_log append for the "turn a group off" path (`POST /v1/consent/revoke`, a soft revoke: the consent row stays with `revoked_at` set). forget_log is a separate D1, so that append cannot share the statement.
- **Dialect.** `BETWEEN` is now banned, because `x BETWEEN a AND <term>` would let a term that follows AND pass as a conjunct.
- **Siblings.** `deviceGet` returns only unrevoked devices. `inviteRedeem` requires `expires_at > now` and stamps `redeemed_at = now`.

## Forget

- `src/forget/manifest.ts` maps each member-D1 table to its member key columns, its Discord columns and its forget action. `npm run check-forget-manifest` (CI) compares it with the migrated schema.
- `forget_log` is a separate D1 with insert-only triggers that block UPDATE, DELETE, and REPLACE/upsert over an existing event. `src/forget/log.ts` exposes `appendForgetEvent` only.
- There is no forget_log trim. Expired hashed tombstones are trimmed in the member D1 `tombstone` table (H-07).
- Revoking a consent group deletes the member's sections in that group in the member D1 at once (migration 0002). H-07a records that in forget_log.
- **forget_log migration 0002 (H-07a; Kitguide Lead Q1, 2026-12-06).** It adds one nullable column, `forget_event.consent_group`. NULL means a full-member forget, and every event written before 0002 reads as one. A catalog key means only that consent group was turned off (`POST /v1/consent/revoke`). The four actions (`requested`, `completed`, `replayed`, `verified`) are unchanged. The migration is additive only: one `ALTER TABLE … ADD COLUMN`, applied once through the `d1_migrations` record (as member 0005), with no UPDATE, DELETE or rewrite of existing rows and no DROP. 0001 is unchanged and its append-only triggers still hold. The column's CHECK takes NULL or the catalog-key SQL shape of `consent.consent_group` (length 1 to 131, `[a-z]` first, `[a-z0-9_.]` only, no empty segment, no trailing dot), and it refuses a value of exactly 32 lowercase hex, so a hub member or guild id cannot pass as a one-segment key. A Discord ID (digits) and a JSON body fail the shape. `appendForgetEvent` checks the same rule first (`CATALOG_KEY_RE`, not a 32-hex id). Besides this catalog key, which names a kind of shared data and never a person, forget_log holds hashed keys only: keyed hashes of the guild id and the member id (lookup domains `forget-guild` and `forget-member`), never a hub id or Discord ID. `check-forget-manifest` still refuses a forget_log column named `guild_id`, a member key or a Discord-shaped name.
- **Two D1s, no shared transaction.** `signedBatch` runs on the members D1 only. The revoke's forget_log append is therefore a second write, made only after the members batch commits, not one transaction with it. If the append fails, the group is already off and the request answers `500`. A retry is then the already-revoked no-op and appends nothing. H-07c's replay must allow for a group-off with no event.
- **Verifier (H-07a).** `src/forget/verify.ts` reads the member D1 directly with SELECT counts. It is the third file the prepare ban allows (`test/unit/db-call-ban.test.ts`). The tenant layer reads a section only while it is live and covered (`CONSENT_GUARD`, `expires_at > now`), which would hide exactly the rows a verifier must find. Every statement is a guild-scoped SELECT built from manifest identifiers; it never runs `.run` or `.batch`, and its findings carry no value or id (`test/integration/forget-verify.test.ts`). `verifyGroupOff` checks a group-off: no active consent and no section of the group, and the member row kept; with a footprint from before, nothing else of the member changed. `verifyMemberForgotten` walks every `delete_rows` table and member key of the manifest, Discord columns included. Hashed-key tombstones (`keep_hashed`) are the only allowed residue. H-07a lands it unmounted, for H-07b's leave-and-forget and H-07c's replay.

## Consequences

Added by H-04b (Kitguide Lead ruling 2026-12-03 #2). Migrations never DROP, so a landed trigger is permanent. Every trigger added from member migration 0003 on is therefore:

- **idempotent:** `CREATE TRIGGER IF NOT EXISTS`, and its migration re-applies as a no-op;
- **replaceable without DROP:** its `WHEN` clause requires its own `guard_policy (policy, version)` row to be `'enabled'`.

`guard_policy` is hub configuration: no `guild_id` and no member data, written only by migrations, and never named by a declared statement. It is the one table the tenant-table schema rule exempts (`src/db/columns.ts` `HUB_CONFIG_TABLES`).

Triggers of member migration 0003:

| Trigger | On | Gated by | Does |
|---|---|---|---|
| `request_nonce_guard_v1` | `AFTER INSERT ON request_nonce` | `('request_nonce_guard', 1)` | The signed-write guard (ADR 0002). Aborts the batch unless the device is the signer's unrevoked device, the guild is not closed (and not frozen unless the row's `on_freeze` is `allow`), the member's status is in the row's `member_statuses`, and the role is at least the row's `min_role`. Tokens: `kg_guard_device`, `_closed`, `_frozen`, `_pending`, `_status`, `_role`. |
| `audit_member_approve_needs_pending_v1` | `BEFORE INSERT ON audit WHEN action = 'member_approve'` | `('approve_needs_pending', 1)` | Refuses the approve audit row unless the subject is pending, so the approve batch aborts. Tokens: `kg_approve_missing`, `_active`, `_not_pending`. |
| `guard_policy_no_delete_v1` | `BEFORE DELETE ON guard_policy` | `('guard_policy_rules', 1)` | Policy rows are never deleted (`kg_policy_keep`). |
| `guard_policy_keep_enabled_v1` | `BEFORE UPDATE ON guard_policy` | `('guard_policy_rules', 1)` | A policy row is never renamed or renumbered, and a policy never loses its last enabled version (`kg_policy_keep`). This rule protects itself, so it too is retired only after a successor is enabled. |

Triggers of member migration 0004 (H-04c; Kitguide Lead ruling 2026-12-03 #4, W2: it lands with its first route, the OAuth starts):

| Trigger | On | Gated by | Does |
|---|---|---|---|
| `oauth_state_guard_v1` | `AFTER INSERT ON oauth_state` | `('oauth_state_guard', 1)` | The OAuth start guard (ADR 0002, "H-04c"). Aborts the start's one state batch unless the guild is `active` and, for an enroll, the bound invite is this guild's, unredeemed, unrevoked and outlives the state: `invite.expires_at > NEW.expires_at` (the start's clock reading plus the 10-minute state lifetime), not `> NEW.created_at`, so an invite expiring while the batch is in flight cannot get a state that outlives it. An invite with 10 minutes or less left cannot start an enrollment. The abort also rolls back the release of the start's invite reservation, so the attempt still counts. Tokens: `kg_oauth_closed`, `_frozen`, `_invite`. |

Triggers of member migration 0005 (H-04d; W2: each lands with its first route, the OAuth callback):

| Trigger | On | Gated by | Does |
|---|---|---|---|
| `audit_invite_redeem_guard_v1` | `BEFORE INSERT ON audit WHEN action = 'invite_redeem'` | `('invite_redeem_guard', 1)` | The invite check inside the enroll batch (the H-04c carry-over). Refuses the `invite_redeem` audit row unless an invite of this guild is now redeemed by the subject (the new member), unrevoked, and the subject is a pending member of the invite's role with a Discord login hash. `inviteRedeem` runs just before it with `redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now`, so an invite used, revoked or expired after the pre-read leaves nothing redeemed and the batch, member insert included, aborts. Token: `kg_redeem_invite`. |
| `pairing_guard_v1` | `BEFORE INSERT ON pairing` | `('pairing_guard', 1)` | A pairing code only for a pending or active member of an active guild. BEFORE INSERT, so it also fires when `pairingPut`'s upsert takes its DO UPDATE path (a later login replacing a code), which fires no AFTER INSERT trigger (tested). Tokens: `kg_pairing_closed`, `_frozen`, `_member`, `_status`. |

Migration 0005 also adds one column (`member.discord_login_hmac`). SQLite has no `ADD COLUMN IF NOT EXISTS`, so that statement is the only one in a 0003-or-later migration that cannot be re-run; the `d1_migrations` record keeps the file from being applied twice, as for every migration. Because a BEFORE INSERT guard runs before the column CHECKs, the schema test probes `pairing`'s CHECKs on the UPDATE path.

**The attempt limiter is not a trigger** (H-04d fixup 0; ADR 0002, "H-04d"). H-04d first wrote it as `attempt_limit_guard_v1`, a BEFORE INSERT trigger on `attempt` that counted live rows; that version never landed, because counting rows made every admission and refusal read up to the cap. Migration 0005 instead adds `attempt_counter`, one row per guild, bucket, fixed window and client (or guild), and the limit is two named table CHECKs on it, `kg_limit_client` and `kg_limit_guild` (`n <= n_limit` for each scope). An upsert that would take a counter past its limit fails its CHECK, which aborts the reservation batch. A CHECK is not a trigger, so the two rules above do not apply to it: it has no `guard_policy` row and cannot be switched off (a limiter that can be turned off would fail open). It reads no rows. Changing it means a new table in a new migration. The limits themselves are bound from code on every count (`n_limit`), so changing a cap needs no migration. H-04c's `attempt` table stays, unwritten and unread: no statement names it, migrations never DROP, and 0005 does not empty it either, because a migration runs outside the tenant layer and a `DELETE FROM attempt` would not be scoped by `guild_id` (MODULE rule 10; H-04d fixup 1). `lintMigration` (`scripts/apply-migrations.mjs`) now refuses any DML in a members or forget_log migration other than `INSERT OR IGNORE INTO` a `HUB_CONFIG_TABLES` table with `VALUES`, and (H-04d fixup 2) the guard switch of step 3 below, `UPDATE guard_policy SET state = '<enabled|disabled>' WHERE …` (`guard_policy` is the only table a migration may update; no schema-qualified or aliased name, no `UPDATE OR`, `FROM`, sub-select, CTE or `RETURNING`). Migration 0004, which added `attempt`, was never deployed (there is no deploy before H-10), so the table has no rows outside local D1s, and H-04c's limiter set each row's `expires_at` 15 minutes after its attempt. Migration 0005 also adds the index `oauth_state_guild_expiry` so the state trim reads only expired states.

Triggers of member migration 0007 (H-05b1; Kitguide Lead ruling R1 of 2026-12-04: they land before their route, with their only writers, the exported but unmounted `commitUpload` and `commitHeartbeat` in `src/routes/upload.ts`, tested through `signedBatch` like H-04b's `self_forget`; H-05b2 mounts the upload route, H-05c the heartbeat). Design: ADR 0002, "H-05b1".

| Trigger | On | Gated by | Does |
|---|---|---|---|
| `upload_claim_guard_v1` | `BEFORE INSERT ON upload_claim` | `('upload_claim_guard', 1)` | Consent and newest wins, per uploaded section. Aborts unless an active consent of the member covers the section's group, catalog version and section version (`kg_upload_consent`), so one uncovered section refuses the whole upload. Then deletes the member's stored section of that kind if it is expired, under another group or versions, or its `(observed_at, observed_sub_ns)` is equal or older (equal stamps replace). Ends in `RAISE(IGNORE)`: the claim row is never stored (the table is empty at rest), and the delete stays. |
| `device_upload_sequence_v1` | `BEFORE UPDATE OF upload_ts ON device` | `('upload_sequence', 1)` | The signing device's strict Kitguide-Timestamp high-water mark (ruling R2): a request timestamp at or below the device's last accepted upload's aborts (`kg_upload_sequence`, answered `401 auth_replayed`). Per device, so another device of the member is never held to it. |
| `member_upload_throttle_v1` | `BEFORE UPDATE OF last_upload_at, upload_slot_end ON member` | `('upload_throttle', 1)` | One upload or heartbeat per member per 15 minutes (MODULE rule 7; rulings R4, F1, F2): taking the slot, by an upload (`memberUploadSlot`, the only writer of `last_upload_at` besides H-03's unused `memberMarkUpload`) or a heartbeat (`memberHeartbeatSlot`), aborts while the old `upload_slot_end` is after the batch's clock reading, `NEW.updated_at` (`kg_upload_throttle`). Exactly 15 minutes after the slot began admits; 0 (never taken) is free. An upload's abort is `429 upload_throttled`; a heartbeat's rolls back its whole batch, replay row included (zero rows), and `commitHeartbeat` answers it as a no-op success. |
| `member_slot_refresh_v1` | `AFTER UPDATE OF upload_slot_end ON member` | `('upload_slot_refresh', 1)` | Taking a free slot (an upload, or the heartbeat's statement; the throttle above refuses a used one first) refreshes the member's live sections that an active consent still covers, at the batch's clock reading (`updated_at`). Never an expired or uncovered row; rows the upload itself just wrote are skipped. |

Migration 0007 also adds three columns (`section.observed_sub_ns` NOT NULL DEFAULT 0, `member.upload_slot_end` NOT NULL DEFAULT 0 (never taken: a free slot), `device.upload_ts` nullable) and the tenant table `upload_claim` (guild_id leading its primary key; in the forget manifest). Like 0005's, its `ALTER TABLE … ADD COLUMN` statements cannot be re-run; every other statement re-applies as a no-op (`test/integration/upload-transaction.test.ts`). The new column class `sub_ms_ns` (0..999,999) has one `checkValue` case in `src/db/tenant.ts`; the statement dialect is unchanged.

The two triggers of migration 0002 (`consent_update_drops_uncovered_sections`, `consent_delete_drops_sections`) predate this rule. They are not gated, and they hold no policy that a later slice needs to change.

**Replacing trigger X v1 with v2,** in one new forward migration, in this order:

1. `CREATE TRIGGER IF NOT EXISTS X_v2 … WHEN EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'X' AND version = 2 AND state = 'enabled')`.
2. `INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES ('X', 2, 'enabled')`.
3. `UPDATE guard_policy SET state = 'disabled' WHERE policy = 'X' AND version = 1`.

Step 3 fails if step 2 is missing (`guard_policy_keep_enabled_v1`). The migration applies as one batch, so the switch is atomic. Nothing ever drops v1; it stays in the schema, inert. `test/integration/signed-write-schema.test.ts` runs this procedure for each policy family. `test/integration/migrations.test.ts` lints the three steps as a migration file and applies them (H-04d fixup 2).

Each gate costs one indexed read per firing. The measured cost of a signed write is in `docs/budget-rows.json` (`signed_writes`), of an OAuth start or a 429 refusal in `oauth_starts`, of each OAuth callback path in `oauth_callbacks`, of the limiter at its caps in `limiter_at_caps`, and of each upload and heartbeat path in `uploads` (H-05b1).
