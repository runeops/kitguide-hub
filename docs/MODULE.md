# Hub MODULE.md

> Against `docs/KITGUIDE.md` (KG; vendored v0.8 @`80ca112`, the §6 daily-snapshot v5 pin of the guild-name-scrubbed v0.8 @`84c1a57`), which wins conflicts (D-021). KG's appendix is not vendored; its relative `kitguide/APPENDIX.md` links resolve in `runeops/kitguide-data` (`docs/kitguide/APPENDIX.md` @`fae547a`). **Additive only:** never relaxes KG (D-025 already supersedes former rules 5 and 9). On any other conflict, stop and report. **R1**, **R2**, **R3** = Kitguide Lead rulings of 2026-12-01 23:52 CT, 2026-12-02, and 2026-12-02 2:05 AM CT (under Nathan's delegation).

## 1. Owns

Public repo `runeops/kitguide-hub`: Worker + D1 (enroll, upload, read, forget, signed kill switch), the informational consent/privacy page and OAuth callback, the `guildhub-*` formats and field catalog (source of truth; the app vendors them reader first, R2 #2), and the Discord bot under `discord/` (D-025). Writes only here. Guild tab, Gate, device-key storage and kill-switch verification are App-lane. No pack storage, pack endpoint or coach export in G1 (R3 #6).

## 2. Rules this lane adds

1. `guildhub-*` documents name `format: "guildhub-…"`; refuse any other format, including the Waypoint exchange family (KG §6). Each side tests refusal of the other family's fixtures.
2. Unknown field, section kind or `schema_version` is refused with a reason, never dropped.
3. Only fields in the published, versioned catalog; the outbound schema is generated from it, additional properties off. A new field is a catalog change, then a paired, sequential, reader-first change (KG §6).
4. Never accept, store or log raw SavedVariables, settings, notes, paths, machine names, WoW account folder names, account ids, BattleTags, emails, game GUIDs or free text (KG §6). Reject canary patterns for these and any string failing its field's pattern or enum. The line 244 account-sync ban stands; accepted KG is the approved §3.5 change for catalog-only, consented sharing (R3 #7).
5. **Discord IDs (D-025; KG §6).** Once a member enables a Discord feature, the Hub may store their raw Discord ID and linked-role connection. IDs and tokens are encrypted at rest. Forget deletes both (rule 12). Never log, print or commit a raw ID.
6. Every served value carries `source`, `observed_at`, confidence and age (KG §6); unknown is null with a reason, never 0.
7. Push only, opt-in, previewed, revocable (KG §2). No collection from other PCs or Blizzard; members upload only (R2 #3). No guild roster in G1 (R3 #9). Refuse a section whose consent group or versions are missing. The hub may narrow (min app version, reader kill list, upload freeze), never widen. One upload per member per 15 minutes (R3 #3).
8. Nothing from the hub installs or changes anything (KG §3.7). Serve data only: never files, URLs to fetch, or commands.
9. **Contact (D-025).** Contact a member only after they opt in to that kind, each kind separately, with a one-step stop; never an unsolicited DM (KG §3 rule 5 stands). The bot uses HTTP interactions only: no Gateway, no message-content intent, minimum permissions; `/kit` is caller-only. Order: `/kit` (H-12) lands before the D-022 proving slice; board, linked roles and DMs (H-13) only after it. "No signup or loot bot" stands. Disclose that copies posted to Discord cannot be recalled. Never request or rely on Manage Roles until OPEN-8 is verified (R3 #11). No email or unsolicited webhooks.
10. "Tenant" means guild scoping plus member isolation (R1 #2). Every tenant row carries `guild_id`; every query is scoped by it. A member writes only their own rows. A schema test fails if a table lacks `guild_id` or is missing from the forget manifest. Sole exemption: hub config tables listed in `HUB_CONFIG_TABLES` (today only `guard_policy`), which must never hold guild, member or device data; a test pins that list (Kitguide Lead ruling 2026-12-03).
11. Cross-guild and cross-member reads fail, tested per read route. Audience-limited sections never leave their audience. Coverage explanations and "N of M" counts come only after 5+ members and the D-022 proving slice (D-026); never list non-sharers.
12. Forget is verifiable within 24 h (G1): a receipt with no member data, a verifier over every table (including encrypted Discord IDs and linked-role connections), and a stale-upload block. Disclose the 7-day Time Travel window and that forgotten rows can return from a backup until replay; never claim backup erasure. Nathan may restore the member D1 only, never the separate `forget_log` D1; then replay forgets, verify, and reopen only when clean (R3 #5). Member rows stay latest-only (D-024) and expire 30 days after the last upload or heartbeat (R3 #3).
13. The hub reads no game data and never calls Blizzard. Discord calls: OAuth `identify`, `role_connections.write` for linked roles, and the D-025 bot (KG §4). Member auth is `identify` + officer invite + per-device key; no Cloudflare Access in v0 (R3 #1).
14. No secrets in chat, logs, commits, tests, fixtures, error text or any model run (KG §3.4). Tests build throwaway keys at run time. Secrets reach Cloudflare only via Nathan's `wrangler secret put`. Accounts, the Discord application, signing keys and deploys are Nathan's; CI never deploys. Never commit an account id, database id, Discord application id or public key.
15. No real guild data in transcripts, prompts, fixtures or tests (KG §4).
16. Budget $0 (D-011): Workers Free, D1 Free. Bindings: D1 `members` and `forget_log` only, until Nathan approves another. Needing a paid plan is a hard-stop card.
17. Hub pages use the vendored, digest-checked `tokens.css` as the only palette (no raw hex), plus Segoe UI and Georgia (KG §4.1; R3 #8). No Tailwind, shadcn, CDN or third-party assets; render data as text. The page is informational (plus the OAuth callback and D-025 disclosures), never a data browser (R3 #4).
18. **Gates (KG §1, §4, §9).** No real members or live data before G0, three named volunteers and a passing forget-me test; synthetic only until then. D-027 version rows follow the proving slice; innovations (e) and (f) wait for 5+ members.

## 3. Commands

`npm ci --ignore-scripts`, then `npm run` typecheck, lint, test, secret-scan, check-bindings, check-kitguide-pin, check-tokens, check-schema, check-digests, check-forget-manifest and check-bundle-deps. CI runs these on pull requests and `build/integration` pushes, with no secrets and no deploy. Re-pin KITGUIDE only in a rails slice (header, body and `docs/KITGUIDE.pin` together); re-vendor `web/tokens.css` (H-09) only with `web/TOKENS.sha256`.

## 4. Process (KG §7)

Integration branch: `build/integration` (Kitguide Lead, 2026-12-02; KG §3 rule 8 names it). Landing is standing (R1 #6): fast-forward only, never force-push, after the SHA-bound `gpt-6-sol` review, the full suite and green CI. Only `main` merges and releases need Nathan. Churn follows Nathan's 2026-12-02 1:49 AM CT low-input rule (no pass cap; stop on High/security findings, hard-rule changes, releases or overspend), which outranks KG D-015.

## Changes

- 2026-12-02 (H-01): moved here, re-based on KG v0.6 @`58a92e2`. D-025: rule 5 is the §6 Discord ID rule (was keyed hash only); rule 9 allows opt-in contact via an HTTP-interactions bot (was no bots); rule 13 adds `role_connections.write` and the bot (was `identify` only). Removed "pending verification of D-025". Added commands and R3 rulings.
- 2026-12-02 (fixup 2): KG audit. Rule 11 keeps D-026's gate; rules 3, 6, 9, 12, 15, 17 tightened to KG; rule 18 (gates) added.
- 2026-12-03 (H-04c): rule 10 names its one exemption, `HUB_CONFIG_TABLES` (Kitguide Lead ruling 2026-12-03, H-04b's `guard_policy`).
- 2026-12-06 (re-pin, rails): re-pinned KG v0.6 @`58a92e2` (guild name scrubbed without a re-pin) to v0.8 @`84c1a57` (v0.8 @`fae547a` with the guild name scrubbed; D-015 and D-020 amendments, appendix split, hub trunk confirmed in §3 rule 8). Ports the archived 2026-12-05 drift-check re-pin. No rule here changed.
- 2026-12-06 (re-pin, rails): §1 records `runeops/kitguide-hub` as a public repo (Lead ruling 2026-12-06).
- 2026-12-06 (re-pin, rails): re-pinned KG v0.8 @`84c1a57` to v0.8 @`80ca112` (§6 daily-snapshot contract v4→v5; v4 and v3 are read as history). No rule here changed.
