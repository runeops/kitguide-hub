# Budget (Workers Free and D1 Free)

H-10 (G1-SLICES "H-10"; Kitguide Lead rulings 2026-12-08 Q1 a, Q5 a, Q6 b). The hub runs on the Free plans only (MODULE rule 16). The guard is a test that fails closed, not a runtime switch: `test/integration/budget.test.ts` computes every number below from `docs/budget-rows.json` (row counts measured on local D1 by `test/integration/budget-rows.test.ts`) and its own named constants, and its case e fails if this page and the computed numbers differ.

## 1. Free limits (fetched 2026-12-08)

| Limit | Free plan | Source |
|---|---|---|
| D1 rows read | 5,000,000 (5 million) per day | https://developers.cloudflare.com/d1/platform/pricing/ |
| D1 rows written | 100,000 per day | https://developers.cloudflare.com/d1/platform/pricing/ |
| D1 total storage | 5 GB | https://developers.cloudflare.com/d1/platform/pricing/ |
| D1 databases | 10 databases | https://developers.cloudflare.com/d1/platform/pricing/ |
| D1 database size | 500 MB per database | https://developers.cloudflare.com/d1/platform/limits/ |
| D1 Time Travel | 7 days | https://developers.cloudflare.com/d1/platform/limits/ |
| D1 queries | 50 queries per Worker invocation (a batch counts as one) | https://developers.cloudflare.com/d1/platform/limits/ |
| Workers requests | 100,000 per day | https://developers.cloudflare.com/workers/platform/limits/ |
| Workers CPU time | 10 ms per HTTP request and per cron trigger | https://developers.cloudflare.com/workers/platform/limits/ |
| Workers memory | 128 MB | https://developers.cloudflare.com/workers/platform/limits/ |
| Workers subrequests | 50 subrequests per request | https://developers.cloudflare.com/workers/platform/limits/ |
| Workers cron triggers | 5 cron triggers per account | https://developers.cloudflare.com/workers/platform/limits/ |

The daily limits reset at 00:00 UTC. Past a D1 daily limit, D1 returns errors to the client and no queries run, so every hub request that touches D1 fails until the reset; nothing is served stale. Past the Workers request limit, Workers returns errors. Both fail closed.

## 2. Simulation assumptions

One guild of 24 members for one UTC day. Row costs are the measured requests at the named path of `docs/budget-rows.json`.

| Assumption | Count | Row cost (path in `docs/budget-rows.json`) | Rows read | Rows written |
|---|---|---|---|---|
| Members (one guild, one UTC day) | 24 | none | | |
| Upload slots per member | 96 | `uploads/route/paths/stored/request` | 32 | 9 |
| Used-slot heartbeats per member | 96 | `consent_and_heartbeat/heartbeat/paths/used_slot/request` | 1 | 0 |
| App opens per member: my sharing | 24 | `me/one_section` | 7 | 0 |
| App opens per member: guild matrix | 24 | `guild_addons/none_sharing` and `guild_addons/five_sharers`, priced for 24 sharers | 64 | 0 |
| Logins per member: start | 2 | `oauth_starts/login_start/request` | 16 | 8 |
| Logins per member: linked-role callback | 2 | `oauth_callbacks/login_linked_roles/request` | 12 | 12 |
| New-PC pairings per member | 1 | `device_pairs/replace_device/request` | 27 | 17 |
| Consent grants per member | 2 | `consent_and_heartbeat/consent_grant/paths/first_grant/request` | 14 | 7 |
| /kit calls per member: guildGet | 10 | `statements/members.guildGet` | 1 | 0 |
| /kit calls per member: memberFindByLogin | 10 | `statements/members.memberFindByLogin` | 1 | 0 |
| /kit calls per member: sectionListMember | 10 | `statements/members.sectionListMember` | 3 | 0 |
| Forget events per day (hub-wide) | 2 | `statements/forget_log.appendForgetEvent` | 2 | 3 |
| Cron ticks per day (every 15 minutes) | 96 | 8 purge statements (`src/forget/purge.ts` purgeCalls), each at the most any reads: `statements/members.tombstoneExpire` | 80 | 0 |
| Callback logins per member at the throttle cap (ceiling only) | 6 | `oauth_callbacks/login_linked_roles/request` | 12 | 12 |

Per-member rows count 24 times, hub-wide rows (forget events, cron ticks) once, and the ceiling-only row not at all: summed so, the table gives section 3's normal-day 128,476 rows read and 22,446 rows written (case e checks it). A cron tick's 0 rows written is the test's model of a day with nothing expired: each row a purge deletes is one row written, the same rows its expiry would cost at any other time (`src/forget/purge.ts` header), and it is not priced here.

Requests: one per event, two per app open (`GET /v1/me` and `GET /v1/guild/addons`) and per login (start and callback), plus one per forget event and per cron tick.

## 3. Thresholds and results

Thresholds: rows read < 5% and requests < 20% (G1-SLICES "H-10"), rows written < 25% (`WRITES_MAX_PCT`, Lead Q1 a: 96 slots x 9 rows alone are 20.7%, so 20% cannot hold), and the combined worst day <= 80%.

| Measure | Day total | Share of the Free limit | Threshold |
|---|---|---|---|
| Rows read, normal day | 128,476 | 2.6% | < 5% |
| Rows written, normal day | 22,446 | 22.4% | < 25% |
| Requests, normal day | 6,266 | 6.3% | < 20% |
| Rows written, member-activity ceiling | 22,464 | 22.5% | < 25% |
| Rows written, 3-guild attack day (H-04 bound) | 49,299 | 49.3% | <= 50% |
| Rows written, ceiling plus attack day | 71,763 | 71.8% | <= 80% |
| Rows written, uploads alone (24 x 96 x 9 rows) | 20,736 | 20.7% | none |

## 4. The worst day: member activity plus the attack day

The member-activity ceiling puts every throttle at its cap for all 24 members: every 15-minute upload slot used at the measured worst of 9 rows, and 6 linked-role callback logins per member per UTC day (the login throttle, member migration 0010, Lead Q5 a). That is 24 x (96 x 9 + 6 x 12) rows written. Added to it is H-04's limiter-admitted attack day, every start and pairing day budget of 3 guilds at its cap (`attack_day/every_day_cap_at_worst_path`). The sum stays at or under 80%.

## 5. What is NOT bounded in code

Listed so nobody assumes otherwise:

- **Requests per day.** Nothing caps requests hub-wide. Anyone who finds the hostname can spend the 100,000 Workers Free requests; the Worker then returns errors for everyone until 00:00 UTC.
- **Signed writes with no throttle.** Each is priced per request below; none is capped per member or per day. A member or officer who repeats them spends rows written without limit.

| Route | Priced at (`docs/budget-rows.json`) |
|---|---|
| `POST /v1/admin/invites` | `signed_writes/invite/request` |
| `POST /v1/admin/approve` | `signed_writes/approve/request` |
| `POST /v1/consent/grant` | `consent_and_heartbeat/consent_grant/paths/first_grant/request` |
| `POST /v1/consent/revoke` | `consent_revoke/paths/first_revoke/request` |
| `POST /v1/me/forget` | `statements/members.memberForget`, `statements/forget_log.appendForgetEvent` |
| `POST /v1/admin/members/remove` | `statements/members.memberForget`, `statements/forget_log.appendForgetEvent` |
| `POST /v1/admin/freeze` | `signed_writes/freeze/request` |
| `POST /v1/admin/unfreeze` | `signed_writes/unfreeze/request` |
| `POST /v1/verify/bnet/claim` | `signed_writes/approve/request`, `statements/members.characterClaimPut`, `statements/members.characterClaimDrop` |
| `POST /v1/verify/bnet/unlink` | `signed_writes/approve/request`, `statements/members.characterClaimForget` |
| `POST /v1/admin/characters/decide` | `signed_writes/approve/request`, `statements/members.characterClaimList`, `statements/members.characterClaimKey`, `statements/members.characterClaimDecide` |
| `POST /v1/verify/bnet/start` | `signed_writes/approve/request` |
| `GET /v1/verify/bnet/callback` | `statements/members.tombstoneAdd`, `statements/members.guildGet`, `statements/members.memberGet`, `statements/members.characterClaimList`, `statements/members.characterClaimKey`, `statements/members.characterClaimVerify`, `statements/members.characterClaimVerifyRejected`, `statements/members.auditInsert` |

The other verify routes are bounded or read only: `GET /v1/verify/bnet/begin` is admitted by the `oauth` limiter (its reservation is in the attack day), and `GET /v1/admin/characters` and `GET /v1/me/characters` are reads only.

**Battle.net calls.** Only `GET /v1/verify/bnet/callback` calls Battle.net: at most one token POST and one profile GET per request, counted as Workers subrequests against the 50-per-request limit (2 of 50). No other route calls Battle.net. A callback calls it only with a valid sealed state that has not been taken, and each state comes from one admitted begin, so Battle.net calls per day are bounded by the `oauth` day budget (20 per client, 1,000 per guild).

The operator's answers to a bad day are `HUB_UPLOAD_FREEZE` (MODULE rule 19), the per-guild freeze, and waiting for 00:00 UTC (docs/runbook.md, "Budget watch").

## 6. When a number changes

Any change to a day cap, a throttle, a trim cap, the rows a route reads or writes, or a Free limit redoes this page and `test/integration/budget.test.ts` together: regenerate `docs/budget-rows.json`, rerun the test, and copy its numbers here. Case e fails until they agree.
