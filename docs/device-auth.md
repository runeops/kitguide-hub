# Device auth: signed requests (the App-lane contract, H-04b)

How the Kitguide App signs requests to the hub, and what the hub promises in return. This is the signed-request half, plus the OAuth start routes (H-04c) and the OAuth callback that redeems the invite and issues the pairing code (H-04d). H-04e adds the pair route that turns the code into a device and `GET /v1/devices/me`, which tells a device its own status (below; the enroll half of the contract is summarised in "Enrollment end to end"). H-05b2 adds the upload route, `POST /v1/upload` ("Upload (H-05b2)"). H-05c adds the member's consent grant, `POST /v1/consent/grant` ("Consent grant (H-05c)"), and the heartbeat, `POST /v1/heartbeat` ("Heartbeat (H-05c)"). H-06a adds one no-query rule for every signed route ("No query string") and the member's own-data export, `GET /v1/me` ("My sharing (H-06a)"). H-06b adds the member's contact opt-ins and `discord_linked` to `GET /v1/me`, and the guild addon matrix, `GET /v1/guild/addons` ("Guild addon matrix (H-06b)"). H-07a adds the member's consent revoke, `POST /v1/consent/revoke` ("Consent revoke (H-07a)"), which turns one consent group off. H-07b adds leave-and-forget-me, `POST /v1/me/forget` ("Forget me (H-07b)"), and an officer's or owner's removal of a member, `POST /v1/admin/members/remove` ("Remove a member (H-07b)"): each forgets everything the hub holds of that member and returns a receipt. The App producer may turn on only after H-07b lands (Kitguide Lead Q2, 2026-12-06). There is no `/v1/meta` route here: the "meta" of a read is the metadata on each served value (source, observed_at, age, stale band, unknown with a reason); `/v1/meta` is H-08's. Auth is Discord `identify` + officer invite + per-device key, with no Cloudflare Access in v0 (RULINGS-2026-12-02 #1, KITGUIDE §4, D-025).

Source of truth: `src/auth/device-key.ts`, `src/routes/admin.ts`, member migration `0003_signed_writes.sql` (and for the starts `src/routes/enroll.ts`, migration `0004_oauth_start.sql`; for the callback `src/routes/oauth-callback.ts`, migration `0005_oauth_callback.sql`, tests `test/integration/oauth-callback.test.ts`). Tests: `test/unit/device-auth.test.ts`, `test/integration/signed-write-guard.test.ts`, `test/integration/signed-routes.test.ts`. Design: `docs/adr/0002-signed-writes.md`.

The Kitguide App lane agreed to this contract on 2026-12-03. Contract items are marked **(a)**, **(b)** and **(c)**.

## Device key

- **Type:** Ed25519. One key pair per App install. The private key never leaves the PC; store it in Windows Credential Manager (App lane), never in a file, log or share document.
- **Public key on the wire:** the raw 32 bytes, base64url without padding (43 characters).
- **Device id:** lowercase hex of the first 16 bytes of `SHA-256("kitguide-hub/device-id/v1\0" ‖ raw public key)` (32 hex characters). It is unique per guild, so one key is one device.
- **One active device per member.** Pairing a new device (H-04e) revokes the others. The App warns the member before pairing. A revoked or replaced device gets `auth_invalid`, including for a write already in flight.

## Signed requests

Headers on every signed request:

| Header | Value |
|---|---|
| `Kitguide-Guild` | guild id (32 lowercase hex) |
| `Kitguide-Device` | device id (32 lowercase hex) |
| `Kitguide-Timestamp` | epoch milliseconds, 13 decimal digits |
| `Kitguide-Signature` | Ed25519 signature of the canonical string, base64url (64 bytes) |

**Canonical string (KG-SIG-V1):** UTF-8, the seven lines below joined by `\n`, with no trailing newline:

```
KG-SIG-V1
<METHOD>                 e.g. POST
<PATH>                   the pathname exactly as sent, e.g. /v1/admin/approve (a signed request has no query)
<TIMESTAMP>              the Kitguide-Timestamp value
<GUILD ID>               the Kitguide-Guild value
<DEVICE ID>              the Kitguide-Device value
<BODY SHA-256>           lowercase hex SHA-256 of the exact body bytes (of the empty string if no body)
```

- **No query string** (H-06a): every signed route (the signed writes, the pair, `GET /v1/devices/me`, `GET /v1/me` and `GET /v1/guild/addons`) refuses any `?` in the request URL, a bare trailing `?` included, with `400 bad_request`. The hub checks this first, before it reads a header, the clock or the body, so nothing is recorded, reserved or written. The member and guild come only from the verified signer, never from a query. The unsigned OAuth start and callback are not signed requests and keep their own rules.
- **Clock window:** the timestamp must be within ±5 minutes of the hub's clock, edges included.
- **Body cap:** 4096 bytes on these routes, the consent grant and the heartbeat included (`413 body_too_large`); `POST /v1/upload` alone allows 262,144 (H-05b2).

### Timestamps are unique per device (b)

The hub accepts each device timestamp **once**, across **all** signed routes. The App:

- sends `max(now_ms, last_sent_ms + 1)`;
- persists `last_sent_ms` across restarts;
- serializes signed writes per device: one at a time, in timestamp order.

A second request with a timestamp the device already used gets `401 auth_replayed` and writes nothing, even if its method, path or body differ. Another device may use the same number.

### Each signed write is single use (a)

Every state-changing signed request is accepted **at most once**. The hub keeps a keyed hash of the canonical string, never the signature or body, for **at least 10 minutes** after accepting it (today 15: the full ±5 minute window plus a skew margin). The same signed bytes sent again, or several copies at once, write once. Every other copy gets `401 auth_replayed`, which is its own code: not `auth_stale`, not `auth_invalid`.

- **Lost response:** re-sign with a new timestamp. Never resend the same bytes; that is a replay, even when the first attempt's response was lost. For invites, the first code is gone: it is shown once and the hub keeps only its hash. Re-signing makes a second, separate invite.
- **Refused requests are not consumed.** If a signed write is refused (any code other than `auth_replayed`), nothing was stored. Sending the same bytes again gets the same refusal while the window lasts.
- **Authorization is re-checked inside the write.** The device, the member's status and role, and the guild's state are checked again in the same database transaction that writes. If any changed after the request was sent, nothing is written and the request gets `auth_invalid`, `member_suspended`, `forbidden_role` or `guild_frozen`.

Uploads add a per-device high-water mark (H-05b1, below): an upload whose timestamp is at or below the device's last **accepted upload**'s gets `401 auth_replayed`. It is in addition to these rules, not a replacement; rule (b) already satisfies it.

### Stale timestamps (c)

`401 auth_stale` carries the hub's `Date` header, so the App can measure its clock offset. It echoes nothing from the request. The body is exactly `{"ok":false,"error":"auth_stale"}`.

## Routes (H-04b)

| Route | Body | Who | Success |
|---|---|---|---|
| `POST /v1/admin/invites` | `{}` (member invite) or `{"role":"officer"}` | an active officer or owner; only the owner may invite an officer | `201 {"ok":true,"invite_id","invite_code","role","expires_at"}` |
| `POST /v1/admin/approve` | `{"member_id"}` | an active officer or owner | `200 {"ok":true,"member_id","status":"active"}` |
| `POST /v1/admin/freeze` | `{}` | an active officer or owner | `200 {"ok":true,"status":"frozen"}` |
| `POST /v1/admin/unfreeze` | `{}` | an active officer or owner | `200 {"ok":true,"status":"active"}` |

- **Invite:** single use, expires after 7 days. The code is returned once; the hub stores only a keyed hash. The officer sends the member the code and the guild id out of band. Enroll start (below) checks it; the callback (H-04d) redeems it.
- **Approve:** only a `pending` member becomes `active`. A member who is already active, suspended, or not in this guild is refused, and nothing is written. Two officers approving at once get one success and one `409 already_active`. The officer confirms out of band who they are approving.
- **Freeze and unfreeze** (hub-h-guild-freeze-routes): the guild is always the signer's own; the body is exactly `{}` (any key, `guild_id` included, is `400 bad_request`). One transaction writes one audit row (`guild_freeze` or `guild_unfreeze`: the officer's hub member id and the time, no subject) and the guild's status. A plain member is `403 forbidden_role`; a closed guild is `403 guild_closed` and never changes. A second freeze is `403 guild_frozen`, audited like any refused write (see "Freeze"); an unfreeze of an active guild is an audited `200` no-op. Neither route reads or changes `HUB_UPLOAD_FREEZE` or the signed config.

## Enroll and login start (H-04c)

Unsigned JSON routes. The member's **browser** sends the start, receives the cookie, then navigates to `authorize_url`; Discord's redirect brings it back to the callback (H-04d) with the same cookie. Source: `src/routes/enroll.ts`; design: `docs/adr/0002-signed-writes.md`, "H-04c".

| Route | Body | Success |
|---|---|---|
| `POST /v1/enroll/start` | `{"guild_id","invite_code","linked_roles"?}` | `200 {"ok":true,"authorize_url"}` + `Set-Cookie` |
| `POST /v1/login/start` | `{"guild_id","linked_roles"?}` | `200 {"ok":true,"authorize_url"}` + `Set-Cookie` |

- **Browser entry (hub-h-browser-begin):** `GET /v1/enroll/begin?guild_id=…&invite_code=…` and `GET /v1/login/begin?guild_id=…` run the same start (same limiter, same single state batch, no new write) and answer `302 Location: <authorize_url>` with the same `Set-Cookie`, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`; no body, no script, no CORS. Each query key is allowed once; any other key, `linked_roles` included, is `400 bad_request`, and so is a prefetch (`Sec-Purpose` or `Purpose` naming `prefetch`), refused before the start, so it reserves and stores nothing. `HEAD` and every method but `GET` are `405`. The App builds the URL and opens the system browser; the invite code is in that URL, so nobody shares or logs it, and the hub never logs, stores or echoes it. A forwarded link alone grants nothing: the cookie binds the state to the browser that followed it. Not yet verified against Discord (H-11).
- **Browser entry errors:** the start's own JSON (`{"ok":false,"error":"<code>"}`), or, when `Accept` prefers `text/html` as the callback's does, the callback's fixed-message page with the same status, headers and code (`src/callback-page.ts`); never a message built from the request.
- **Body:** at most 1024 bytes. Any other field, or `linked_roles` that is not a JSON boolean, is `400 bad_request`.
- **Scopes (D-025):** `identify`. Only `"linked_roles": true` adds `role_connections.write`. Nothing else can be asked for.
- **Invite:** enroll start checks the code (this guild's, unredeemed, unrevoked, and valid for longer than the state's 10 minutes) and does **not** redeem it. An invite with 10 minutes or less left gets `403 invite_invalid`: it cannot start an enrollment. Each failed code counts against the client (below). The check is made again inside the write, so an invite revoked or used at the same moment gets `403 invite_invalid` and nothing is stored.
- **State:** the `state` in `authorize_url` and the cookie `__Host-kg_oauth` (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`) belong together. The hub keeps only keyed hashes of both, for 10 minutes, and accepts each state once, from the browser holding that cookie. Do not log `authorize_url`.
- **Limits** (per client, per guild, per fixed 15-minute window starting at :00, :15, :30 and :45 UTC): 5 failed invite codes and 10 starts (enroll and login together) per client. The per-client limit is checked first, and an attempt over it is never counted, so one address cannot use up the guild's allowance for others. A client is one IPv4 address, or one IPv6 /64 (H-04e: every address in the same /64 counts as one client; an IPv4-mapped IPv6 address counts as its IPv4 address); requests with a missing or malformed address all count as one shared client. Guild-wide backstops: 250 failed codes and 500 starts (H-04d: 10x a 24-member guild's busiest enrollment window; were 50 and 100). **Daily start budget** (H-04d fixup 2): also at most 20 starts per client and 1,000 per guild per UTC day (00:00 to 00:00 UTC), enroll and login together; refused starts are not counted. Over a window limit: `429 rate_limited` with `Retry-After` set to the seconds left in the current window (1 to 900; H-04d: was always 900). Over a daily budget (this client's, or the guild's): `429 rate_limited` with `Retry-After` set to the seconds until the next 00:00 UTC (at least 1, up to 86,400). The App should show "try again later" and not retry before `Retry-After`; it cannot tell the two apart, and does not need to. Windows are fixed, so up to twice a window limit can pass across a window boundary (the daily budget still holds). A valid enroll start does not use a failed-invite slot. When the guild's daily budget turns starts away, the hub records it once that day in the guild's audit (the action and the time only).
- A frozen or closed guild refuses both starts.

## OAuth callback (H-04d)

Discord redirects the member's **browser** to `GET /v1/oauth/callback?code=…&state=…` with the `__Host-kg_oauth` cookie its start set. Source: `src/routes/oauth-callback.ts`; design: `docs/adr/0002-signed-writes.md`, "H-04d". This route answers JSON by default. With `Accept: text/html` (text/html's effective q above 0 and above `application/json`'s, each from the most specific matching media range: the type itself, else `type/*`, else `*/*`, RFC 9110 §12.5.1; ties, a `text/html` q of 0 and an unparseable header stay JSON) it answers a server-rendered page instead (`src/callback-page.ts`; Kitguide Lead ruling 2026-12-08 14:24 (Q3a)): the pairing code and its lifetime and nothing else (no member id, no status), no script, `Cache-Control: no-store`, the same CSP as the static pages. An error is then a page with the same status, headers and stable code and a fixed message, never a raw error message. The pairing code, the login limit (`429 login_throttled` with `Retry-After`) and the cookie clearing are the same in both modes. The static landing page (`web/oauth-callback/index.html`, `GET` and `HEAD` `/oauth-callback/`, `src/web.ts`) is separate and unchanged.

- **Success:** `200 {"ok":true,"member_id","pairing_code","status"}` with `Cache-Control: no-store`. `status` is `pending` after an enroll (an officer approves later) and the member's status (`pending` or `active`) after a login. With `Accept: text/html`: `200` with the page showing the pairing code only. Every response on this path, success or error, clears the cookie (`Set-Cookie: __Host-kg_oauth=; Max-Age=0; …`).
- **State:** accepted once, only with the cookie from the same start, within 10 minutes of the start. A state without its cookie (a forwarded link) or with another browser's is `400 oauth_state_invalid` and is not used up; the right browser can still finish. Once a state is accepted it is used up whatever happens next (Discord refusal, scope mismatch, any error): start again.
- **Enroll** (the start named an invite): redeems the invite and creates a `pending` member, in one transaction that re-checks the invite. An invite used, revoked or expired since the start gets `403 invite_invalid` and nothing is created. A Discord account already in this guild gets `409 already_enrolled` and the invite stays unused (the officer can give it to someone else).
- **Login** (no invite): issues a new pairing code for the Discord account's member, replacing any earlier code. Unknown account: `403 not_enrolled`; suspended: `403 member_suspended`.
- **Pairing code:** `XXXX-XXXX-XXXX`, Crockford base32 (`0-9`, `A-Z` without `I L O U`); the hub ignores case, spaces and dashes when it is typed. Single use, valid 10 minutes, one live code per member. Shown once, in this response (the JSON, or the page); the hub keeps only its keyed hash. The member types it into the App, which pairs its device key with it (H-04e). Do not log it.
- **Discord data (D-025):** by default the hub keeps only a keyed hash of the Discord user id, to recognise the member's next Discord login. Only when the start asked for `linked_roles: true` does it store the Discord id and the role-connection token, both encrypted, and record the `linked_role` opt-in (stoppable in one step).
- **Scopes:** Discord must grant exactly the scopes asked for, or the callback is `502 discord_scope_mismatch` and nothing is stored.
- **Guild:** a frozen or closed guild refuses both enroll and login (`403 guild_frozen` / `403 guild_closed`), also when it changed while the callback was in flight.
- **Login limit (H-10a):** at most 6 callback logins per member per UTC day. The seventh is `429 {"ok":false,"error":"login_throttled"}` with `Retry-After` = the seconds until 00:00 UTC (at least 1); it writes nothing and shows no pairing code. Per member (another member's logins are not affected); an enroll is not counted; a refusal before the write (bad state, suspended member, frozen or closed guild) is not counted.

## Device pairing (H-04e)

`POST /v1/devices/pair` with body `{"public_key","pairing_code"}` (exactly these two fields; at most 4096 bytes). It is a signed request (KG-SIG-V1, headers above) signed by the **new** device's key: `Kitguide-Device` is that key's device id, and `public_key` is the raw 32-byte key, base64url without padding. Source: `src/routes/pair.ts`; schema and guard: member migration `0006_device_pair.sql`; tests: `test/integration/pair.test.ts`.

- **Success:** `201 {"ok":true,"device_id","member_id","status"}` with `Cache-Control: no-store`. `status` is the member's (`pending` or `active`). The new device is the member's one active device: every other device of the member is revoked in the same transaction, so the member's other PC is signed out (it gets `401 auth_invalid` from then on, including for a write in flight).
- **One transaction.** Taking the code, revoking the other devices, adding the new device, recording the request and the audit row (`device_pair`: member and time only, no device id, code, key or address) happen together or not at all. The checks are made inside that transaction: the code is this guild's, live (within its 10 minutes), unused and still the member's current code; the member is `pending` or `active`; the guild is active; the key has never been used in this guild. A new login (which replaces the code) or a parallel pair with the same code at the same moment leaves exactly one winner; the other gets `403 pairing_invalid` and nothing is written.
- **Single use.** A code pairs one device once. Sending the pair again after a success (re-signed or not) gets `403 pairing_invalid` and creates nothing. **Lost 201:** do not pair again; ask `GET /v1/devices/me` (below) with the new key whether the device is paired. If the code is gone and the device is not paired, log in again for a new code.
- **Timestamps:** the pair request's `Kitguide-Timestamp` is the first on the new device's sequence (contract (b)); the hub records it like any signed write.
- **Limits** (per client as for the starts: an IPv4 address or an IPv6 /64; per guild as backstop): 5 failed pairs per client and 250 per guild per 15-minute window (a successful pair does not use a slot), and 20 pairs per client and 75 per guild per UTC day (every pair counts, successful or not). Why: a 24-member guild's busiest window is enrollment night, every member pairing once and mistyping once (25 failures), and the guild cap is 10x that; 75 a day is about 3 per member, and keeps 3 guilds' start and pair budgets, every attempt at its costliest path, within half the D1 Free daily writes (Kitguide Lead rulings 2026-12-03 9:35 and 9:59 PM CT; was 500, then 250). A pair counts in the UTC day it is sent, whenever its code was issued. Over a limit: `429 rate_limited` with `Retry-After` as for the starts (window: 1 to 900 seconds; day: up to 00:00 UTC). A full guild day budget is audited once that day (`pair_budget_exhausted`, time only). The App should show a `429` from pairing over the daily budget as "pairing is full for today, try again after <local time>", the local time computed from `Retry-After`.
- **Refusals:** frozen guild `403 guild_frozen`, closed `403 guild_closed` (not audited, like the starts), suspended member `403 member_suspended`, unknown/expired/used/replaced/other member's or other guild's code `403 pairing_invalid`, a key already used in this guild `409 device_key_reused`, a key that does not match `Kitguide-Device` or a bad signature `401 auth_invalid`.

## Device status (H-04e)

`GET /v1/devices/me`, no body, no query string. A signed request (KG-SIG-V1, headers above) by the device asking: the canonical string's method is `GET`, its path `/v1/devices/me`, and its body hash the SHA-256 of the empty string. Source: `src/routes/devices-me.ts`; tests: `test/integration/enroll-e2e.test.ts`.

| Case | Response |
|---|---|
| The device is paired and not revoked | `200 {"ok":true,"device":{"status":"active"},"member":{"status":"pending"\|"active"\|"suspended"}}` |
| The device was revoked (replaced by a newer pair) | `200 {"ok":true,"device":{"status":"revoked"}}` |
| The key was never paired in this guild, the guild id is another guild's, or the signature is bad | `401 auth_invalid` |
| Missing or malformed headers / timestamp outside ±5 minutes | `401 auth_missing` / `401 auth_stale` (with `Date`) |
| A query string or a body | `400 bad_request` |
| Another method | `405`, `Allow: GET` |

- **Only its own status.** Nothing about any other device or member, and no id, key, code, Discord ID or time. `Cache-Control: no-store`.
- **Revoked.** The hub checks the signature against the stored key even when the device is revoked, then says `revoked` (and nothing about the member). Signed writes from that device still get `401 auth_invalid`. The App on the replaced PC can tell the member "this PC was signed out because another PC was paired" and stop retrying.
- **Lost 201 after a pair.** Ask with the new key: `active` means the pair went through (keep the key, do not pair again); `401 auth_invalid` means it did not (if the code is still within its 10 minutes, pair again with it; otherwise log in again for a new code).
- **A read, not a write.** It records nothing: no replay row, no rate-limit slot. The ±5-minute window applies, but the same signed GET sent again inside it gets the same answer (not `auth_replayed`), and its timestamp is not used up for later writes. Keep the timestamp rule (b) anyway: send `max(now_ms, last_sent_ms + 1)` for every signed request.
- **Frozen or closed guild:** answered as usual.
- **Cost:** 2 rows read (active) or 1 (revoked), 0 written (`docs/budget-rows.json`, `device_me`).

## My sharing (H-06a)

`GET /v1/me`, no body, no query string: everything the hub holds that the member shares, so the App can show "what I share" exactly. A signed request (KG-SIG-V1, headers above) by the member's current device: the canonical string's method is `GET`, its path `/v1/me`, and its body hash the SHA-256 of the empty string. Source: `src/routes/me.ts` (`readMe`); tests: `test/integration/me.test.ts`, with the cross-tenant harness `test/helpers-isolation.ts`.

| Case | Response |
|---|---|
| The device is the member's current device | `200` with the member's own data (below) |
| Revoked or replaced device, a key never paired in this guild, another guild's id, a removed member, or a bad signature | `401 auth_invalid` (nothing about the member) |
| Missing or malformed headers / timestamp outside ±5 minutes | `401 auth_missing` / `401 auth_stale` (with `Date`) |
| The guild is closed | `403 guild_closed` |
| A query string | `400 bad_request` |
| Another method | `405`, `Allow: GET` |

- **Only the signer's own data.** The member and guild come only from the verified signer. No other member's rows and no other guild's rows, ever. No guild, member or device id, key, code, hash, Discord ID or raw stored row.
- **Who:** any current device of the member, whatever their status: `pending`, `active` and `suspended` members read their own data (it is theirs). A **frozen** guild still answers (a freeze refuses writes, not this read); a **closed** guild is `403 guild_closed`. A revoked device, or a member who was removed, gets `401 auth_invalid` from the next request on.
- **A read, not a write.** It records nothing (no replay row, no rate-limit slot), like `GET /v1/devices/me`: the same signed GET sent again inside its ±5-minute window gets the same answer. Keep timestamp rule (b) anyway. `Cache-Control: no-store`.

**Success:** `200`, the hub's one clock reading for the request as `served_at` (every age is measured from it):

```
{"ok":true,"served_at":1800007200000,
 "member":{"status":"active","role":"member"},
 "discord_linked":false,
 "sections":[{"kind":"addons.inventory","consent_group":"addons.inventory","audience":"guild",
   "catalog_version":1,"section_version":1,
   "source":"addon_files","confidence":"verified","observed_at":"2027-01-15T07:00:00.123456789Z","age_ms":10799877,
   "received_at":1800000000000,"refreshed_at":1800000000000,"stale_band":"fresh","expires_at":1802592000000,
   "data":{"entries":[{"family":"sample-raid-timers","version":"10.2.15","managed":true,"forever_compatible":true}]}}],
 "consents":[{"consent_group":"addons.inventory","audience":"guild","catalog_version":1,"section_version":1,"granted_at":1800000000000}],
 "contact":[{"kind":"board","opted_in_at":1800000000000,"stopped_at":null},
   {"kind":"dm_weekly_recap","opted_in_at":1800000000000,"stopped_at":1800003600000}]}
```

- **`sections`:** the member's **live, covered** sections only, sorted by `kind`: unexpired, and under an active consent for the same group and versions. An expired section is not there at all (it is never shown as `0` or as an empty copy); a section whose consent was revoked is gone. An empty list means the hub holds no shared section for the member.
- **Catalog fields only.** Each section is served through its catalog section (`formats/guildhub/v1/catalog.json`): a stored key outside the catalog is never served. `source`, `confidence` and `observed_at` (the stamp exactly as uploaded) are the section's own catalog fields; `data` holds its other catalog fields (catalog v1: `entries`; `core_revision` and `result` for `core.confirmation`). Unknown values stay `null` with their catalog reason (`version_unknown_reason`, `unknown_reason`), never `0` or `false`.
- **Age and staleness.** `age_ms` is `served_at` minus `observed_at` (how old the observation is; never below 0). `stale_band` is measured from `refreshed_at`, the section's last upload or heartbeat (never null; the schema holds it at or after `received_at`): `fresh` up to 24 hours, `aging` up to 7 days, `stale` after that (edges inclusive). A heartbeat refreshes the band without making the observation younger. Sections are deleted 30 days after the last upload or heartbeat (`expires_at`).
- **Unknown with a reason.** If a stored section's kind or versions are not in the hub's current catalog, or its stored copy does not fit them, `source`, `confidence` and `data` are `null` and `unknown_reason` says why (`not_in_catalog`, `unreadable`); `observed_at` is then the stored stamp at millisecond precision. The hub never guesses a value.
- **`consents`:** the member's active consent grants (revoked ones are left out), sorted by `consent_group`: the hub's own records, stamped by the hub clock (`granted_at`).
- **`member`:** the member's own status and role.
- **`contact`** (H-06b): the member's contact opt-ins (D-025), one per kind, sorted by `kind`, **stopped ones included**: `kind` (`board`, `linked_role`, `dm_weekly_recap`, `dm_raid_ready`), `opted_in_at` and `stopped_at` (`null` while the opt-in stands; set once the member stopped that kind). Exactly these three keys; an empty list means no opt-in was ever made.
- **`discord_linked`** (H-06b): `true` when the hub holds the member's Discord ID (stored only encrypted, D-025), else `false`. A boolean only: the hub reads it as a 0/1 count, so the ID, its keyed hash, its ciphertext and the linked-role token never enter this response, an error or a log, in any encoding (`test/integration/me.test.ts` checks the body and headers against seeded fixture values as text, hex, base64 and base64url).
- **Cost:** 7 rows read with one section, 4 with none, 1 for a revoked device; 0 written (`docs/budget-rows.json`, `me`).

## Guild addon matrix (H-06b)

`GET /v1/guild/addons`, no body, no query string: the shared addon sections of the member's guild, one entry per member who shares, so the App can show the guild's addons side by side. A signed request (KG-SIG-V1) by the member's current device: method `GET`, path `/v1/guild/addons`, body hash the SHA-256 of the empty string. Source: `src/routes/read.ts` (`readGuildAddons`, `audienceVisible`, `visibleCatalog`); tests: `test/integration/guild-addons.test.ts` with the cross-tenant harness `test/helpers-isolation.ts`, and `test/unit/audience.test.ts`.

| Case | Response |
|---|---|
| An active member, officer or owner (active or frozen guild) | `200` with the matrix (below) |
| Revoked or replaced device, a key never paired in this guild, another guild's id, a guild header that does not match the signature, a removed member, or a bad signature | `401 auth_invalid` (nothing about any member) |
| Missing or malformed headers / timestamp outside ±5 minutes | `401 auth_missing` / `401 auth_stale` (with `Date`) |
| The guild is closed | `403 guild_closed` |
| The member is pending / suspended | `403 member_pending` / `403 member_suspended` |
| A query string | `400 bad_request` |
| Another method | `405`, `Allow: GET` |

- **Only the signer's guild.** The guild comes only from the verified signer. No row of another guild, ever. A **frozen** guild still answers (a freeze refuses writes, not this read).
- **Who is listed (sharers only).** A member is listed only when they are an **active** member of the guild with at least one **live, covered** section (unexpired, under an active consent for the same group and versions) of a kind the viewer may see. Everyone else is simply not there: a member who never shared, whose consent was revoked, whose section expired, who is pending or suspended, or who was removed. There is no stub, no "not sharing" flag and no count ("N of M" and coverage are out of scope until D-026). An empty `sharers` list means nobody in the guild shares anything the viewer may see.
- **Who sees what (catalog audience).** Each catalog section and each of its fields has an audience. `guild` is seen by members, officers and owners; `officers` by officers and owners only; `hub` and `self` (the member's own reads only) are never shown to other members, and an audience the hub does not know is seen by nobody. A section the viewer may not see is left out (and a member who shares only such sections is not listed); a field the viewer may not see is left out of `data`, with everything under it. Catalog v1 has two sections: `addons.inventory`, every field of it `guild`, so today every viewer sees the same rows; and `core.confirmation`, audience `self`, which the matrix never lists for any role.
- **How a sharer is named.** By `member_id`, the hub's opaque id for the member in this guild (the same id the hub uses everywhere else; no name). `is_self` marks the viewer's own entry. Never a guild id, device id, key, code, hash or Discord ID.
- **A read, not a write.** It records nothing (no replay row, no rate-limit slot): the same signed GET sent again inside its ±5-minute window gets the same answer. `Cache-Control: no-store`.

**Success:** `200`, the hub's one clock reading for the request as `served_at`:

```
{"ok":true,"served_at":1800007200000,
 "viewer":{"role":"officer"},
 "sharers":[{"member_id":"0f1e2d3c4b5a69788796a5b4c3d2e1f0","is_self":false,
   "sections":[{"kind":"addons.inventory","consent_group":"addons.inventory","audience":"guild",
     "catalog_version":1,"section_version":1,
     "source":"addon_files","confidence":"verified","observed_at":"2027-01-15T07:00:00.123456789Z","age_ms":10799877,
     "received_at":1800000000000,"refreshed_at":1800000000000,"stale_band":"fresh","expires_at":1802592000000,
     "data":{"entries":[{"family":"sample-raid-timers","version":"10.2.15","managed":true,"forever_compatible":true}]}}]}]}
```

- **`sharers`:** sorted by `member_id`; each sharer's `sections` sorted by `kind`. Each section has exactly the shape and rules of a `GET /v1/me` section (catalog fields only; `source`, `confidence`, `observed_at`; `age_ms` from `observed_at`; `stale_band` from `refreshed_at`: `fresh` up to 24 hours, `aging` up to 7 days, `stale` after; gone at expiry, never `0`; unknown values `null` with their reason; a stored copy that does not fit its catalog section is `null` with `unknown_reason`), cut to the fields the viewer may see.
- **`viewer`:** the viewer's own role (it decides which audiences they see).
- **Size:** no pagination. The route reads the guild's active members once and then makes one section read per matrix kind (the catalog kinds the viewer's role may see, each a bound `kind`; a kind outside the viewer's view is never read or counted). Each read is capped at 1,000 rows (`MATRIX_LIMIT`, the tenant layer's maximum), far above a G1 guild (one matrix kind, a few dozen members at most). If any read returns 1,000 rows, the hub answers `500 matrix_too_large` rather than a list that might omit a live sharer.
- **Cost:** 4 SELECTs plus one per matrix kind (5 for catalog v1), 0 rows written. Rows read grow with the guild: one per member row and one per live, covered section, plus the signer's pre-reads (22 for a 6-member guild where 5 share, 11 where nobody shares; 3 for a pending viewer, 1 for a revoked device: `docs/budget-rows.json`, `guild_addons`).

## Upload (H-05b2)

`POST /v1/upload`, a signed request (KG-SIG-V1, headers above) whose body is one `guildhub-share` v1 document (`formats/guildhub/v1/`, catalog v1: two section kinds, `addons.inventory` and `core.confirmation`; `core.confirmation` has audience `self`, so only the member's own `GET /v1/me` and `/kit` serve it). Source: `src/routes/upload.ts` (`uploadShare`, over H-05b1's `commitUpload`); schema and triggers: member migration `0007_upload.sql`; tests: `test/integration/upload.test.ts`, `test/integration/upload-transaction.test.ts`; design: `docs/adr/0002-signed-writes.md`, "H-05b1" and "H-05b2".

**App note.** An upload needs the member's active consent for the section's consent group at the catalog and section versions. The member grants it with `POST /v1/consent/grant` (H-05c, below); grant then upload works end to end. The App's producer still stays **off** until H-07b (leave-and-forget) lands: the revoke (H-07a, below) has shipped, but revoke alone does not let a member leave and forget their data (Kitguide Lead, 2026-12-06).

- **Who:** an `active` member's current device, in an `active` guild. The member and guild come **only** from the verified signer (`Kitguide-Guild`, `Kitguide-Device`): no body field, path or query names them. A query string is `400 bad_request`.
- **Body:** the exact document bytes, at most **262,144** bytes (the catalog's `max_bytes`; `413 body_too_large` before anything is parsed). Every other signed route keeps 4,096. The hub stores the validator's parsed section re-serialized, never the request bytes. It does not log the body.
- **Stamps:** `generated_at` and every `sections[].observed_at` are RFC 3339 UTC with 0-9 fractional digits and are held exactly (H-05a). Each must be at or after `2026-01-01T00:00:00Z` and at most 10 minutes after the hub's clock, at full precision: exactly 10 minutes is accepted, 1 ns later is `422 future_stamp`; a stamp before 2026 is `422 implausible_stamp`. The hub reads its clock once per request; every check and stored time uses that one reading.
- **Consent:** each section needs the member's active consent for its group at catalog version 1 and its section version. If any section is not covered, the **whole** upload is refused (`403 consent_required`) and nothing is stored.
- **One upload per member per 15 minutes** (the slot is shared with the heartbeat, `POST /v1/heartbeat`, H-05c: a heartbeat that took the slot throttles an upload in it). Too soon: `429 upload_throttled` with `Retry-After` = the whole seconds until the slot ends (an integer, 1 to 900). Exactly 15 minutes after the last accepted upload is allowed. Wait for `Retry-After`; re-signing sooner gets the same answer.
- **Latest only, newest wins.** The hub keeps one row per member and section kind. A section whose `observed_at` is newer than or equal to the stored one replaces it (`stored`). An older one leaves the stored row's data as it is and only renews its expiry (`kept_newer`). An expired stored row never blocks. Rows expire 30 days after the last accepted upload or heartbeat.

**Check order** (pinned by test; the first that applies answers): request checks (`400 bad_request` for a query string; `401 auth_missing`, `auth_stale`, `413 body_too_large`, `401 auth_invalid`), then (1) replay: `401 auth_replayed` (these bytes or this device timestamp already accepted, or a timestamp at or below the device's last accepted upload's), never audited, even in a frozen guild (also when the guild or member changes while the request is in flight: the hub checks replay first inside the write too); (2) the guard: `403 guild_closed`, `403 guild_frozen` (audited), `403 member_pending`, `403 member_suspended`; (3) the document: `422 invalid_share`; (4) the stamps: `422 implausible_stamp` / `422 future_stamp`, `generated_at` first; (5) consent: `403 consent_required`; (6) the slot: `429 upload_throttled`.

**Success:** `200` with `Cache-Control: no-store`:

```
{"ok":true,"received_at":1800000000000,"sections":[{"kind":"addons.inventory","result":"stored","expires_at":1802592000000}]}
```

- `received_at`: the hub's clock reading for this request (epoch ms).
- `sections`: one entry per section sent, in order. `result` is `stored` (the hub now holds this upload's section) or `kept_newer` (a newer section stayed; only its expiry was renewed). There is no other result.
- `expires_at`: the expiry the hub now holds for that section (epoch ms), read back in the same transaction; today always `received_at` + 30 days, for both results.

**Refusals:** `{"ok":false,"error":"<code>"}`; `invalid_share` adds the validator's reasons, codes and JSON Pointers only, never a value from the document:

```
{"ok":false,"error":"invalid_share","reasons":[{"code":"unknown_field","path":""}]}
```

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | A query string |
| 401 | `auth_missing` / `auth_stale` / `auth_invalid` | As for every signed request |
| 401 | `auth_replayed` | These bytes, or this device timestamp, were already accepted; or the timestamp is at or below the device's last accepted upload's |
| 403 | `guild_closed` / `guild_frozen` / `member_pending` / `member_suspended` | The guard (re-checked inside the write) |
| 413 | `body_too_large` | Over 262,144 bytes |
| 422 | `invalid_share` | Any H-02 reason (a wrong format family, including the Waypoint exchange family as `wrong_family`; an unknown field, kind or version; a canary; free text; a pattern, enum or type mismatch; duplicates) |
| 422 | `implausible_stamp` / `future_stamp` | A stamp before 2026, or more than 10 minutes ahead of the hub |
| 403 | `consent_required` | A section without active consent at its versions; nothing stored |
| 429 | `upload_throttled` | Less than 15 minutes since the member's last accepted upload or heartbeat; `Retry-After` |

- **Refused uploads are not consumed.** A refusal stores nothing: no replay row, no upload mark, no slot, no section. The same bytes sent again get the same refusal while they are inside their ±5-minute window; a throttled upload may be sent again unchanged once `Retry-After` has passed, if still inside its window. Re-sign otherwise.
- **Frozen guild:** refused uploads are audited at most once per device per 15-minute window of the hub clock (see "Freeze").
- **Lost 200:** do not resend the same bytes (contract (a)). Re-sign the document with a new timestamp; until the slot ends that answers `429 upload_throttled` (which itself tells the App the lost upload was accepted, since a refused one takes no slot), and after `Retry-After` it is a normal upload. Newest wins makes the repeat harmless.

## Consent grant (H-05c)

`POST /v1/consent/grant`, a signed request (KG-SIG-V1, headers above) by which a member opts in to sharing one catalog consent group (KITGUIDE §2: opt-in). Source: `src/routes/consent.ts` (`grantConsent`); tests: `test/integration/consent-heartbeat.test.ts`. `POST /v1/consent/revoke` ("Consent revoke (H-07a)", below) turns a group off again.

**App note.** Grant then upload now works end to end, and so does revoke (H-07a). The App's producer stays **off** until H-07b (leave-and-forget) lands, not merely until revoke: a member must be able to leave and have all their data forgotten before the App starts sharing (Kitguide Lead, 2026-12-06). Show the member what the group shares (the catalog's labels) before they grant (MODULE rule 7: previewed).

- **Who:** an `active` member (any role) of an `active` guild, for **their own** consent only. The member and guild come only from the verified signer; no body field, path or query names them. Any `?` in the URL, a bare trailing one included, is `400 bad_request`.
- **Body:** exactly these three keys, at most 4,096 bytes:

```
{"consent_group":"addons.inventory","catalog_version":1,"section_version":1}
```

- **Current versions only.** `consent_group` must be a group the hub's catalog names (catalog v1: `addons.inventory`, audience `guild`; `core.confirmation`, audience `self`), `catalog_version` the hub's current catalog version (1) and `section_version` that group's current section version (1). The audience is the catalog's for the group (`guild` or `self`), never the body's. An unknown group is `422 unknown_consent_group`; any other version is `409 consent_version_mismatch` (the App's catalog and the hub's differ: update before granting). A malformed body, a missing or extra key, a non-string group or a non-integer version is `400 bad_request`.
- **Re-grant.** Granting a group again at the current versions succeeds, keeps the member's stored sections of that group, and clears an earlier revoke. Each accepted grant is audited once as `consent_grant` (action, the member as actor and subject, time; no device id or body).
- **Frozen guild:** `403 guild_frozen`, audited once per distinct signed request (see "Freeze").

**Check order** (pinned by test; the first that applies answers): request checks (`400 bad_request` for a query string; `401 auth_missing`, `auth_stale`, `413 body_too_large`, `401 auth_invalid`), then (1) replay: `401 auth_replayed`, never audited; (2) the guard: `403 guild_closed`, `403 guild_frozen` (audited), `403 member_pending`, `403 member_suspended`; (3) the body: `400 bad_request`, `422 unknown_consent_group`, `409 consent_version_mismatch`. A body refusal is answered only after the hub has let replay and the guard answer (a probe that writes nothing).

**Success:** `200` with `Cache-Control: no-store`; catalog values and the hub's clock reading for this request only:

```
{"ok":true,"consent_group":"addons.inventory","audience":"guild","catalog_version":1,"section_version":1,"granted_at":1800000000000}
```

- **Refused grants are not consumed.** A refusal writes nothing (a freeze's audit aside); the same bytes get the same refusal inside their window. A lost `200`: re-sign with a new timestamp; a re-grant is harmless.
- **Cost:** a first grant writes 7 rows, a re-grant 6; refusals 0 (`docs/budget-rows.json`, `consent_and_heartbeat`).

## Consent revoke (H-07a)

`POST /v1/consent/revoke`, a signed request (KG-SIG-V1, headers above) by which a member turns one of their own consent groups off (KITGUIDE §2: revocable; MODULE rule 12). Source: `src/routes/consent.ts` (`revokeConsent`); forget_log writer `src/forget/log.ts`, forget_log migration `0002_consent_group.sql`; verifier `src/forget/verify.ts` (`verifyGroupOff`); tests: `test/integration/consent-revoke.test.ts`, `test/integration/forget-log.test.ts`, `test/integration/forget-verify.test.ts`.

**App note.** The App's producer stays **off** until H-07b (leave-and-forget, "Forget me (H-07b)" below) lands, not merely until this revoke: revoke turns one group off, but a member must also be able to leave and have all their data forgotten before the App starts sharing (Kitguide Lead, 2026-12-06). Show the member what turning the group off removes (the group's shared sections, from the hub, at once) before they confirm.

- **Who:** an `active` member (any role) of an `active` guild, for **their own** consent only: the same requirements as the grant. The member and guild come only from the verified signer; no body field, path or query names them. Any `?` in the URL, a bare trailing one included, is `400 bad_request`.
- **Body:** the grant's body, exactly these three keys, at most 4,096 bytes, at the current versions (the same checks and codes as the grant: `400 bad_request`, `422 unknown_consent_group`, `409 consent_version_mismatch`):

```
{"consent_group":"addons.inventory","catalog_version":1,"section_version":1}
```

- **What it does.** In one transaction: the member's consent row for the group is marked revoked (the row stays, with `revoked_at`), and every section the member stored in that group is deleted in the same statement (member migration 0002's trigger). Nothing else of the member is touched: the member row, devices, other groups' consents and sections, contact opt-ins, the Discord ID and linked-role connection all stay. The revoke is audited once as `consent_revoke` (action, the member as actor and subject, time; no device id or body). The stored row is revoked whatever versions it was granted at.
- **forget_log (write order; Kitguide Lead option B).** The hub's separate `forget_log` database and the member database share no transaction, so the revoke writes in this order. Every event holds the action, the consent group, the time, its own receipt id and keyed hashes of the guild and member ids (never a raw hub id, device id or Discord ID).
  1. After replay and the guard have answered (a probe that writes nothing), the hub looks up the latest forget_log event for this member and group (a read only, by the keyed hashes and the consent group) and appends `requested`, unless that latest event is already a `requested` (a retry after a failed transaction: no second `requested`). If this append fails: `500 internal_error`, nothing else changed, the group stays on.
  2. The member-database transaction above. If it fails: `500 internal_error`, the group stays on, forget_log holds `requested`. A retry (re-signed) finishes the revoke and appends `completed` once.
  3. After that transaction commits: append `completed` (a different receipt id). Its receipt id is the one the `200` returns. If this append fails: `500 internal_error`, the group is already off, forget_log holds `requested` and no `completed`. A retry is the already-revoked `200`, which appends the missing `completed`.

  An orphan `requested` that no retry finishes is left to H-07c's replay (the hub's scheduled job, every 15 minutes), which applies the group-off and appends the one missing `completed` only once that `requested` is older than a 15-minute grace window (so it never races a revoke in flight). A group the member granted again after asking to turn it off is the member's newer choice: replay leaves it on.
- **After a restore (H-07c).** If the hub's database is ever restored from a backup, a group you turned off can come back until replay. The hub stays closed until replay has turned it off again and the forget verifier is clean (`docs/restore-policy.md`). No wire change: this route's requests and responses are as above.
- **Not granted.** A group the member never granted is `404 consent_not_granted`; nothing is written.
- **Already revoked.** Revoking a group that is already off is a `200`: no receipt, no audit row, nothing written to the member database (see below). It reads forget_log once: if the latest event for this member and group is not `completed` (an earlier revoke failed after the group went off, or there is no event), it appends exactly one `completed`; once the cycle has its `completed`, nothing is written. A revoke that loses a race to a concurrent one (its transaction changes nothing) answers the same way, with the same check. It is not consumed: the same bytes get the same answer inside their window.
- **Frozen guild:** `403 guild_frozen`, audited once per distinct signed request (see "Freeze"); the group stays on. A **closed** guild is `403 guild_closed`; a pending or suspended member gets `403 member_pending` / `403 member_suspended`.
- **No forget_log binding:** `503 hub_not_configured`, before anything is read or written.

**Check order** (pinned by test; the first that applies answers): `503 hub_not_configured` (no forget_log binding); request checks (`400 bad_request` for a query string; `401 auth_missing`, `auth_stale`, `413 body_too_large`, `401 auth_invalid`), then (1) replay: `401 auth_replayed`, never audited (a replay of an accepted revoke is `auth_replayed`, never the already-revoked `200`); (2) the guard: `403 guild_closed`, `403 guild_frozen` (audited), `403 member_pending`, `403 member_suspended`; (3) the body: `400 bad_request`, `422 unknown_consent_group`, `409 consent_version_mismatch`; (4) the member's consent: `404 consent_not_granted`, or the already-revoked `200`. Steps (3) and (4) are answered only after the hub has let replay and the guard answer (a probe that writes nothing).

**Success:** `200` with `Cache-Control: no-store`; the catalog key, a receipt id (32 lowercase hex, fresh per revoke, the id of the forget_log `completed` event) and the hub's clock reading for this request. No member data: no hub, device or Discord id, no hash.

```
{"ok":true,"consent_group":"addons.inventory","receipt_id":"<32 lowercase hex>","revoked_at":1800000000000}
```

**Already revoked:** `200`, nothing written to the member database (at most one `completed` heal on forget_log):

```
{"ok":true,"consent_group":"addons.inventory","already_revoked":true}
```

- **A lost `200`, or a `500`:** re-sign with a new timestamp. If the group is off, the answer is the already-revoked `200` (the receipt id is not sent again); if it is still on, the retry revokes it. Either way forget_log ends with one `requested` and one `completed` for that revoke. Granting the group again later works as before (a new grant, then a new revoke: a new `requested`, a new `completed` and a new receipt).
- **Cost:** a revoke with one section in the group writes 7 rows to the member D1 (the section delete included) and 6 to forget_log (two events and their indexes), and reads forget_log once; already revoked (with its `completed` in place) reads forget_log once and writes 0 to either D1; never granted and every refusal write 0 to either D1, but a frozen guild's audit (4) (`docs/budget-rows.json`, `consent_revoke`).

## Heartbeat (H-05c)

`POST /v1/heartbeat`, a signed request with **no body** (the canonical string's body hash is the SHA-256 of the empty string). It keeps the member's shared sections from expiring without a re-upload (RULINGS #3: rows expire 30 days after the last upload or heartbeat). Source: `src/routes/heartbeat.ts` (`postHeartbeat`, over H-05b1's `commitHeartbeat` in `src/routes/upload.ts`); tests: `test/integration/consent-heartbeat.test.ts`, `test/integration/upload-transaction.test.ts`.

- **Who:** an `active` member's current device in an `active` guild; only the signer's own rows. Any `?` in the URL, a bare trailing one included, is `400 bad_request`. Any body byte (`{}` included) is `400 bad_request`; over 4,096 bytes is `413 body_too_large`.
- **The shared slot.** A member has one 15-minute slot, shared by uploads and heartbeats: one upload **or** heartbeat per slot. An accepted upload is its slot's heartbeat. A heartbeat in a **free** slot takes it and moves the expiry of the member's **live, covered** sections to the hub's clock + 30 days; an expired section, a section whose consent was revoked and a section at versions no active consent covers are never extended. A heartbeat that took the slot throttles an upload in that slot (`429 upload_throttled` on the upload, with `Retry-After`).
- **Used slot: a no-op.** A heartbeat in a slot an upload or heartbeat already took is a `200` success that writes nothing, never `429`. It is **not consumed**: the same bytes get the same no-op while the slot lasts, and may take the slot once it frees if still inside their ±5-minute window (then they replay as `auth_replayed`). Heartbeat at most once per 15 minutes; more often only returns the no-op.

**Check order** (the first that applies answers): request checks (`400 bad_request` for a query string; `401 auth_missing`, `auth_stale`, `413 body_too_large`, `401 auth_invalid`), then (1) replay: `401 auth_replayed` (these bytes or this device timestamp already accepted), never audited; (2) the guard: `403 guild_closed`, `403 guild_frozen` (audited at most once per device per 15-minute window, shared with uploads), `403 member_pending`, `403 member_suspended`; (3) a body: `400 bad_request`; (4) the slot: taken, or the no-op.

**Success:** `200` with `Cache-Control: no-store`, one of:

```
{"ok":true,"slot_taken":true}
{"ok":true,"slot_taken":false}
```

- `slot_taken: true`: this heartbeat took the member's slot and refreshed whatever live, covered sections the member has (possibly none).
- `slot_taken: false`: the slot was already taken (by an upload or a heartbeat); nothing was written. Try again after the slot ends; it is never `429`.
- **Cost:** a free slot writes 6 rows with one live section; a used slot 0; a frozen guild's first refusal in a window 4, later ones 0 (`docs/budget-rows.json`, `consent_and_heartbeat`).

## Forget me (H-07b)

`POST /v1/me/forget`, a signed request (KG-SIG-V1, headers above; action `self_forget`) by which a member leaves and has everything the hub holds of them forgotten (KITGUIDE §2; MODULE rule 12; D-025). Source: `src/routes/forget.ts` (`forgetMe`), the forget calls `src/forget/member.ts`, forget_log `src/forget/log.ts` (`latestMemberEvent`), member migration `0008_forget_guard_v2.sql`; verifier `src/forget/verify.ts` (`verifyMemberForgotten`); tests: `test/integration/forget.test.ts`, `test/unit/forget-member.test.ts`, `test/integration/signed-write-schema.test.ts`.

**App note.** The App producer may turn on only after H-07b lands (Kitguide Lead Q2, 2026-12-06): from then on a member can always leave. Before the member confirms, show what goes: every shared section, consent, contact opt-in, device and the Discord link, at once and for good; this device stops working. Copies already posted to Discord are not recalled by the hub.

- **Who:** the signer, for **themselves** only: an `active`, `pending` or `suspended` member of any role, in an `active`, `frozen` **or `closed`** guild. It is the one signed write a closed guild accepts (the request_nonce guard v2, member migration 0008, Kitguide Lead ruling 2026-12-03 1:39 PM CT), and one of the two a frozen guild accepts. The member and guild come only from the verified signer. Any `?` in the URL is `400 bad_request`. A revoked or unknown device is `401 auth_invalid`.
- **Body:** exactly the empty JSON object `{}` (anything else, an empty body included, is `400 bad_request`; never echoed); at most 4,096 bytes.
- **What it deletes (one transaction).** Every row that names the member in the member database: the member row with its encrypted Discord ID, its keyed lookup and login hashes and the encrypted linked-role connection; every device and replay row; every consent and shared section; every contact opt-in; a pairing code; invites the member created (live ones stop working) or redeemed; and every audit row naming the member as actor or subject. The walk covers every table the forget manifest lists (`src/forget/manifest.ts`); `verifyMemberForgotten` finds nothing of the member afterwards.
- **What stays.** One tombstone: kind `member`, a keyed hash of the member id (never the raw id), created at the request's clock reading and expiring **30 days** later (`RETENTION_MS`). One audit row `forget_complete` with no actor and no subject (the action and the time only). The guild row: a last owner may forget themselves; the guild stays, with no member data (there is no close-guild route). The forget_log events below, which hold keyed hashes only.
- **forget_log (write order; Kitguide Lead option B, strict write-ahead).** Every event holds the action, the time, its own receipt id, a null consent group (a full-member forget) and keyed hashes of the guild and member ids. The forget_log database and the member database share no transaction, so the forget writes in the consent revoke's order: `requested`, the member-database transaction, then `completed`.
  1. After replay and the guard have answered (a probe that writes nothing) and the body is checked, the hub reads the member's latest full-member event (by the keyed hashes only, once) and appends `requested`, unless that latest event already is a `requested` (a retry after a failed transaction: no second `requested`) or a `completed`. If this append fails: `500 internal_error`, nothing else changed.
  2. The member-database transaction above. If it fails: `500 internal_error`, the member is intact and the device still works; forget_log holds one `requested` and no `completed`. A retry (re-signed) appends no second `requested`, runs the transaction again, appends `completed` once and answers `200` with that receipt id.
  3. Only after that transaction commits: append `completed` (a different receipt id). Its receipt id is the one the `200` returns. If this append fails: `500 internal_error`, and the member's data is **already gone**: forget_log holds `requested` and no `completed`. The device went with the transaction, so a retry is `401 auth_invalid` (as for any unknown device) and confirms nothing; it cannot finish the log, and the member is not asked to. An officer or owner removing that member id gets `404 member_not_found`, which appends the missing `completed` once.

  An orphan `requested` after a committed transaction is only a gap in the log: the data is already gone, and replay cannot find it (it starts from the members still present, and this one is not). H-07c's replay (the hub's scheduled job, every 15 minutes) finishes an orphan `requested` whose member is still present (its transaction never committed, or was refused, and nobody retried): once that `requested` is older than a 15-minute grace window, so it never races a forget still in flight, it forgets the member and appends the one missing `completed`. The same holds for a consent revoke's orphan `requested`.
- **After a restore (H-07c).** If the hub's database is ever restored from a backup, a forgotten member can come back until replay. Replay forgets them again at once (a completed forget has no grace window), and the hub stays closed until the forget verifier is clean (`docs/restore-policy.md`). No wire change: these routes' requests and responses are as above.

**Check order:** `503 hub_not_configured` (no forget_log binding); request checks (`400 bad_request` for a query string; `401 auth_missing`, `auth_stale`, `413 body_too_large`, `401 auth_invalid`); (1) replay: `401 auth_replayed`, never audited; (2) the guard: `403 member_pending` / `403 member_suspended` never apply here; a frozen or closed guild passes; (3) the body: `400 bad_request`.

**Success:** `200` with `Content-Type: application/json` and `Cache-Control: no-store`. The receipt: the kind, a receipt id (32 lowercase hex, the id of the forget_log `completed` event appended after the transaction committed: fresh per forget) and the hub's clock reading for this request (when the transaction ran). No member, guild, device or Discord id, no hash of one, no section body.

```
{"ok":true,"kind":"self_forget","receipt_id":"<32 lowercase hex>","at":1800000000000}
```

- **The receipt is not signed.** The hub holds no signing key (RULINGS #1 and #2): this JSON is the receipt. The owner's signed offline export is the restore fallback if forget_log is ever damaged; these routes do not mint it.
- **After a forget.** Every signed request from the member's old device, a replay of the forget itself included, is `401 auth_invalid`, exactly as for a device the hub never knew. Other members' `GET /v1/me` and `GET /v1/guild/addons` show nothing of the member. To come back, the member enrolls again (a new invite, a new member id).
- **Cost:** reads forget_log once and writes two events to it (`completed` only on a retry after a failed transaction); one member-database transaction whose rows written grow with what the member held (each deleted row and its index entries), plus the tombstone and the audit row. Per-statement figures: `docs/budget-rows.json`, `statements` (`members.*Forget`).

## Remove a member (H-07b)

`POST /v1/admin/members/remove`, a signed request (action `member_remove`) by which an officer or owner forgets another member of the same guild, exactly as "Forget me" forgets the signer. Source: `src/routes/forget.ts` (`removeMember`); the rank rule's in-transaction check: member migration `0008_forget_guard_v2.sql` (`audit_member_remove_guard_v1`); tests: `test/integration/forget.test.ts`.

- **Who:** an `active` officer or owner of an `active` guild (`403 forbidden_role` for a plain member; `403 guild_frozen`, audited, and `403 guild_closed` as for any write: only self-forget passes a closed guild).
- **Body:** exactly `{"member_id":"<32 lowercase hex>"}` (the subject), at most 4,096 bytes; anything else is `400 bad_request`, never echoed.

```
{"member_id":"0123456789abcdef0123456789abcdef"}
```

- **Rank rules (product choices of this slice).** An officer removes plain members only, never an officer or an owner (`403 forbidden_role`). An owner removes officers and members, never another owner (`403 forbidden_role`), and never themselves (`403 forbidden_self`: an owner leaves with `POST /v1/me/forget`, which a last owner may do; the guild row stays). Naming yourself is `403 forbidden_self` for anyone. The subject's status (active, pending or suspended) does not matter. The rules are checked before anything is written and again inside the transaction (a subject promoted or forgotten while the request was in flight is refused there).
- **Not found.** A subject that is not a member of the signer's guild (never was, a member of another guild, or already forgotten) is `404 member_not_found`; nothing is written. The one exception is the heal: if the subject's latest full-member forget_log event is a `requested` with no `completed` (a forget whose transaction committed but whose `completed` append failed, or one that lost a race to another forget of the same member), the hub appends that one `completed`, then answers `404`. A subject whose latest event is `completed` gets nothing more. Nothing in another guild is ever read or written, even a member there with the same id.
- **What it does.** The same forget as "Forget me", of the subject, in one transaction, with the same residue (one hashed tombstone with a 30-day lifetime, one `forget_complete` audit row with no actor or subject). forget_log holds the subject's keyed hashes, never the remover's. The remover's own rows are untouched (one more replay row).
- **forget_log:** the same order as "Forget me" (`requested`, the transaction, then `completed`). A `500` from a failed transaction leaves the subject intact with one `requested`; re-signing retries it: no second `requested`, the transaction runs again, `completed` is appended once and the `200` carries its receipt id. A `500` from a failed `completed` append leaves the subject already forgotten; the retry is `404 member_not_found` and appends the missing `completed` once. After either, a later call is `404 member_not_found` and writes nothing. If the transaction refuses the removal after `requested` landed (the subject promoted to officer, or the guild frozen, while the request was in flight), the subject keeps everything and forget_log holds one `requested`: an owner's removal finishes it without a second `requested`, and otherwise H-07c's replay does once the `requested` is older than its 15-minute grace window (it errs toward forgetting).

**Check order:** `503 hub_not_configured`; request checks; (1) replay: `401 auth_replayed`; (2) the guard: `403 guild_closed`, `403 guild_frozen` (audited), `403 member_pending`, `403 member_suspended`, `403 forbidden_role` (not an officer or owner); (3) the body: `400 bad_request`; (4) the subject: `403 forbidden_self`, `404 member_not_found`, `403 forbidden_role` (rank).

**Success:** `200` with `Content-Type: application/json` and `Cache-Control: no-store`; the same receipt shape as "Forget me", with no id of the subject, the remover or the guild:

```
{"ok":true,"kind":"member_remove","receipt_id":"<32 lowercase hex>","at":1800000000000}
```

## Enrollment end to end (the enroll half of the contract)

1. **Officer:** `POST /v1/admin/invites` (signed) → an invite code, shown once. The officer sends it and the guild id to the new member out of band. A forwarded invite alone grants nothing: it only lets a browser *start* an enrollment, and Discord login must follow in that same browser.
2. **Member's browser:** `POST /v1/enroll/start {"guild_id","invite_code","linked_roles"?}` → `authorize_url` + cookie; Discord asks only for `identify` (plus `role_connections.write` only with `"linked_roles": true`).
3. **Discord → hub:** `GET /v1/oauth/callback` → a `pending` member and a pairing code (10 minutes, single use). The Discord user id is kept only as a keyed hash unless the member opted in to linked roles; then it and the token are stored encrypted. Tokens are never logged.
4. **App:** makes a fresh Ed25519 key, then `POST /v1/devices/pair {"public_key","pairing_code"}` signed by it → `201`, the member's one active device (any other device is revoked).
5. **App, if the 201 was lost:** `GET /v1/devices/me` with the new key (above). Never pair twice with the same code.
6. **Officer:** `POST /v1/admin/approve {"member_id"}` → `active`. Until then the member's signed writes that need an approved member are `403 member_pending`.
7. **New PC or lost key:** `POST /v1/login/start` → callback → a new pairing code → pair the new key; the old PC is revoked in the same transaction.

Refusals on the way: a used, revoked or expired invite `403 invite_invalid`; a bad pairing code `403 pairing_invalid`; too many failed invite codes, starts or pairs from one client `429 rate_limited` with `Retry-After`. End-to-end acceptance: `test/integration/enroll-e2e.test.ts`.

## Character claims (hub-v-claim-routes)

The member's own claim of which characters are theirs (format `guildhub-verify` v1, `formats/guildhub-verify/v1/README.md`). A key is the whole character folder name, normalised; it is opaque. Nothing here calls Blizzard or anything else outside the hub.

- **`POST /v1/verify/bnet/claim`** (signed write, action `character_claim`). Body: a `claim` document, 0 to 20 keys. The list is the member's whole claim set: a new key is stored as `claimed`, a stored key no longer listed is deleted (whatever its state), a stored key still listed is kept as it is. An unchanged list writes only the replay row, so a replay is still `401 auth_replayed`. Only an `active` member may claim (pending `403 member_pending`); refused while the guild is frozen or closed. Answer: `200 {"ok":true,"added":<n>,"removed":<n>}`. A document the reader refuses is `422 invalid_claim` with `reasons: [{code, path}]` (a reader code and a JSON Pointer, never a value); nothing is written. A body over 4096 bytes is `413 body_too_large` first.
- **`POST /v1/verify/bnet/unlink`** (signed write, action `character_unlink`). Body exactly `{}` (else `400 bad_request`). Deletes every claim of the member and writes one audit row `character_unlink` (actor and subject: the member, so a forget deletes it). Any live member (active, pending or suspended); allowed while the guild is frozen; a closed guild refuses it (leave with `POST /v1/me/forget`). Answer: `200 {"ok":true,"removed":<n>}`.
- **`GET /v1/me/characters`** (signed read, no body, no query; writes nothing). The member's own rows as the `characters` document: `served_at` and each `{key, state, claimed_at, verified_at}`, keys sorted, instants as whole-second UTC strings (truncated), `verified_at` null unless the state is `verified`. A closed guild is `403 guild_closed`; a frozen one still answers. Another guild's header is `401 auth_invalid`.
- The 20-key cap is the reader's, per request. Two claims in flight at once (Lead Q5) can both read the old set and each add its own keys, so the member may hold more than 20 rows, and this read may list them, until the next claim, which deletes every key it does not list. The cap is not enforced inside the claim batch: the statement dialect (`src/db/tenant.ts`) allows no count sub-select, and an insert that copies the tenant keys from the member's own claims cannot write the first one. V7's trigger (member migration 0012) is the in-database cap.
- A claim row ends only when the member drops it from a later claim, unlinks, or is forgotten (`POST /v1/me/forget` and an officer's removal delete it with the rest). There is no expiry.
- **`GET /v1/admin/characters`** (hub-v-officer-queue; signed read, no body, no query; writes nothing). An active officer or owner reads their own guild's unresolved claims as the `queue` document: `served_at`, `truncated` and each `{member_id, key, state, claimed_at, rivals}`. Only `claimed` and `contested` rows are listed, never a verified, approved or rejected one, and keys only. Order: `claimed_at` (whole seconds), then key, then member id. At most 100; `truncated` is true when more exist. `rivals` counts the other members of the guild holding the same key in any state but `rejected`, capped at 99. A frozen guild still answers; closed is `403 guild_closed`; pending `403 member_pending`, suspended `403 member_suspended`, a plain member `403 forbidden_role`. The one read is bound to the signer's guild; another guild's header is `401 auth_invalid`. A guild with 1000 or more claim rows answers 500 rather than an incomplete queue.
- **`POST /v1/admin/characters/decide`** (hub-v-officer-decide; signed write, action `character_decide`). An active officer or owner decides one claim of their own guild. Body: a `decide` document `{member_id, key, decision}`, `decision` `approve` or `reject`. A `claimed` or `contested` row becomes `approved` or `rejected`, `decided_at` set to the request's time, and one audit row `character_approve` or `character_reject` is written (actor: the officer; subject: the claimant). An officer may decide their own claim; it is audited the same way. Approving a key another member of the guild holds as `verified` or `approved` is `409 character_taken`, and no claim changes. No `claimed` or `contested` row for that member and key in the signer's guild (a verified, approved or rejected row, or a member of another guild, included) is `404 unknown_character`. A document the reader refuses is `422 invalid_decide` with `reasons: [{code, path}]`, answered before any guard check or write (a NUL byte is `400 bad_request`), so it writes nothing, frozen or not. Refused while frozen (`403 guild_frozen`, audited) or closed; pending `403 member_pending`, suspended `403 member_suspended`, a plain member `403 forbidden_role`; these and a replay (`401 auth_replayed`) answer before 404 or 409. Answer: `200 {"ok":true,"member_id","key","state"}`. The pre-reads are the claimant's own rows and, for approve, the key's rows, so no guild size makes a decision fail. One batch `[guard, update, audit, trim]`: the update applies only to a row still undecided, the holder index allows one `verified` or `approved` holder per key, and member migration 0012's audit trigger refuses the audit row unless the update right before it applied and the claimant is still a member. So a decision that loses a race writes nothing at all, no audit row either: a claimant forgotten meanwhile is `404 unknown_character`; a row decided meanwhile is `409 character_taken` (approve) or `404 unknown_character` (reject); a key taken meanwhile is `409 character_taken`.

## Battle.net verify start and begin (hub-v-bnet-start-begin)

The optional "Verify with Battle.net" flow (KG D-034, Guild trust G1) begins here; the callback, the next section, is the only route that calls Battle.net. Nothing in these two routes calls Battle.net, and neither stores a ticket, state or cookie value. Start, begin and the callback read the three `BNET_*` secrets; with any one missing or malformed they answer `503 hub_not_configured`, while the claim routes above keep working (`docs/secrets.md`; the operator's steps: `docs/runbook.md` section 16).

- **`POST /v1/verify/bnet/start`** (signed write, action `bnet_start`: an active member; refused while frozen or closed). The Battle.net secrets are checked first: missing or malformed is `503 hub_not_configured` before any read or write. The body must be empty (`{}` included, anything else is `400 bad_request`, nothing written). The only write is the replay row (and its trim), so a replay is `401 auth_replayed`. Answer: `200`, the `guildhub-verify` `start` document, `begin_url` `https://<hub host>/v1/verify/bnet/begin?t=<ticket>` and `expires_at` (10 minutes, whole-second UTC), `Cache-Control: no-store`. The hub host comes only from `BNET_REDIRECT_URI`, never from the request's URL or `Host` header.
- **The ticket** is sealed, not stored: AES-256-GCM under `HUB_DATA_KEY`, bytes key id (4) ‖ IV (12) ‖ ciphertext ‖ tag (16), unpadded base64url, the purpose label `kitguide-hub/bnet-ticket/v1` as associated data. It holds the guild id, the member id and the expiry; the browser history sees only the opaque value.
- **`GET /v1/verify/bnet/begin?t=<ticket>`** (the browser; the App opens `begin_url`). In order: a prefetch (`Sec-Purpose` or `Purpose` naming prefetch) is `400 bad_request`; the query must be exactly one non-empty `t` (`400 bad_request`); the Battle.net secrets (`503 hub_not_configured`); the ticket (tampered, malformed, a state, expired: `400 oauth_state_invalid`); one attempt in the same `oauth` window and day budget as the Discord starts (`429 rate_limited` with `Retry-After`). None of these refusals writes anything, except that when the guild's daily OAuth budget runs out the shared limiter still records its budget-lockout write (one `start_budget_exhausted` audit row per guild and UTC day, as for the Discord starts) with the `429 rate_limited`; otherwise the reservation is the route's only write. Then `302` to `https://oauth.battle.net/authorize` (scope exactly `wow.profile`) with `Set-Cookie: __Host-kg_bnet=<binding>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, an empty body and no CORS.
- **The state** sent to Battle.net is `<guild id>.<sealed>`, sealed the same way under the purpose `kitguide-hub/bnet-state/v1` (so a ticket never opens as a state, nor a state as a ticket), holding the guild id, the member id, the expiry (10 minutes) and the keyed hash (domain `bnet-browser`) of the cookie's 32 random bytes. The guild prefix must equal the sealed guild id. The callback will accept it only with that cookie, once (tombstone kind `bnet_state`).
- A browser (`Accept` preferring `text/html`) gets begin's errors as the Battle.net page (same status and code, `Retry-After` kept); any other client gets JSON. The Discord begin routes keep their own page.

## Battle.net verify callback (hub-v-bnet-callback)

The one Battle.net read (MODULE rule 13 carve-out): at most one token POST and one profile GET per callback, held in memory for that request only; only the matched keys, the verified flag and its date are kept. What members are told: `docs/privacy-note.md`, "Verify with Battle.net (optional)".

- **`GET /v1/verify/bnet/callback?code&state`** (the browser, back from Battle.net). In order: the Battle.net secrets (`503 hub_not_configured`, before any read or write); `error=` is `400 oauth_denied`; `code` and `state` must each appear exactly once, non-empty (`400 oauth_state_invalid`; other parameters such as `scope` are ignored); a NUL byte in any parameter name or value, or a code that is not 1 to 512 printable ASCII characters, is `400 oauth_denied`; the state must open (authentic, unexpired, prefix equal to the sealed guild) and the `__Host-kg_bnet` cookie, sent once, must hash to its browser hash (`400 oauth_state_invalid`). None of these writes anything or calls Battle.net.
- **Single use.** The state is then taken: one tombstone (kind `bnet_state`, keyed by the state's `bnet-state` hash, expiring with the state). A second callback with the same state is `400 oauth_state_invalid` before any Battle.net call; a taken state stays taken whatever follows.
- **Battle.net.** The code is exchanged and the profile read once (`src/auth/bnet.ts`): scope not granted is `502 bnet_scope_mismatch`, any failure `502 bnet_unavailable`, nothing stored. Each character becomes one key (`bnetCharacterKey`: the canonical key of name, one hyphen, surname).
- **The commit**, one batch: one `bnet_verify` audit row (actor and subject: the member, so a forget deletes it) on every success, 0 matches included, and per own claim whose key is on the account: `claimed` or `rejected` becomes `verified` (`verified_at` now, `decided_at` cleared), or `contested` when another member of the guild holds the key `verified` or `approved`; `contested` becomes `verified` once no one else holds it; `verified` and `approved` stay as they are; the batch ends by re-reading the member's claims. Claims not on the account are untouched; a character the member never claimed is never stored. Member migration 0014 refuses the batch unless the guild and the member are active (`403 guild_frozen`, `guild_closed`, `member_suspended`, `member_not_active` for missing or pending; the pre-reads answer the same); the state stays taken. Another member verified on the same key meanwhile rolls the whole batch back: `409 character_taken`. If one key's claims in the guild reach the 1,000-row read cap, the hub answers `500 internal_error` before the batch rather than decide on a cut read.
- **Answer:** `200 {"matched": [...], "contested": n, "unmatched": n}`, `Cache-Control: no-store`: the member's own matched keys (sorted) that the commit left in their new state (a claim unlinked meanwhile is never named), how many of them are contested, how many of the member's claims are not on the account; all three come from the batch's re-read. A browser (`Accept` preferring `text/html`) gets the same values as the Battle.net result page and errors as the Battle.net error page. Every response of this path (405 and 503 included) clears `__Host-kg_bnet`. No unclaimed Battle.net name, token, code, state or cookie value is stored, logged or returned.

## Freeze

While the guild is frozen, every signed write is refused with `403 guild_frozen` (the consent revoke, H-07a, included), except a member's own forget (H-07b), a member's character unlink (hub-v-claim-routes, Lead Q2) and an officer's unfreeze (H-08). Pending and suspended members may still forget themselves. Each refused request leaves one audit row (action, actor member id, time; no device id, body or Discord ID), and a replay of that request adds no second row. A refused upload (H-05b2) or heartbeat (H-05c) is audited at most once per device per 15-minute window of the hub clock (:00, :15, :30, :45 UTC), uploads and heartbeats together: the window's later refusals from that device are refused the same way and add no row. A `closed` guild refuses every signed write with `403 guild_closed` except a member's own forget (H-07b: `POST /v1/me/forget`, for active, pending and suspended members alike).

## Error codes

Every error body is `{"ok":false,"error":"<code>"}`. It never echoes a value from the request.

| Status | Code | Meaning |
|---|---|---|
| 400 | `bad_request` | Any signed request with a `?` in its URL, a bare trailing one included (H-06a); malformed JSON, an unknown field, a wrong type or a malformed id; `GET /v1/devices/me` with a query string or a body; `POST /v1/upload` with a query string; `POST /v1/consent/grant` and (H-07a) `POST /v1/consent/revoke` with a query string or a body that is not exactly `{"consent_group","catalog_version","section_version"}` (string, integers); `POST /v1/heartbeat` with a query string or any body; (H-07b) `POST /v1/me/forget` with a body other than exactly `{}`, and `POST /v1/admin/members/remove` with a body other than exactly `{"member_id":"<32 lowercase hex>"}` |
| 401 | `auth_missing` | A signing header is missing or malformed |
| 401 | `auth_stale` | Timestamp outside ±5 minutes. Carries the hub's `Date` header |
| 401 | `auth_invalid` | Unknown, revoked or replaced device, a device of another guild, or a bad signature (wrong key, path or body), including a device revoked or replaced while the write was in flight. `GET /v1/devices/me`: unknown device, another guild's, or a bad signature (a revoked device with a good signature gets `200` `revoked` instead). `GET /v1/me` and `GET /v1/guild/addons`: also a revoked device and a removed member. (H-07b) Every signed request from a forgotten member's old device: the same answer as for a device the hub never knew |
| 401 | `auth_replayed` | This signed request, or another with the same device timestamp, was already accepted. Nothing was written. Re-sign with a new timestamp to repeat the action |
| 403 | `member_pending` | Signed correctly, but not approved yet (`GET /v1/guild/addons` included) |
| 403 | `member_suspended` | The signer is suspended (also when suspended while the write was in flight; `GET /v1/guild/addons` included). Pair: the code's member is suspended. Callback (login): the member is suspended (also while the callback was in flight); no pairing code |
| 403 | `forbidden_role` | The route needs an officer, or the owner for officer invites (also when demoted in flight). (H-07b) Removal: an officer naming an officer or an owner, or an owner naming another owner (also when the subject was promoted in flight) |
| 403 | `forbidden_self` | Removal (H-07b): the subject is the signer; leave with `POST /v1/me/forget` |
| 403 | `guild_frozen` | The guild is frozen; only self-forget, character unlink and unfreeze pass. The refusal is audited. The OAuth starts and the callback are refused too (not audited) |
| 403 | `guild_closed` | The guild is closed (`GET /v1/me` and `GET /v1/guild/addons` included; a frozen guild still answers them). Only `POST /v1/me/forget` passes a closed guild (H-07b) |
| 400 | `oauth_state_invalid` | Callback: no state or cookie, a malformed one, a state without its own cookie, or a state that is unknown, expired or already used |
| 400 | `oauth_denied` | Callback: Discord sent back an error (the member declined) or no code; the state is used up |
| 403 | `invite_invalid` | Enroll start: the invite code is unknown, malformed, used, revoked, expired or another guild's (also when that changed while the start was in flight). Callback: the start's invite was used, revoked or expired since (also while the callback was in flight); nothing was created |
| 403 | `pairing_invalid` | Pair: the pairing code is malformed, unknown, expired, already used, replaced by a newer login, another member's or another guild's (also when that changed while the pair was in flight). Nothing was written |
| 409 | `device_key_reused` | Pair: this device key is already, or was ever, a device of this guild. Make a new key pair |
| 403 | `not_enrolled` | Callback (login): this Discord account is not a member of the guild |
| 409 | `already_enrolled` | Callback (enroll): this Discord account is already a member of the guild; the invite stays unused |
| 502 | `discord_unavailable` | Callback: Discord's token exchange or user lookup failed; nothing was stored; the state is used up |
| 502 | `discord_scope_mismatch` | Callback: Discord granted other scopes than were asked for; nothing was stored |
| 404 | `guild_not_found` | Enroll or login start for a guild the hub does not know |
| 404 | `member_not_found` | Approve of a member not in this guild. (H-07b) Removal of a member not in this guild: never one, another guild's, or already forgotten (also when forgotten in flight) |
| 404 | `not found` | Unknown path |
| 405 | `method not allowed` | `Allow` names the method |
| 409 | `already_active` | Approve of an active member, including one approved by another officer at the same time |
| 409 | `member_suspended` | Approve of a suspended member |
| 413 | `body_too_large` | Over 4,096 bytes on a signed route (the consent grant, the consent revoke, the heartbeat and the forget routes included); over 262,144 on `POST /v1/upload` |
| 422 | `invalid_share` | Upload: the document fails the catalog (reasons: codes and JSON Pointers only) |
| 422 | `future_stamp` | Upload: a stamp more than 10 minutes after the hub clock (at full precision) |
| 422 | `implausible_stamp` | Upload: a stamp that does not parse or is before 2026-01-01 |
| 403 | `consent_required` | Upload: a section without the member's active consent at its versions; nothing stored |
| 422 | `invalid_claim` | Character claim: the document fails the `guildhub-verify` claim reader; `reasons` holds one `{code, path}` (a code and a JSON Pointer only); nothing written |
| 422 | `unknown_consent_group` | Consent grant or revoke: the group is not one the hub's catalog names; nothing written |
| 409 | `consent_version_mismatch` | Consent grant or revoke: the catalog or section version is not the hub's current one; nothing written |
| 404 | `consent_not_granted` | Consent revoke (H-07a): the member never granted this group; nothing written |
| 429 | `upload_throttled` | Upload: less than 15 minutes since the member's last accepted upload or heartbeat; `Retry-After` gives the seconds left (1 to 900). Never for a heartbeat: a heartbeat in a used slot is a `200` no-op |
| 429 | `rate_limited` | (H-04e: also failed pairs, 5 per client / 250 per guild per window, and pairs per UTC day, 20 / 75.) Too many failed invite codes or OAuth starts from this client, that is this IPv4 address or IPv6 /64 (or, past the guild-wide backstop, this guild), in the current 15-minute window: `Retry-After` gives the seconds until that window ends (1 to 900). Or (H-04d fixup 2) this client's or this guild's daily start budget (20 / 1,000 per UTC day) is used up: `Retry-After` gives the seconds until 00:00 UTC (at least 1) |
| 503 | `hub_not_configured` | A binding or secret (for the starts and the callback, also a Discord secret; for the consent revoke and (H-07b) both forget routes, also the `forget_log` binding) is missing or malformed; nothing was read or written (a callback's state is not used up) |
| 500 | `matrix_too_large` | `GET /v1/guild/addons`: a guild-scoped read (the members, or one matrix kind's sections) hit the 1,000-row cap; the hub returns nothing rather than a truncated matrix |
| 500 | `internal_error` | |
