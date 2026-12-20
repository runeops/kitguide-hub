# Kitguide Hub privacy note

This is the source text for the hub's privacy facts (MODULE rule 12; D-025; RULINGS #3, #4 and #5). The HTML privacy page is H-09's and must carry the same facts. `test/unit/privacy-note.test.ts` fails if any fact below is removed.

## What the hub keeps, and why

- Only what you choose to share, one consent group at a time, from the published field catalog. You see the exact data in the app before anything is sent. The one exception is the optional Battle.net verify, described under "Verify with Battle.net (optional)" below. Nothing is collected from other PCs or from the game.
- Your shared rows are kept for 30 days after your last successful upload or heartbeat. Then they expire and are deleted. Only your latest upload of each kind is kept.
- A core revision confirmation (core.confirmation) is its own sharing group. It records only the published core revision number and whether that revision was observed in game or is still pending, with where it came from (the app reads it from the in-game exporter's saved data), how sure the app is and when it was observed. It holds only the fields in the published field catalog for it: no character, account, path, digest, publisher or free text.
- Without your consent for that group, an upload that carries it is refused whole and nothing is written.
- If you turn on a Discord feature, the hub stores your raw Discord ID and your linked-role connection. Both are encrypted at rest. The hub never logs them.
- Discord /kit is a Discord feature, but it does not store your raw Discord ID. It finds you only by a keyed hash of your Discord account, stored when you enroll through Discord. /kit replies only to you, in a reply only you can see. It does not post to the channel, writes nothing, and shows only your own shared sections, never anyone else's. After "Leave and forget me" or an officer removal, /kit can no longer find you: its next reply is the same as for someone who never enrolled.
- Each Discord contact kind (board posts, linked roles, each kind of DM) is a separate opt-in, and each has a one-step stop. The hub never sends you an unsolicited DM.

## Verify with Battle.net (optional)

- If you choose "Verify with Battle.net" in the app, the hub reads your World of Warcraft character list from Blizzard once, on that explicit click, and at no other time.
- It keeps only the matched character's first name and surname, kept as one character key, the verified flag and its date. Only US characters can be verified, and no region is stored. A character you did not claim is never stored.
- No raw Blizzard profile data is stored: the rest of the list and any Battle.net token are dropped when that request ends. Nothing Blizzard-derived is sent to any AI.
- Officers of your guild see your unresolved character claims (unverified or contested) by name, so they can approve or reject them.
- The verified badge is dated and has no 30-day expiry: it stays until you untick that character, use Unlink, or use "Leave and forget me" (or an officer removes you).
- You can revoke Kitguide's access in Blizzard's own account settings at any time.
- No BattleTag or Blizzard account id is requested or stored.
- The 7-day backup window and restore replay apply as stated under "Backups": a forget, which deletes your character claims with the rest, is applied again after a restore. Unlink and unticking are not recorded in the forget log and are not replayed.

## Who can see it

- Members of your guild see what you share with the guild. Officers see only what the catalog marks for officers, and the unresolved character claims of the optional Battle.net verify (see "Verify with Battle.net (optional)" above).
- Your core revision confirmation is for you only (catalog audience `self`). Only you see it, on your own reads: your own GET /v1/me and your own Discord /kit. Other members never see it, and it never appears in the guild addon matrix or any guild view, for any role, not even in your own row.
- The operator can read the database. The hub's data is encrypted at rest only where stated above (your Discord ID and linked-role connection); everything else you share is stored as you sent it.

## How to delete it

- Turn a sharing group off at any time: that group's data is deleted at once. The rest of your data stays.
- "Leave and forget me" deletes everything the hub holds about you, including your encrypted Discord ID and your linked-role connection. Forget deletes them. A forget is verifiable within 24 hours. The only thing left in the member database is a hashed marker (not your ID) that expires after 30 days. Separately, the append-only forget log keeps keyed hashes of your guild and of you (never your raw IDs or your Discord ID) with no expiry, so the forget can be applied again after a restore. You get a receipt that holds no member data.
- This includes your core revision confirmation: turning its sharing group off deletes it at once, and "Leave and forget me" deletes it with the rest of your data.
- Kitguide cannot recall copies already posted to Discord (board posts or DMs). Forget removes what the hub holds, not messages already delivered in Discord.

## Backups

- The hub's database host keeps a 7-day Time Travel window: for 7 days, the database can be restored to an earlier point in time. Kitguide does not claim that backups are erased.
- Forgotten rows can return from a backup until replay. The hub keeps a separate forget log (hashed keys only, never restored), so every forget can be applied again.
- A member-database restore is followed by replaying forgets before reopen: after any restore, the operator replays every forget from the forget log, runs the forget verifier, and reopens the hub only when the verifier is clean. See `docs/restore-policy.md`.
