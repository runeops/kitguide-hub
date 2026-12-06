# Restore policy (member D1)

RULINGS #5, MODULE rule 12. Short note; the full deploy runbook, with every command, is H-10's.

1. **Nathan may restore the member D1 only.** Restores use D1 Time Travel (a 7-day window) and are operator-run. Nothing in this repo restores a database; CI never touches one.
2. **Never Time-Travel-restore `forget_log`.** It is the record that lets forgets be applied again. It is append-only (the database refuses UPDATE and DELETE) and holds keyed hashes only.
3. **Keep the hub closed from the restore until the verifier is clean.** Do not reopen in the gap where forgotten rows have reappeared: a restore brings back every member, group and Discord ID forgotten since the restore point.
4. **Replay forgets from `forget_log`.** The scheduled job (`src/forget/purge.ts` `scheduledTick`, cron every 15 minutes in `wrangler.jsonc`) runs replay (`src/forget/replay.ts`) on every tick, and the operator can trigger the cron at once instead of waiting. Replay lists the present members, hashes their ids, looks up their forget_log events and re-applies:
   - every `completed` full-member forget and group-off at once (no grace window: they already finished);
   - every orphan `requested` (no later `completed`) once it is older than the 15-minute grace window, then appends its one `completed`;
   - a group-off only to a consent granted at or before that forget (a later grant is the member's newer choice).
   Each tick runs a bounded number of statements; the rest goes on the next tick. Keep triggering until a tick reports no deferred work.
5. **If `forget_log` itself is damaged,** replay from Nathan's signed offline export instead (RULINGS #1 and #2); the H-10 runbook holds that procedure.
6. **Run the verifier.** Replay verifies each forget it re-applies (`verifyMemberForgotten`, `verifyGroupOff` in `src/forget/verify.ts`); a scheduled tick whose verifier finds anything fails the invocation (the error carries a count only). Reopen only when every tick passes with no deferred work and no finding.
