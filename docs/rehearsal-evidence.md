# H-11 rehearsal evidence (blank template)

Copy this file outside the repository and fill in the blanks (`____`) only in that copy. This file stays blank: never write an id, code, key, host name, path or output into the repository. The procedure is `docs/runbook.md` section 15. Every line is unverified until the operator marks it.

| | |
|---|---|
| Date (UTC) | ____ |
| Hub commit | ____ |
| Rehearsal hub, synthetic data and the test account only (MODULE rule 18) | ____ |

Result for each line: `pass`, `fail` or `not run`.

| # | Line item | Result | Note |
|---|---|---|---|
| 1 | Guild A and guild B created from `--emit-sql` files, the second with `--allow-additional-guild`; guild count `2` | ____ | ____ |
| 2 | Secrets and the Discord application set up (sections 5 and 13) | ____ | ____ |
| 3 | `/kit` registered: dry run, then the operator's own send (section 6) | ____ | ____ |
| 4 | `/kit` smoke check in the test guild (section 13) | ____ | ____ |
| 5 | Uploads on after the redeploy (section 6, step 4) | ____ | ____ |
| 6 | Browser login to guild A and guild B shows a pairing code (section 15, step 3) | ____ | ____ |
| 7 | `--phase pair`: exit `0` | ____ | ____ |
| 8 | `--phase forget`: exit `0`, `ok` true, 29 checks, every one `pass` | ____ | ____ |
| 9 | The refused check, if any: step, guild, status and error code | ____ | ____ |
| 10 | Hub closed before the drill copy (section 10, step 1) | ____ | ____ |
| 11 | `restore-replay.mjs --hub closed --check-only`: exit code and `canReopen` | ____ | ____ |
| 12 | Hub reopened only on `canReopen` true | ____ | ____ |

Open items for the operator to carry forward: ____
