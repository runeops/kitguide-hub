// H-07c: replay forgets after a member-D1 restore (MODULE rule 12; RULINGS #5), and finish orphan forget cycles.
//
// forget_log (a separate D1, never restored) holds keyed hashes only, so it cannot be read back into ids. Replay walks
// the other way: it lists the members present in the member D1 (memberListAll, per guild), hashes each guild id
// ("forget-guild") and member id ("forget-member") as the routes did, and reads those members' cycles
// (memberCycleSummary in src/forget/log.ts: one SELECT per chunk of up to 50 members, whatever their history's length;
// per member and cycle the latest `requested`/`completed` event and the max `completed` time; Fable round 3 re-plan,
// Medium (ii)). summaryEvents (pure) turns each summarised cycle into at most two events, and planCycles (pure,
// unchanged) plans from them exactly as from the full history (a property test pins it). For each member and each
// cycle (consent_group NULL: the full-member forget; a catalog key: that group turned off), planCycles decides:
//   * A `completed` cycle is re-applied at once: it already finished, so a member (or a group) present again can only
//     have come back from a backup. No grace window.
//   * An orphan cycle (its latest event is `requested`, no later `completed`) is applied once it is past the run's grace
//     (opts.graceMs, always explicit, one of two windows):
//       - ORPHAN_GRACE_MS (15 minutes): the live cron sweep (src/forget/purge.ts scheduledTick) always, and operator
//         restore-replay and the reopen check while any request can reach the Worker. The orphan is applied only once
//         that `requested` is older than 15 minutes, so it never races a forget or revoke still in flight; a younger
//         orphan is left alone: nothing applied, nothing appended.
//       - RESTORE_GRACE_MS (0; Kitguide Lead ruling 2026-12-06 5:38 AM CT, option A, confirmed 2:38 PM CT, H-07d):
//         operator restore-replay and the reopen check only, and only when the operator states the hub is closed
//         (HUB_CLOSED). Closed means no request reaches the Worker: then no forget can be in flight, so every orphan is
//         applied at once, whatever its age, once its own time has come. Zero grace removes only the 15-minute delay:
//         it never pulls a future-stamped request forward (Kitguide Lead ruling 2026-12-06 3:30 PM CT on H-07d review 1
//         High). An orphan is due only when requested.at <= now; one stamped ahead of the run's clock is left alone
//         (a young orphan) until its own time. A guild status of `closed` is not enough: guard v2 still admits
//         `self_forget` in a closed guild, so replay never reads guild status as this signal. replayGuild refuses zero
//         grace without HUB_CLOSED, and with any of the cron's options (budget, resume, purge).
//     Applying an orphan errs toward forgetting (Kitguide Lead option B, 2026-12-06; H-07b High ruling): the member, or
//     an officer, asked for it.
//   * Applying: a full-member forget runs memberForgetCalls (src/forget/member.ts: every member-keyed row of every
//     FORGET_MANIFEST delete_rows table, the member row with its Discord ID and linked-role columns last, then the
//     hashed member tombstone and one forget_complete audit row with no actor or subject) in one batch. It supersedes
//     the member's group cycles. A group-off runs [consentRevokeReplay, auditInsert (consent_revoke, no actor, the
//     member as subject)] in one batch; member migration 0002's trigger deletes that group's sections in the same
//     statement. Nothing else of the member is touched: the member row, devices, other groups, Discord and linked-role
//     columns.
//   * A group-off is re-applied only to a consent row the forget it replays still outranks. The tie rule (Kitguide Lead
//     ruling 2026-12-06 2:38 PM CT): a completed cycle applies only to a grant strictly before its time (granted_at <
//     at), so at equal times the completed revoke yields to the standing grant (a re-grant stamped the same millisecond
//     as its revoke stands); a due orphan applies to a grant at or before its `requested` (granted_at <= at), so at
//     equal times it still applies (errs toward forgetting). A later grant is the member's newer choice (a re-grant
//     after a revoke), so it stands: the cycle is "superseded", nothing is applied, and an orphan stays open until the
//     member's next revoke finishes it. (A
//     full-member forget has no such case: a member who comes back enrolls again under a new member id.) Review 1
//     Medium 1: the pre-read's verdict is re-checked inside the revoke batch. consentRevokeReplay revokes only while the
//     row still has the granted_at the pre-read saw (an equality pin, stricter than granted_at <= at), so a re-grant
//     between the pre-read and the batch changes 0 rows: replay counts it superseded, does not count it applied, does not
//     verify it and does not heal it, and the newer grant stands. Member migration 0013's trigger aborts that batch
//     (kg_replay_superseded; kg_replay_gone for a member forgotten since the pre-read), so no audit row lands either.
//   * Heal: after an orphan cycle is applied (or its target is already gone: the group was off, the consent row
//     absent), replay appends one `completed` for it (a new receipt id, consent_group as the cycle's), stamped
//     healAt(now, requested.at) = max(the run's time, the `requested` time): a `completed` is never older than its
//     `requested` (assertCompletedNotBeforeRequest refuses one that would be, before the append), so a later restore
//     that brings back a grant older than the request still finds the completed revoke newer. Never for an
//     orphan left alone, never for a cycle that already has its `completed`, so applying a completed cycle again is a
//     no-op heal that appends nothing. That is replay's only forget_log write: it never UPDATEs or DELETEs forget_log
//     (append-only; the database refuses both), and it never writes `replayed` or `verified`, so the routes' latest-event
//     lookups (latestGroupEvent, latestMemberEvent) read the same cycles they wrote.
//   * Verify (opts.verify): after each apply, the read-only verifier (src/forget/verify.ts) checks it:
//     verifyMemberForgotten after a full-member forget (only the hashed member tombstone may remain), verifyGroupOff
//     after a group-off. A finding is returned (table, column and count only; never a value or an id).
// Every member-D1 statement goes through the tenant layer (declared statements, guild-scoped, the forgotten member's
// member scope); replay prepares nothing. One clock reading per run (fixedClock). Nothing here logs.
//
// The member cursor (review 1 High 1; member migration 0009, replay_cursor). A guild's members are visited in keyed-hash
// order (their forget-member hash). When a budgeted tick defers mid-guild, it stores the hash position (hashPosition:
// the hash's first two bytes, 0..65535; never an id, never a whole hash) of the first member it did not finish; the next
// run with opts.resume (the cron) starts there, so a later chunk's apply is reached however many members come before it,
// across Worker restarts (the cursor lives in the member D1, not in memory). Members sharing that position and already
// finished are read again (idempotent: a forgotten member is gone, a group already off is a no-op). When the guild's
// pass finishes, the cursor row is deleted, so the next pass starts at the first member. Restore-replay ignores a stored
// cursor (it always starts at the first member) and clears it when it finishes the guild.
//
// The budget (review 1 High 1). A tick checks each step's cost before it starts it and always keeps CURSOR_WRITE free,
// so it can store where it stopped. APPLY_RESERVE is one full-member forget with its verification and one heal, the
// expensive step: the cron's purge for a guild is skipped when the guild already has a stored cursor (a deferred
// replay) or when its first chunk holds work that needs the reserve (needsReserve: a due full-member forget or a due
// orphan; Fable round 3 re-plan, High (i')) and the budget cannot cover the purge plus APPLY_RESERVE. A completed
// group cycle (every ordinary revoke leaves one) is not such work: re-applying it costs at most one consent read, its
// revoke and verification. That skip is bounded by the forced-purge floor in src/forget/purge.ts (High (iii)): on
// alternate leading ticks the leading guild's purge runs first, whatever replay holds. A guild that resumes from its
// cursor reads only its cursor, its member list and one summary before that member's apply, so a leading tick that does
// not force the purge always fits one apply-and-verify (test/integration/forget-replay.test.ts pins the figures, and a
// guard test pins that the catalog's group count fits one member's worst case, memberWorstCase). Carried to H-10:
// budgeting a member's group cycles one by one, and the summary's read of every forget event of the chunk's members
// on every pass (rows read grow with history; statements do not).
//
// What replay cannot reach: an orphan `requested` whose member is no longer in the member D1 (the forget committed but
// its `completed` append failed). Its hashes match no present member, so replay never sees it; the data is already gone,
// and the log keeps one open `requested` (an officer removal of that id still heals it, src/routes/forget.ts).
//
// Who runs it: the scheduled handler (src/index.ts scheduled -> src/forget/purge.ts scheduledTick) every tick, within
// its statement budget, always with the 15-minute grace; and, after a member-D1 restore, restoreReplay (operator-run
// while the hub is closed, always before reopening; no route reaches it), with zero grace when the operator states the
// hub is closed (HUB_CLOSED) and the 15-minute grace otherwise. The hub reopens only when canReopen is true:
// reopenCheck, a dry run with the same grace that applies nothing, finds every forget applied and verified and no
// orphan left alone (docs/restore-policy.md). With the hub closed, a young orphan is applied in the same restore-replay
// run (one stamped after the run's clock waits for its own time, and keeps canReopen false until then); stated reachable, it keeps canReopen false until a restore-replay past its grace. A cron tick never applies a
// young orphan, so it never makes canReopen true. Tests call replayGuild / replayAll / restoreReplay / reopenCheck with
// an injected clock.
//
// A forget that was in flight when restore-replay applied its `requested` (the closed-hub premise broken for one
// request) is not applied twice: restore-replay deleted the member and their devices and appended the one `completed`,
// so that request's own members batch is refused by the signed-write guard (no device) and appends nothing, and a retry
// cannot authenticate (test/integration/forget-replay.test.ts, H-07d acceptance 4). The caller gets an error instead
// of a receipt; the member is forgotten once.
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { newHubId, toHex } from "../crypto/encoding.ts";
import type { D1Database } from "../db/d1.ts";
import { MAX_LIMIT, type Call, type Tenant } from "../db/tenant.ts";
import { fixedClock } from "../time.ts";
import { appendForgetEvent, MEMBER_EVENTS_MAX_MEMBERS, memberCycleSummary, type CycleSummary, type ForgetLogAction } from "./log.ts";
import { FORGET_MANIFEST } from "./manifest.ts";
import { memberForgetCalls } from "./member.ts";
import { verifyGroupOff, verifyMemberForgotten } from "./verify.ts";

/**
 * The 15-minute grace window: the live cron always, and restore-replay and the reopen check while any request can reach
 * the Worker. An orphan `requested` this young or younger is left alone (it may be in flight).
 */
export const ORPHAN_GRACE_MS = 15 * 60 * 1000;
/**
 * Restore-replay's grace while the hub is closed (Kitguide Lead ruling 2026-12-06 5:38 AM CT, option A, confirmed
 * 2:38 PM CT): none. No request reaches the Worker, so nothing is in flight. Never the cron's. It removes only the
 * delay: an orphan stamped after the run's clock is not due before its own time (Lead ruling 2026-12-06 3:30 PM CT).
 */
export const RESTORE_GRACE_MS = 0;

/**
 * The operator's statement of the hub's state, required by restoreReplay and reopenCheck. Closed means no request
 * reaches the Worker (none arrives and none is still running). A guild status of `closed` is not enough: guard v2 still
 * admits `self_forget` in a closed guild, so a forget can be in flight while any request can reach the Worker. Closing
 * the hub is an operator step (the H-10 runbook); replay never infers it from the database.
 */
export interface HubState {
  readonly noRequestReachesWorker: boolean;
}
/** The hub is closed: no request reaches the Worker. Restore-replay and the reopen check use RESTORE_GRACE_MS. */
export const HUB_CLOSED: HubState = Object.freeze({ noRequestReachesWorker: true });
/** A request can reach the Worker: restore-replay and the reopen check keep ORPHAN_GRACE_MS. */
export const HUB_REACHABLE: HubState = Object.freeze({ noRequestReachesWorker: false });

/** Pure: the hub is stated closed (strictly noRequestReachesWorker === true; checked at run time, so any other value, a guild status included, is not). */
const hubClosed = (hub: unknown): boolean => typeof hub === "object" && hub !== null && !Array.isArray(hub) && (hub as { noRequestReachesWorker?: unknown }).noRequestReachesWorker === true;

/** Pure: restore-replay's and the reopen check's grace: RESTORE_GRACE_MS only when the hub is closed, else ORPHAN_GRACE_MS. */
export const restoreGraceMs = (hub: HubState): number => (hubClosed(hub) ? RESTORE_GRACE_MS : ORPHAN_GRACE_MS);
/** Guild ids per guild-cursor page (one statement each). */
export const GUILD_PAGE = 100;

export interface ReplayDeps {
  /** The member D1's tenant layer (its clock is replaced by the run's one reading). */
  readonly tenant: Tenant;
  /** The forget_log D1. */
  readonly forgetLog: D1Database;
  readonly keys: HubKeys;
  /** The member D1 itself, for the read-only verifier only (opts.verify). */
  readonly members: D1Database;
}

/** The cron's expiry purge of one guild, handed to replayGuild so it runs only when the guild is not heavy with replay. */
export interface GuildPurge {
  /** Statements the purge batch counts. */
  readonly statements: number;
  run(): Promise<void>;
}

export interface ReplayOptions {
  /**
   * The orphan grace, always explicit: ORPHAN_GRACE_MS (the cron always; restore-replay and the reopen check while a
   * request can reach the Worker), where an orphan is applied only when now - at > graceMs; or RESTORE_GRACE_MS (0;
   * restore-replay and the reopen check with `hub` HUB_CLOSED only), where every orphan is applied whatever its age
   * once at <= now (never before its own time).
   */
  readonly graceMs: number;
  /** Required with RESTORE_GRACE_MS: the operator's statement that the hub is closed (HUB_CLOSED). */
  readonly hub?: HubState;
  /** Run the verifier after each apply (default true). */
  readonly verify?: boolean;
  /** The statement budget (default: none). */
  readonly budget?: StatementBudget;
  /** Start at the guild's stored member cursor (the cron). Default false: start at the first member. */
  readonly resume?: boolean;
  /** The cron's purge for the guild (scheduledTick); run at most once, after the first cycle summary. */
  readonly purge?: GuildPurge;
  /**
   * Check only (reopenCheck): apply, heal and store nothing; count every cycle that is due as outstanding, and verify
   * every group cycle that is already off. Default false.
   */
  readonly dryRun?: boolean;
}

/**
 * A count of statements (both D1s) a scheduled tick may still run. Workers Free allows 50 D1 queries per invocation;
 * every statement of a batch is counted, the conservative reading. Replay checks the cost of a step before it starts it,
 * so a tick never stops half-way through one member's apply and its heal.
 */
export class StatementBudget {
  #left: number;
  constructor(statements: number) {
    this.#left = statements;
  }
  get left(): number {
    return this.#left;
  }
  fits(n: number): boolean {
    return n <= this.#left;
  }
  spend(n: number): void {
    this.#left -= n;
  }
}

/** One cycle of one member, as planCycles reads it. */
export interface CyclePlan {
  /** null: the full-member cycle; a catalog key: that group's. */
  readonly consentGroup: string | null;
  /** The forget time to re-apply: the latest `completed` event's at, or a due orphan's; null: nothing to apply. */
  readonly applyAt: number | null;
  /** The latest event is a `requested` past the run's grace: heal it with one `completed` once applied. */
  readonly healOrphan: boolean;
  /** The latest event is a `requested` inside the run's grace, or stamped after the run's `now`: left alone. */
  readonly youngOrphan: boolean;
  /** The orphan's `requested` time (the latest event is a `requested`), due or young; null: not an orphan. */
  readonly requestedAt: number | null;
}

/** An event as planCycles needs it. */
export interface PlanEvent {
  readonly consentGroup: string | null;
  readonly action: ForgetLogAction;
  readonly at: number;
}

/**
 * Pure: the cycles of one member's events (in event order) at `now`, with the run's orphan grace. Only `requested` and
 * `completed` count (nothing writes `replayed` or `verified`). With ORPHAN_GRACE_MS an orphan is due only when
 * now - at > graceMs (older than the grace window); with RESTORE_GRACE_MS (the closed hub's restore-replay) an orphan
 * is due whatever its age once at <= now. Zero grace removes only the delay: an orphan stamped ahead of this run's
 * clock is never due before its own time, at either grace (Lead ruling 2026-12-06 3:30 PM CT). Any other grace throws.
 */
export function planCycles(events: readonly PlanEvent[], now: number, graceMs: number): CyclePlan[] {
  if (graceMs !== ORPHAN_GRACE_MS && graceMs !== RESTORE_GRACE_MS) throw new TypeError("replay: graceMs must be ORPHAN_GRACE_MS or RESTORE_GRACE_MS");
  const cycles = new Map<string | null, { completedAt: number | null; latest: PlanEvent | null }>();
  for (const e of events) {
    if (e.action !== "requested" && e.action !== "completed") continue;
    const c = cycles.get(e.consentGroup) ?? { completedAt: null, latest: null };
    if (e.action === "completed") c.completedAt = Math.max(c.completedAt ?? e.at, e.at);
    c.latest = e;
    cycles.set(e.consentGroup, c);
  }
  return [...cycles].map(([consentGroup, c]) => {
    const requestedAt = c.latest?.action === "requested" ? c.latest.at : null;
    // Never before its own time (requestedAt <= now), at either grace; then zero grace applies it whatever its age, and
    // the cron's grace only once it is older than the window.
    const due = requestedAt !== null && requestedAt <= now && (graceMs === RESTORE_GRACE_MS || now - requestedAt > graceMs);
    const at = [c.completedAt, due ? requestedAt : null].filter((x): x is number => x !== null);
    return { consentGroup, applyAt: at.length ? Math.max(...at) : null, healOrphan: due, youngOrphan: requestedAt !== null && !due, requestedAt };
  });
}

/**
 * Pure: one member's summarised cycles (memberCycleSummary rows, in first-event order) as planCycles events, at most two
 * per cycle: a `completed` at the cycle's max completed time (when it has one), then, when the latest event is a
 * `requested`, that `requested`. planCycles keeps only the max completed time and the latest event per cycle, so it plans
 * the same from these as from the full history.
 */
export function summaryEvents(rows: readonly Pick<CycleSummary, "consentGroup" | "completedAt" | "latestAction" | "latestAt">[]): PlanEvent[] {
  return rows.flatMap((c): PlanEvent[] => {
    const done: PlanEvent[] = c.completedAt === null ? [] : [{ consentGroup: c.consentGroup, action: "completed", at: c.completedAt }];
    return c.latestAction === "requested" ? [...done, { consentGroup: c.consentGroup, action: "requested", at: c.latestAt }] : done;
  });
}

/** Pure: a keyed hash's position in keyed-hash order, its first two bytes big-endian (0..65535). The member cursor. */
export const hashPosition = (h: Uint8Array): number => ((h[0] ?? 0) << 8) | (h[1] ?? 0);

/** What replay did (counts only: no id, no hash, no value). */
export interface ReplayResult {
  /** Members whose events were read. */
  members: number;
  /** Full-member forgets re-applied. */
  fullApplied: number;
  /** Group-offs re-applied. */
  groupsApplied: number;
  /** `completed` events appended for orphans. */
  healed: number;
  /** Orphans inside the run's grace window, left alone. */
  youngOrphans: number;
  /** Dry run only: due cycles found unapplied or unhealed (a present member with a due forget counts once). */
  outstanding: number;
  /** Group cycles not applied because the consent was granted after the forget, or at a completed forget's time (the member's newer choice). */
  superseded: number;
  /** Statements run (both D1s; the verifier included). */
  statements: number;
  /** Guilds started from a stored member cursor (opts.resume). */
  resumed: number;
  /** The run stopped for its statement budget; the rest is the next tick's. */
  deferred: boolean;
  /** Verifier findings (table, column and count only). */
  findings: string[];
}

export const emptyReplay = (): ReplayResult => ({ members: 0, fullApplied: 0, groupsApplied: 0, healed: 0, youngOrphans: 0, outstanding: 0, superseded: 0, statements: 0, resumed: 0, deferred: false, findings: [] });

/** Pure: add b's counts into a. */
export function addReplay(a: ReplayResult, b: ReplayResult): void {
  a.members += b.members;
  a.fullApplied += b.fullApplied;
  a.groupsApplied += b.groupsApplied;
  a.healed += b.healed;
  a.youngOrphans += b.youngOrphans;
  a.outstanding += b.outstanding;
  a.superseded += b.superseded;
  a.statements += b.statements;
  a.resumed += b.resumed;
  a.deferred ||= b.deferred;
  a.findings.push(...b.findings);
}

/** Statements verifyMemberForgotten runs (one count per member key, plus one per Discord column of that table). */
export const VERIFY_MEMBER_STATEMENTS = Object.values(FORGET_MANIFEST).reduce((n, t) => (t.action === "delete_rows" ? n + t.memberKeys.length * (1 + t.discordColumns.length) : n), 0);
/** Statements verifyGroupOff runs (memberFootprint: the Discord, device, contact, consent and section reads and the member count). */
export const VERIFY_GROUP_STATEMENTS = 6;
/** Statements of one full-member forget batch (memberForgetCalls; pure, so counted once here). */
export const FULL_APPLY_STATEMENTS = memberForgetCalls("0".repeat(32), 0, new Uint8Array(32)).length;
/** One apply-and-verify, the expensive step a tick must be able to finish: a full-member forget, its verification, one heal. */
export const APPLY_RESERVE = FULL_APPLY_STATEMENTS + VERIFY_MEMBER_STATEMENTS + 1;
/** Kept free at every step: the statement that stores (or clears) the guild's member cursor. */
export const CURSOR_WRITE = 1;
/** What a guild costs before its first apply: its cursor, its member list and one cycle summary (one per chunk). */
export const GUILD_READS = 3;

interface RunCtx {
  readonly deps: ReplayDeps;
  readonly tenant: Tenant;
  readonly now: number;
  readonly guildId: string;
  readonly guildKeyHash: Uint8Array;
  readonly budget: StatementBudget;
  readonly verify: boolean;
  readonly dryRun: boolean;
  readonly out: ReplayResult;
}

/** Member migration 0013's aborts of replay's group-off batch (audit_replay_consent_revoke_guard_v1). */
const REPLAY_ABORT = /\bkg_replay_(gone|superseded)\b/;
const spend = (r: RunCtx, n: number) => {
  r.budget.spend(n);
  r.out.statements += n;
};
/** The budget covers `n` statements and still keeps the cursor write. */
const fits = (r: RunCtx, n: number) => r.budget.fits(n + CURSOR_WRITE);

/**
 * Pure: the time a heal stamps on an orphan's `completed`: the run's time, or the `requested` time when that is later
 * (Lead ruling 2026-12-06 3:30 PM CT). planCycles never makes a future-stamped orphan due, so this is the run's time in
 * practice; the max keeps the invariant even if that ever changes.
 */
export const healAt = (now: number, requestedAt: number): number => Math.max(now, requestedAt);

/**
 * The invariant: a `completed` event is never older than its `requested` event. Throws (before any append) for a
 * completed time before the requested time, or for a time that is not a finite number.
 */
export function assertCompletedNotBeforeRequest(completedAt: number, requestedAt: number): void {
  if (!Number.isFinite(completedAt) || !Number.isFinite(requestedAt) || completedAt < requestedAt) {
    throw new Error("replay: a completed event is never older than its requested event");
  }
}

/** Append one `completed` for an orphan cycle (its own receipt id; the member's keyed hashes), never older than its `requested`. */
async function heal(r: RunCtx, memberKeyHash: Uint8Array, p: CyclePlan): Promise<void> {
  if (p.requestedAt === null) throw new Error("replay: only an orphan cycle is healed");
  const at = healAt(r.now, p.requestedAt);
  assertCompletedNotBeforeRequest(at, p.requestedAt);
  await appendForgetEvent(r.deps.forgetLog, { receiptId: newHubId(), guildKeyHash: r.guildKeyHash, memberKeyHash, action: "completed", at, consentGroup: p.consentGroup });
  spend(r, 1);
  r.out.healed++;
}

/**
 * Pure: the member's plan holds work that needs APPLY_RESERVE (Fable round 3 re-plan, High (i')): a due full-member
 * forget (a completed one, or a due orphan) or a due orphan of any cycle. A completed group cycle alone does not: it is
 * what every ordinary revoke leaves, and re-applying it is cheap (groupApplyStatements).
 */
export const needsReserve = (plans: readonly CyclePlan[]) => plans.some((p) => (p.consentGroup === null && p.applyAt !== null) || p.healOrphan);

/** Pure: the most a member's group cycles can cost (replayMember's check): one consent read, then per group its revoke, its verification and its heal. */
export const groupApplyStatements = (groups: number, heals: number, verify: boolean): number => (groups ? 1 + groups * (2 + (verify ? VERIFY_GROUP_STATEMENTS : 0)) + heals : 0);

/**
 * Pure: one member's worst case with `groups` consent groups, verified: a full-member forget healing every cycle (the
 * full one and each group's), or every group re-applied and healed. The guard test pins that the catalog's group count
 * keeps it within a leading tick.
 */
export const memberWorstCase = (groups: number): number => Math.max(FULL_APPLY_STATEMENTS + VERIFY_MEMBER_STATEMENTS + groups + 1, groupApplyStatements(groups, groups, true));

/**
 * Pure: an active grant at `grantedAt` stands against the group cycle (the tie rule, Kitguide Lead ruling 2026-12-06
 * 2:38 PM CT). A completed cycle yields at equal times (>=: a re-grant stamped the same millisecond as its completed
 * revoke stands); a due orphan does not (>: at equal times it still applies, erring toward forgetting).
 */
const supersededBy = (grantedAt: number, p: CyclePlan & { applyAt: number }): boolean => (p.healOrphan ? grantedAt > p.applyAt : grantedAt >= p.applyAt);

/**
 * Dry run (reopenCheck): count what is due, apply and heal nothing. A present member with a due full-member forget is
 * outstanding; a group cycle is outstanding while its consent is still active from a grant the forget outranks
 * (supersededBy), or while it is an orphan without its `completed`; a group that is off is verified (verifyGroupOff).
 * Unbudgeted.
 */
async function checkMember(r: RunCtx, memberId: string, plans: readonly CyclePlan[]): Promise<void> {
  r.out.youngOrphans += plans.filter((p) => p.youngOrphan).length;
  if (plans.some((p) => p.consentGroup === null && p.applyAt !== null)) {
    r.out.outstanding++;
    return;
  }
  const groups = plans.filter((p): p is CyclePlan & { consentGroup: string; applyAt: number } => p.consentGroup !== null && p.applyAt !== null);
  if (!groups.length) return;
  const ctx = { guildId: r.guildId, memberId };
  const consents = (await r.tenant.query(ctx, "consentList", {})).rows;
  spend(r, 1);
  for (const p of groups) {
    const row = consents.find((c) => c["consent_group"] === p.consentGroup);
    const grantedAt = row?.["granted_at"];
    const active = row !== undefined && row["revoked_at"] === null && typeof grantedAt === "number";
    if (active && supersededBy(grantedAt, p)) {
      r.out.superseded++;
      continue;
    }
    if (active || p.healOrphan) r.out.outstanding++;
    if (!active) {
      const v = await verifyGroupOff(r.deps.members, { ...ctx, consentGroup: p.consentGroup });
      spend(r, VERIFY_GROUP_STATEMENTS);
      r.out.findings.push(...v.findings);
    }
  }
}

/** Apply one member's plan. False: the budget cannot cover it (nothing was run for this member). */
async function replayMember(r: RunCtx, memberId: string, memberKeyHash: Uint8Array, plans: readonly CyclePlan[]): Promise<boolean> {
  const heals = plans.filter((p) => p.healOrphan);
  const full = plans.find((p) => p.consentGroup === null && p.applyAt !== null);
  const ctx = { guildId: r.guildId, memberId };
  if (full) {
    // The full-member forget supersedes every group cycle of the member: their data goes with it.
    const calls = memberForgetCalls(memberId, r.now, await lookupHash(r.deps.keys, "member-tombstone", memberId));
    if (!fits(r, calls.length + heals.length + (r.verify ? VERIFY_MEMBER_STATEMENTS : 0))) return false;
    r.out.youngOrphans += plans.filter((p) => p.youngOrphan).length;
    await r.tenant.batch(ctx, calls);
    spend(r, calls.length);
    r.out.fullApplied++;
    if (r.verify) {
      const v = await verifyMemberForgotten(r.deps.members, ctx);
      spend(r, VERIFY_MEMBER_STATEMENTS);
      r.out.findings.push(...v.findings);
    }
    for (const p of heals) await heal(r, memberKeyHash, p);
    return true;
  }
  const groups = plans.filter((p): p is CyclePlan & { consentGroup: string; applyAt: number } => p.consentGroup !== null && p.applyAt !== null);
  if (!fits(r, groupApplyStatements(groups.length, heals.length, r.verify))) return false;
  r.out.youngOrphans += plans.filter((p) => p.youngOrphan).length;
  if (!groups.length) return true;
  const consents = (await r.tenant.query(ctx, "consentList", {})).rows;
  spend(r, 1);
  for (const p of groups) {
    const row = consents.find((c) => c["consent_group"] === p.consentGroup);
    const grantedAt = row?.["granted_at"];
    const active = row !== undefined && row["revoked_at"] === null && typeof grantedAt === "number";
    if (active && supersededBy(grantedAt, p)) {
      r.out.superseded++;
      continue;
    }
    if (active) {
      const calls: Call[] = [
        // Re-checked in the batch (review 1 Medium 1): only the grant the pre-read saw, so a re-grant since stands.
        // revoked_at may not precede granted_at (0001's CHECK), even if the forget_log clock ran ahead of this one.
        ["consentRevokeReplay", { consent_group: p.consentGroup, revoked_at: Math.max(r.now, grantedAt), granted_at: grantedAt }],
        ["auditInsert", { at: r.now, actor_member_id: null, action: "consent_revoke", subject_member_id: memberId }],
      ];
      let res;
      try {
        res = await r.tenant.batch(ctx, calls);
      } catch (e) {
        // Member migration 0013 refused the audit row, so the whole batch: the member was forgotten (kg_replay_gone) or
        // the revoke matched nothing (kg_replay_superseded) since the pre-read. 0 rows written; superseded, as below.
        const text = e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "";
        if (!REPLAY_ABORT.test(text)) throw e;
        spend(r, calls.length);
        r.out.superseded++;
        continue;
      }
      spend(r, calls.length);
      if ((res[0]?.changes ?? 0) === 0) {
        // No row matched (D1 also counts the 0002 trigger's section deletes, so a match is > 0, not exactly 1): the row
        // changed since the pre-read (a re-grant, or a revoke). Not applied, not healed; the next run re-plans it.
        r.out.superseded++;
        continue;
      }
      r.out.groupsApplied++;
      if (r.verify) {
        const v = await verifyGroupOff(r.deps.members, { ...ctx, consentGroup: p.consentGroup });
        spend(r, VERIFY_GROUP_STATEMENTS);
        r.out.findings.push(...v.findings);
      }
    }
    // Applied now, or already off (revoked, or no consent row at all): an orphan is finished.
    if (p.healOrphan) await heal(r, memberKeyHash, p);
  }
  return true;
}

/**
 * Replay forget_log against one guild of the member D1 at `now`: every present member's cycles, as planned above, in
 * keyed-hash order (from the stored member cursor with opts.resume). With a budget, it stops before a step the budget
 * cannot cover and stores the hash position of the first member it did not finish (deferred: the next run carries on;
 * every step is idempotent); a finished pass deletes the stored cursor. Throws if the guild's member list fills
 * MAX_LIMIT (fail closed: never skip a member), and, before any statement, if zero grace is asked for without the
 * closed-hub statement or with any of the cron's options (assertZeroGraceAllowed).
 */
export async function replayGuild(deps: ReplayDeps, guildId: string, now: number, opts: ReplayOptions): Promise<ReplayResult> {
  assertZeroGraceAllowed(opts);
  const budget = opts.budget ?? new StatementBudget(Infinity);
  const out = emptyReplay();
  const tenant = deps.tenant.withClock(fixedClock(now));
  const G = { guildId };
  const r: RunCtx = { deps, tenant, now, guildId, guildKeyHash: await lookupHash(deps.keys, "forget-guild", guildId), budget, verify: opts.verify ?? true, dryRun: opts.dryRun ?? false, out };
  // 1. The guild's member cursor: read on every visit (a finished pass deletes it).
  if (!fits(r, 1)) return { ...out, deferred: true };
  const row = (await tenant.query(G, "replayCursorGet", {})).rows[0];
  spend(r, 1);
  const storedAt = row?.["resume_at"];
  const stored = typeof storedAt === "number" ? storedAt : null;
  const resumeAt = opts.resume && stored !== null ? stored : 0;
  if (opts.resume && stored !== null) out.resumed++;
  /** Stop here: store the position the next run starts at (unless it is already stored). */
  const deferAt = async (position: number): Promise<ReplayResult> => {
    if (position !== stored && !r.dryRun) {
      await tenant.query(G, "replayCursorPut", { resume_at: position });
      spend(r, CURSOR_WRITE);
    }
    return { ...out, deferred: true };
  };
  let purgeDecided = opts.purge === undefined;
  /** The cron's purge, once, unless the guild is heavy with replay (a stored cursor, or reserve work the purge would starve). */
  const maybePurge = async (reserve: boolean): Promise<void> => {
    if (purgeDecided || !opts.purge) return;
    purgeDecided = true;
    const heavy = stored !== null || (reserve && !fits(r, opts.purge.statements + APPLY_RESERVE));
    if (heavy || !fits(r, opts.purge.statements)) return;
    await opts.purge.run();
    spend(r, opts.purge.statements);
  };

  // 2. The member list, in keyed-hash order, from the resume position.
  if (!fits(r, 1)) return deferAt(resumeAt);
  const listed = (await tenant.query(G, "memberListAll", { limit: MAX_LIMIT })).rows;
  spend(r, 1);
  if (listed.length >= MAX_LIMIT) throw new Error("replay: the guild's member list reached its cap");
  const all = await Promise.all(listed.map(async (x) => {
    const memberId = String(x["member_id"]);
    const hash = await lookupHash(deps.keys, "forget-member", memberId);
    return { memberId, hash, hex: toHex(hash), position: hashPosition(hash) };
  }));
  const members = all.filter((m) => m.position >= resumeAt).sort((a, b) => (a.hex < b.hex ? -1 : a.hex > b.hex ? 1 : 0));

  // 3. Per chunk of members: one cycle summary (one statement, however long their history), then each member's plan.
  for (let i = 0; i < members.length; i += MEMBER_EVENTS_MAX_MEMBERS) {
    const chunk = members.slice(i, i + MEMBER_EVENTS_MAX_MEMBERS);
    const first = chunk[0];
    if (!first) break;
    if (!fits(r, 1)) return deferAt(first.position);
    const summary = await memberCycleSummary(deps.forgetLog, r.guildKeyHash, chunk.map((m) => m.hash));
    spend(r, 1);
    const byMember = new Map<string, CycleSummary[]>();
    for (const c of summary) {
      const k = toHex(c.memberKeyHash);
      byMember.set(k, [...(byMember.get(k) ?? []), c]);
    }
    out.members += chunk.length;
    const plans = chunk.map((m) => planCycles(summaryEvents(byMember.get(m.hex) ?? []), now, opts.graceMs));
    await maybePurge(plans.some(needsReserve));
    for (const [j, m] of chunk.entries()) {
      const plan = plans[j] ?? [];
      if (!plan.length) continue;
      if (r.dryRun) await checkMember(r, m.memberId, plan);
      else if (!(await replayMember(r, m.memberId, m.hash, plan))) return deferAt(m.position);
    }
  }
  // A guild with no member to read still gets its purge.
  await maybePurge(false);
  // 4. The pass is finished: the next one starts at the first member.
  if (stored !== null && !r.dryRun) {
    await tenant.query(G, "replayCursorClear", {});
    spend(r, CURSOR_WRITE);
  }
  return out;
}

/**
 * Zero grace is restore-replay's only, and only with the hub closed: it needs opts.hub HUB_CLOSED and none of the cron's
 * options (a budget, a cursor resume, a purge), so the live cron (scheduledTick, which passes all three) can never take
 * it. Throws before any statement.
 */
function assertZeroGraceAllowed(opts: ReplayOptions): void {
  if (opts.graceMs !== RESTORE_GRACE_MS) return;
  if (!hubClosed(opts.hub)) throw new Error("replay: zero grace only while the hub is closed (no request reaches the Worker)");
  if (opts.budget !== undefined || opts.resume || opts.purge !== undefined) throw new Error("replay: zero grace is restore-replay's, never the cron's (no budget, resume or purge)");
}

/** Replay every guild of the member D1 (the guild cursor, a page at a time), with no budget. */
export async function replayAll(deps: ReplayDeps, now: number, opts: Omit<ReplayOptions, "budget" | "purge" | "resume">): Promise<ReplayResult & { guilds: number }> {
  assertZeroGraceAllowed(opts);
  const out = emptyReplay();
  let guilds = 0;
  for (let after: string | null = null; ; ) {
    const page: string[] = await deps.tenant.guildPage(after, GUILD_PAGE);
    out.statements++;
    for (const g of page) {
      addReplay(out, await replayGuild(deps, g, now, opts));
      guilds++;
    }
    if (page.length < GUILD_PAGE) break;
    after = page.at(-1) ?? null;
  }
  return { ...out, guilds };
}

/** reopenCheck's verdict: a dry run over every guild (counts only), the grace it used and whether the hub may reopen. */
export type ReopenCheck = ReplayResult & { guilds: number; graceMs: number; canReopen: boolean };

/**
 * Pure: the reopen rule (Lead ruling, review 1 High 2). True only when a dry run over every guild finished (nothing
 * deferred), found no due cycle unapplied or unhealed, no orphan left alone (a young orphan `requested` blocks
 * reopening until restore-replay has applied it), and a clean verifier (every group cycle that is off was verified). A
 * superseded group cycle (the member re-granted after that forget) is the member's newer choice and does not block
 * reopening.
 */
export function canReopen(check: ReplayResult): boolean {
  return !check.deferred && check.findings.length === 0 && check.outstanding === 0 && check.youngOrphans === 0;
}

/**
 * The reopen check (no route reaches it): a dry run of restore-replay over every guild and member at `now`, with the
 * grace restoreGraceMs(hub) gives: RESTORE_GRACE_MS (0) when the operator states the hub is closed (HUB_CLOSED: no
 * request reaches the Worker), where an unapplied orphan of any age counts as outstanding (one stamped after `now`
 * counts as left alone until its own time); ORPHAN_GRACE_MS otherwise,
 * where a young orphan counts as left alone. Either way it applies, heals and stores nothing, and canReopen is false
 * while any forget, a young orphan included, is unapplied or unverified.
 */
export async function reopenCheck(deps: ReplayDeps, now: number, hub: HubState): Promise<ReopenCheck> {
  const graceMs = restoreGraceMs(hub);
  const check = await replayAll(deps, now, { graceMs, hub, verify: true, dryRun: true });
  return { ...check, graceMs, canReopen: canReopen(check) };
}

/** What restoreReplay did: the applying pass, then the reopen check. Counts only. */
export interface RestoreReplayResult {
  /** The grace both passes used: RESTORE_GRACE_MS with the hub closed, ORPHAN_GRACE_MS otherwise. */
  readonly graceMs: number;
  /** The applying pass (every guild, every member, each apply verified). */
  readonly applied: ReplayResult & { guilds: number };
  /** reopenCheck right after it, with the same hub state. */
  readonly check: ReopenCheck;
  /** The hub may reopen: the applying pass had no deferral and no finding, and the check passed. */
  readonly canReopen: boolean;
}

/**
 * Operator restore-replay (RULINGS #5; Lead rulings 2026-12-06 5:38 AM CT option A, confirmed 2:38 PM CT). Run after
 * every member-D1 restore, while the hub is closed, and always before reopening: every guild from its first member (a
 * stored cursor is ignored, then cleared), every completed cycle applied at once, each apply verified; then
 * reopenCheck with the same hub state. Orphans:
 *   - hub HUB_CLOSED (no request reaches the Worker; a guild status of `closed` is not enough): RESTORE_GRACE_MS, every
 *     orphan `requested` applied and healed at once, whatever its age, so canReopen can be true in this same run; an
 *     orphan stamped after `now` is not pulled forward: it is left alone, and canReopen stays false, until its time;
 *   - otherwise (a request can reach the Worker): ORPHAN_GRACE_MS, as the cron; a younger orphan is left alone and
 *     canReopen stays false until a later run past its grace.
 * The hub stays closed until canReopen is true.
 */
export async function restoreReplay(deps: ReplayDeps, now: number, hub: HubState): Promise<RestoreReplayResult> {
  const graceMs = restoreGraceMs(hub);
  const applied = await replayAll(deps, now, { graceMs, hub, verify: true });
  const check = await reopenCheck(deps, now, hub);
  return { graceMs, applied, check, canReopen: !applied.deferred && applied.findings.length === 0 && check.canReopen };
}
