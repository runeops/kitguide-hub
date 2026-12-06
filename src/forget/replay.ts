// H-07c: replay forgets after a member-D1 restore (MODULE rule 12; RULINGS #5), and finish orphan forget cycles.
//
// forget_log (a separate D1, never restored) holds keyed hashes only, so it cannot be read back into ids. Replay walks
// the other way: it lists the members present in the member D1 (memberListAll, per guild), hashes each guild id
// ("forget-guild") and member id ("forget-member") as the routes did, and reads those members' events
// (memberEventsPage in src/forget/log.ts, SELECT only, paged). For each member and each cycle (consent_group NULL: the
// full-member forget; a catalog key: that group turned off), planCycles (pure) decides:
//   * A `completed` cycle is re-applied at once: it already finished, so a member (or a group) present again can only
//     have come back from a backup. No grace window.
//   * An orphan cycle (its latest event is `requested`, no later `completed`) is applied only once that `requested` is
//     older than ORPHAN_GRACE_MS (15 minutes), so replay never races a forget or revoke still in flight. A younger
//     orphan is left alone: nothing applied, nothing appended. Applying an old orphan errs toward forgetting (Kitguide
//     Lead option B, 2026-12-06; H-07b High ruling): the member, or an officer, asked for it.
//   * Applying: a full-member forget runs memberForgetCalls (src/forget/member.ts: every member-keyed row of every
//     FORGET_MANIFEST delete_rows table, the member row with its Discord ID and linked-role columns last, then the
//     hashed member tombstone and one forget_complete audit row with no actor or subject) in one batch. It supersedes
//     the member's group cycles. A group-off runs [consentRevoke, auditInsert (consent_revoke, no actor, the member as
//     subject)] in one batch; member migration 0002's trigger deletes that group's sections in the same statement.
//     Nothing else of the member is touched: the member row, devices, other groups, Discord and linked-role columns.
//   * A group-off is re-applied only to a consent row granted at or before the forget it replays (granted_at <= the
//     event's at). A later grant is the member's newer choice (a re-grant after a revoke), so it stands: the cycle is
//     "superseded", nothing is applied, and an orphan stays open until the member's next revoke finishes it. (A
//     full-member forget has no such case: a member who comes back enrolls again under a new member id.)
//   * Heal: after an orphan cycle is applied (or its target is already gone: the group was off, the consent row
//     absent), replay appends one `completed` for it (a new receipt id, consent_group as the cycle's). Never for a
//     young orphan, never for a cycle that already has its `completed`, so applying a completed cycle again is a no-op
//     heal that appends nothing. That is replay's only forget_log write: it never UPDATEs or DELETEs forget_log
//     (append-only; the database refuses both), and it never writes `replayed` or `verified`, so the routes' latest-event
//     lookups (latestGroupEvent, latestMemberEvent) read the same cycles they wrote.
//   * Verify (opts.verify): after each apply, the read-only verifier (src/forget/verify.ts) checks it:
//     verifyMemberForgotten after a full-member forget (only the hashed member tombstone may remain), verifyGroupOff
//     after a group-off. A finding is returned (table, column and count only; never a value or an id).
// Every member-D1 statement goes through the tenant layer (declared statements, guild-scoped, the forgotten member's
// member scope); replay prepares nothing. One clock reading per run (fixedClock). Nothing here logs.
//
// What replay cannot reach: an orphan `requested` whose member is no longer in the member D1 (the forget committed but
// its `completed` append failed). Its hashes match no present member, so replay never sees it; the data is already gone,
// and the log keeps one open `requested` (an officer removal of that id still heals it, src/routes/forget.ts).
//
// Who runs it: the scheduled handler (src/index.ts scheduled -> src/forget/purge.ts scheduledTick), every tick, within
// its statement budget. After a member-D1 restore the hub stays closed while those ticks (which the operator may
// trigger at once) replay, and reopens only when they finish clean (docs/restore-policy.md). No route reaches replay.
// Tests call replayGuild / replayAll (no budget) with an injected clock.
import { lookupHash, type HubKeys } from "../crypto/at-rest.ts";
import { newHubId, toHex } from "../crypto/encoding.ts";
import type { D1Database } from "../db/d1.ts";
import { MAX_LIMIT, type Call, type Tenant } from "../db/tenant.ts";
import { fixedClock } from "../time.ts";
import { appendForgetEvent, MEMBER_EVENTS_MAX_MEMBERS, MEMBER_EVENTS_PAGE, memberEventsPage, type ForgetLogAction } from "./log.ts";
import { FORGET_MANIFEST } from "./manifest.ts";
import { memberForgetCalls } from "./member.ts";
import { verifyGroupOff, verifyMemberForgotten } from "./verify.ts";

/** The grace window: an orphan `requested` younger than this is left alone (it may be a forget still in flight). */
export const ORPHAN_GRACE_MS = 15 * 60 * 1000;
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

export interface ReplayOptions {
  /** Run the verifier after each apply (default true). */
  readonly verify?: boolean;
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
  /** The forget time to re-apply: the latest `completed` event's at, or an old orphan's; null: nothing to apply. */
  readonly applyAt: number | null;
  /** The latest event is a `requested` older than the grace window: heal it with one `completed` once applied. */
  readonly healOrphan: boolean;
  /** The latest event is a `requested` inside the grace window: left alone. */
  readonly youngOrphan: boolean;
}

/** An event as planCycles needs it. */
export interface PlanEvent {
  readonly consentGroup: string | null;
  readonly action: ForgetLogAction;
  readonly at: number;
}

/**
 * Pure: the cycles of one member's events (in event order) at `now`. Only `requested` and `completed` count (nothing
 * writes `replayed` or `verified`). An orphan is older than the grace window when now - at > ORPHAN_GRACE_MS.
 */
export function planCycles(events: readonly PlanEvent[], now: number): CyclePlan[] {
  const cycles = new Map<string | null, { completedAt: number | null; latest: PlanEvent | null }>();
  for (const e of events) {
    if (e.action !== "requested" && e.action !== "completed") continue;
    const c = cycles.get(e.consentGroup) ?? { completedAt: null, latest: null };
    if (e.action === "completed") c.completedAt = Math.max(c.completedAt ?? e.at, e.at);
    c.latest = e;
    cycles.set(e.consentGroup, c);
  }
  return [...cycles].map(([consentGroup, c]) => {
    const orphan = c.latest?.action === "requested";
    const old = orphan && now - (c.latest?.at ?? now) > ORPHAN_GRACE_MS;
    const at = [c.completedAt, old ? (c.latest?.at ?? null) : null].filter((x): x is number => x !== null);
    return { consentGroup, applyAt: at.length ? Math.max(...at) : null, healOrphan: old, youngOrphan: orphan && !old };
  });
}

/** What replay did (counts only: no id, no hash, no value). */
export interface ReplayResult {
  /** Members whose events were read. */
  members: number;
  /** Full-member forgets re-applied. */
  fullApplied: number;
  /** Group-offs re-applied. */
  groupsApplied: number;
  /** `completed` events appended for old orphans. */
  healed: number;
  /** Orphans inside the grace window, left alone. */
  youngOrphans: number;
  /** Group cycles not applied because the consent was granted after the forget (the member's newer choice). */
  superseded: number;
  /** Statements run (both D1s; the verifier included). */
  statements: number;
  /** The run stopped for its statement budget; the rest is the next tick's. */
  deferred: boolean;
  /** Verifier findings (table, column and count only). */
  findings: string[];
}

export const emptyReplay = (): ReplayResult => ({ members: 0, fullApplied: 0, groupsApplied: 0, healed: 0, youngOrphans: 0, superseded: 0, statements: 0, deferred: false, findings: [] });

/** Pure: add b's counts into a. */
export function addReplay(a: ReplayResult, b: ReplayResult): void {
  a.members += b.members;
  a.fullApplied += b.fullApplied;
  a.groupsApplied += b.groupsApplied;
  a.healed += b.healed;
  a.youngOrphans += b.youngOrphans;
  a.superseded += b.superseded;
  a.statements += b.statements;
  a.deferred ||= b.deferred;
  a.findings.push(...b.findings);
}

/** Statements verifyMemberForgotten runs (one count per member key, plus one per Discord column of that table). */
const VERIFY_MEMBER_STATEMENTS = Object.values(FORGET_MANIFEST).reduce((n, t) => (t.action === "delete_rows" ? n + t.memberKeys.length * (1 + t.discordColumns.length) : n), 0);
/** Statements verifyGroupOff runs (memberFootprint: the Discord, device, contact, consent and section reads and the member count). */
const VERIFY_GROUP_STATEMENTS = 6;

interface RunCtx {
  readonly deps: ReplayDeps;
  readonly tenant: Tenant;
  readonly now: number;
  readonly guildId: string;
  readonly guildKeyHash: Uint8Array;
  readonly budget: StatementBudget;
  readonly verify: boolean;
  readonly out: ReplayResult;
}

const spend = (r: RunCtx, n: number) => {
  r.budget.spend(n);
  r.out.statements += n;
};

/** Append one `completed` for an old orphan cycle (its own receipt id; the member's keyed hashes). */
async function heal(r: RunCtx, memberKeyHash: Uint8Array, consentGroup: string | null): Promise<void> {
  await appendForgetEvent(r.deps.forgetLog, { receiptId: newHubId(), guildKeyHash: r.guildKeyHash, memberKeyHash, action: "completed", at: r.now, consentGroup });
  spend(r, 1);
  r.out.healed++;
}

/** Apply one member's plan. False: the budget cannot cover it (nothing was run for this member). */
async function replayMember(r: RunCtx, memberId: string, memberKeyHash: Uint8Array, plans: readonly CyclePlan[]): Promise<boolean> {
  r.out.youngOrphans += plans.filter((p) => p.youngOrphan).length;
  const heals = plans.filter((p) => p.healOrphan);
  const full = plans.find((p) => p.consentGroup === null && p.applyAt !== null);
  const ctx = { guildId: r.guildId, memberId };
  if (full) {
    // The full-member forget supersedes every group cycle of the member: their data goes with it.
    const calls = memberForgetCalls(memberId, r.now, await lookupHash(r.deps.keys, "member-tombstone", memberId));
    if (!r.budget.fits(calls.length + heals.length + (r.verify ? VERIFY_MEMBER_STATEMENTS : 0))) return false;
    await r.tenant.batch(ctx, calls);
    spend(r, calls.length);
    r.out.fullApplied++;
    if (r.verify) {
      const v = await verifyMemberForgotten(r.deps.members, ctx);
      spend(r, VERIFY_MEMBER_STATEMENTS);
      r.out.findings.push(...v.findings);
    }
    for (const p of heals) await heal(r, memberKeyHash, p.consentGroup);
    return true;
  }
  const groups = plans.filter((p): p is CyclePlan & { consentGroup: string; applyAt: number } => p.consentGroup !== null && p.applyAt !== null);
  if (!groups.length) return true;
  const worst = 1 + groups.length * (2 + (r.verify ? VERIFY_GROUP_STATEMENTS : 0)) + heals.length;
  if (!r.budget.fits(worst)) return false;
  const consents = (await r.tenant.query(ctx, "consentList", {})).rows;
  spend(r, 1);
  for (const p of groups) {
    const row = consents.find((c) => c["consent_group"] === p.consentGroup);
    const grantedAt = row?.["granted_at"];
    const active = row !== undefined && row["revoked_at"] === null && typeof grantedAt === "number";
    if (active && grantedAt > p.applyAt) {
      r.out.superseded++;
      continue;
    }
    if (active) {
      const calls: Call[] = [
        // revoked_at may not precede granted_at (0001's CHECK), even if the forget_log clock ran ahead of this one.
        ["consentRevoke", { consent_group: p.consentGroup, revoked_at: Math.max(r.now, grantedAt) }],
        ["auditInsert", { at: r.now, actor_member_id: null, action: "consent_revoke", subject_member_id: memberId }],
      ];
      await r.tenant.batch(ctx, calls);
      spend(r, calls.length);
      r.out.groupsApplied++;
      if (r.verify) {
        const v = await verifyGroupOff(r.deps.members, { ...ctx, consentGroup: p.consentGroup });
        spend(r, VERIFY_GROUP_STATEMENTS);
        r.out.findings.push(...v.findings);
      }
    }
    // Applied now, or already off (revoked, or no consent row at all): an old orphan is finished.
    if (p.healOrphan) await heal(r, memberKeyHash, p.consentGroup);
  }
  return true;
}

/**
 * Replay forget_log against one guild of the member D1 at `now`: every present member's cycles, as planned above. With
 * a budget, it stops before a step the budget cannot cover (deferred: the next run carries on; every step is
 * idempotent). Throws if the guild's member list fills MAX_LIMIT (fail closed: never skip a member).
 */
export async function replayGuild(deps: ReplayDeps, guildId: string, now: number, budget: StatementBudget = new StatementBudget(Infinity), opts: ReplayOptions = {}): Promise<ReplayResult> {
  const out = emptyReplay();
  const tenant = deps.tenant.withClock(fixedClock(now));
  if (!budget.fits(2)) return { ...out, deferred: true };
  const listed = (await tenant.query({ guildId }, "memberListAll", { limit: MAX_LIMIT })).rows;
  const r: RunCtx = { deps, tenant, now, guildId, guildKeyHash: await lookupHash(deps.keys, "forget-guild", guildId), budget, verify: opts.verify ?? true, out };
  spend(r, 1);
  if (listed.length >= MAX_LIMIT) throw new Error("replay: the guild's member list reached its cap");
  const members = listed.map((row) => String(row["member_id"])).sort();
  for (let i = 0; i < members.length; i += MEMBER_EVENTS_MAX_MEMBERS) {
    const chunk = members.slice(i, i + MEMBER_EVENTS_MAX_MEMBERS);
    const hashes = await Promise.all(chunk.map((m) => lookupHash(deps.keys, "forget-member", m)));
    const byMember = new Map<string, PlanEvent[]>();
    for (let after = 0; ; ) {
      if (!budget.fits(1)) return { ...out, deferred: true };
      const page = await memberEventsPage(deps.forgetLog, r.guildKeyHash, hashes, after, MEMBER_EVENTS_PAGE);
      spend(r, 1);
      for (const e of page) {
        const k = toHex(e.memberKeyHash);
        byMember.set(k, [...(byMember.get(k) ?? []), e]);
      }
      const last = page.at(-1);
      if (page.length < MEMBER_EVENTS_PAGE || !last) break;
      after = last.eventId;
    }
    out.members += chunk.length;
    for (const [j, memberId] of chunk.entries()) {
      const hash = hashes[j];
      const events = hash ? byMember.get(toHex(hash)) : undefined;
      if (!hash || !events) continue;
      if (!(await replayMember(r, memberId, hash, planCycles(events, now)))) return { ...out, deferred: true };
    }
  }
  return out;
}

/** Replay every guild of the member D1 (the guild cursor, a page at a time), with no budget. */
export async function replayAll(deps: ReplayDeps, now: number, opts: ReplayOptions = {}): Promise<ReplayResult & { guilds: number }> {
  const out = emptyReplay();
  let guilds = 0;
  for (let after: string | null = null; ; ) {
    const page: string[] = await deps.tenant.guildPage(after, GUILD_PAGE);
    out.statements++;
    for (const g of page) {
      addReplay(out, await replayGuild(deps, g, now, new StatementBudget(Infinity), opts));
      guilds++;
    }
    if (page.length < GUILD_PAGE) break;
    after = page.at(-1) ?? null;
  }
  return { ...out, guilds };
}
