// Forget verifier (H-07a; MODULE rule 12: a verifier over every table, including encrypted Discord IDs and
// linked-role connections). Read-only: it runs SELECT count statements on the member D1 and returns findings; it
// never writes, never returns a row, and a finding names a table, a column and a count, never a value or an id.
//
// It reads the member D1 directly (the third file allowed to, test/unit/db-call-ban.test.ts), not through the tenant
// layer: the tenant layer reads a section only while it is live and covered by an active consent (CONSENT_GUARD,
// expires_at > now), which hides exactly the rows a verifier must find (an expired, revoked or uncovered section).
// Every statement is a SELECT built from FORGET_MANIFEST's table and column names (identifiers checked against a
// fixed shape, never from a request) and binds the guild id first (WHERE guild_id = ? AND …); nothing here runs
// .run, .batch or .exec (test/integration/forget-verify.test.ts records every statement).
//
//   * verifyGroupOff: after a consent group is turned off (POST /v1/consent/revoke), the member holds no active
//     consent for the group (the soft revoke keeps the row, revoked) and no section of the group, and the member row
//     is still there. Given the member's footprint from before the revoke (memberFootprint), it also checks that
//     nothing else of the member changed: devices, other groups' consents and sections, contact opt-ins, and every
//     Discord / linked-role column.
//   * verifyMemberForgotten: every delete_rows table of FORGET_MANIFEST holds zero rows with the member in any of its
//     member keys (audit actor and subject, invite creator and redeemer, consent, sections, devices, …) and every
//     Discord column of such a row is gone with it. keep_hashed tables (tombstone) hold hashed keys only, so a member
//     tombstone is the one allowed residue, with the lifetime H-07b states; no_member_data tables are not walked.
//     H-07a landed it unmounted. H-07b's tests run it after every leave-and-forget and officer removal
//     (test/integration/forget.test.ts); H-07c's replay (src/forget/replay.ts) runs it after every forget it re-applies. The
//     routes do not (it is read-only cost).
import type { D1Database, D1Value } from "../db/d1.ts";
import { CATALOG_KEY_RE, ID_RE } from "../db/tenant.ts";
import { FORGET_MANIFEST, type ForgetManifest } from "./manifest.ts";

export interface VerifyResult {
  readonly ok: boolean;
  /** Each names a table, column and count: never a value, an id or a body. */
  readonly findings: readonly string[];
}

export interface MemberTarget {
  readonly guildId: string;
  readonly memberId: string;
}

export interface GroupTarget extends MemberTarget {
  readonly consentGroup: string;
}

/** What verifyGroupOff compares before and after a group-off: counts and on/off states only, no value or id. */
export interface MemberFootprint {
  readonly memberRows: number;
  readonly devices: { readonly rows: number; readonly revoked: number };
  readonly contacts: { readonly rows: number; readonly stopped: number };
  /** Per Discord / linked-role column of the member row (FORGET_MANIFEST.member.discordColumns): non-null count. */
  readonly discord: Readonly<Record<string, number>>;
  /** Per consent group: "active" or "revoked". */
  readonly consents: Readonly<Record<string, "active" | "revoked">>;
  /** Per consent group: stored section rows (live or not, covered or not). */
  readonly sections: Readonly<Record<string, number>>;
}

const IDENT = /^[a-z][a-z0-9_]{0,63}$/;

function ident(name: string): string {
  if (!IDENT.test(name)) throw new TypeError("forget verify: bad identifier");
  return name;
}

function checkMember(t: MemberTarget): void {
  if (typeof t.guildId !== "string" || !ID_RE.test(t.guildId) || typeof t.memberId !== "string" || !ID_RE.test(t.memberId)) throw new TypeError("forget verify: guildId and memberId must be hub ids");
}

/** One SELECT, guild id bound first; returns the rows. Never .run, .batch or .exec. */
async function select<T>(db: D1Database, sql: string, ...binds: D1Value[]): Promise<T[]> {
  if (!sql.startsWith("SELECT ") || !sql.includes(" WHERE guild_id = ? AND ")) throw new Error("forget verify: read-only, guild-scoped statements only");
  return (await db.prepare(sql).bind(...binds).all<T>()).results;
}

async function count(db: D1Database, sql: string, ...binds: D1Value[]): Promise<number> {
  const n = (await select<{ n: number }>(db, sql, ...binds))[0]?.n;
  if (typeof n !== "number") throw new Error("forget verify: no count");
  return n;
}

const done = (findings: string[]): VerifyResult => ({ ok: findings.length === 0, findings });

/** The member's footprint (counts and states only), for verifyGroupOff's before/after comparison. */
export async function memberFootprint(members: D1Database, target: MemberTarget): Promise<MemberFootprint> {
  checkMember(target);
  const { guildId: g, memberId: m } = target;
  const discordCols = FORGET_MANIFEST.member.discordColumns.map(ident);
  const discordRow = (await select<Record<string, number>>(members, `SELECT ${discordCols.map((c) => `count(${c}) AS ${c}`).join(", ")} FROM member WHERE guild_id = ? AND member_id = ?`, g, m))[0] ?? {};
  const discord: Record<string, number> = {};
  for (const c of discordCols) discord[c] = discordRow[c] ?? 0;
  const dev = (await select<{ rows: number; revoked: number }>(members, "SELECT count(*) AS rows, count(revoked_at) AS revoked FROM device WHERE guild_id = ? AND member_id = ?", g, m))[0];
  const con = (await select<{ rows: number; stopped: number }>(members, "SELECT count(*) AS rows, count(stopped_at) AS stopped FROM contact_consent WHERE guild_id = ? AND member_id = ?", g, m))[0];
  const consents: Record<string, "active" | "revoked"> = {};
  for (const r of await select<{ consent_group: string; revoked_at: number | null }>(members, "SELECT consent_group, revoked_at FROM consent WHERE guild_id = ? AND member_id = ?", g, m)) consents[r.consent_group] = r.revoked_at === null ? "active" : "revoked";
  const sections: Record<string, number> = {};
  for (const r of await select<{ consent_group: string; n: number }>(members, "SELECT consent_group, count(*) AS n FROM section WHERE guild_id = ? AND member_id = ? GROUP BY consent_group", g, m)) sections[r.consent_group] = r.n;
  return {
    memberRows: await count(members, "SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g, m),
    devices: { rows: dev?.rows ?? 0, revoked: dev?.revoked ?? 0 },
    contacts: { rows: con?.rows ?? 0, stopped: con?.stopped ?? 0 },
    discord,
    consents,
    sections,
  };
}

/**
 * After a group-off: no active consent and no section of `consentGroup` for the member, and the member row is still
 * there. With `before` (memberFootprint taken before the revoke), also: nothing else of the member changed.
 */
export async function verifyGroupOff(members: D1Database, target: GroupTarget, before?: MemberFootprint): Promise<VerifyResult> {
  checkMember(target);
  if (typeof target.consentGroup !== "string" || !CATALOG_KEY_RE.test(target.consentGroup)) throw new TypeError("forget verify: consentGroup must be a catalog key");
  const group = target.consentGroup;
  const after = await memberFootprint(members, target);
  const out: string[] = [];
  if (after.consents[group] === "active") out.push("consent: the group's consent is still active");
  const left = after.sections[group] ?? 0;
  if (left > 0) out.push(`section: ${String(left)} row(s) of the group remain`);
  if (after.memberRows !== 1) out.push("member: the member row is gone (a group-off must keep it)");
  if (before) {
    const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
    if (after.memberRows !== before.memberRows) out.push("member: row count changed");
    if (!same(after.devices, before.devices)) out.push("device: the member's devices changed");
    if (!same(after.contacts, before.contacts)) out.push("contact_consent: the member's contact opt-ins changed");
    for (const c of Object.keys(before.discord)) if (after.discord[c] !== before.discord[c]) out.push(`member.${c}: changed`);
    const others = (r: Readonly<Record<string, unknown>>) => Object.fromEntries(Object.entries(r).filter(([k]) => k !== group).sort(([a], [b]) => (a < b ? -1 : 1)));
    if (!same(others(after.consents), others(before.consents))) out.push("consent: another group's consent changed");
    if (!same(others(after.sections), others(before.sections))) out.push("section: another group's sections changed");
  }
  return done(out);
}

/**
 * A forgotten member: every delete_rows table of `manifest` (default FORGET_MANIFEST) holds zero rows naming the
 * member in any member key, and so none of their Discord columns. keep_hashed tables (hashed keys only: the member
 * tombstone, the allowed residue) and no_member_data tables hold no member key and are not walked.
 */
export async function verifyMemberForgotten(members: D1Database, target: MemberTarget, manifest: ForgetManifest = FORGET_MANIFEST): Promise<VerifyResult> {
  checkMember(target);
  const out: string[] = [];
  for (const [table, entry] of Object.entries(manifest)) {
    if (entry.action === "keep_hashed" || entry.action === "no_member_data") continue;
    if (entry.action !== "delete_rows" || entry.memberKeys.length === 0) throw new Error("forget verify: a manifest table cannot be verified");
    const t = ident(table);
    for (const key of entry.memberKeys.map(ident)) {
      const n = await count(members, `SELECT count(*) AS n FROM ${t} WHERE guild_id = ? AND ${key} = ?`, target.guildId, target.memberId);
      if (n > 0) out.push(`${t}.${key}: ${String(n)} row(s) still hold the member`);
      for (const col of entry.discordColumns.map(ident)) {
        const d = await count(members, `SELECT count(${col}) AS n FROM ${t} WHERE guild_id = ? AND ${key} = ?`, target.guildId, target.memberId);
        if (d > 0) out.push(`${t}.${col}: ${String(d)} Discord value(s) of the member remain`);
      }
    }
  }
  return done(out);
}
