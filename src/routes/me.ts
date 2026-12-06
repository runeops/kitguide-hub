// GET /v1/me (H-06a): my-sharing, "everything held about me". The signer's own live, covered sections and unrevoked
// consent grants, so a member can see exactly what they share. Contract: docs/device-auth.md "My sharing (H-06a)";
// tests: test/integration/me.test.ts and the cross-tenant harness test/helpers-isolation.ts.
//
// A signed READ, like GET /v1/devices/me: KG-SIG-V1 over the GET, empty body, no query string. It changes no state, so
// it writes nothing: no request_nonce row, no reservation, no audit. One clock read per request (fixedClock,
// Tenant.withClock): the expiry comparison, every age and every stale band use the same `now`, returned as served_at.
//
//   1. requireSigner (its readSignedRequest refuses any "?" first: 400 bad_request), then 401 auth_missing /
//      auth_stale, then the unrevoked device the header names in the header's guild and the signature against its
//      stored key (deviceFind): unknown, revoked or replaced device, another guild's, or a bad signature: 401
//      auth_invalid, with nothing about the member.
//   2. A body: 400 bad_request (a GET carries none).
//   3. guildGet: a closed guild is 403 guild_closed. A frozen guild still serves (freeze refuses writes, not this read).
//   4. memberGet: no member row (removed) is 401 auth_invalid. Pending and suspended members read their own rows.
//   5. sectionListMember (expires_at > now AND CONSENT_GUARD, member-scoped) and consentList (revoked rows dropped).
// Only catalog fields are served, never a raw row: no guild, member or device id, key, code, hash or Discord ID. A
// stored section is projected through its catalog section (src/validate/catalog.ts SECTIONS), so a key outside the
// catalog is never served. Nothing here logs.
import { requireSigner, type SignerDeps } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { CATALOG, SECTIONS, type Node } from "../validate/catalog.ts";
import type { HubDeps } from "./deps.ts";

/** Stale bands, from the section's refreshed_at (its last upload or heartbeat): fresh up to 24 h, aging up to 7 d. */
export const FRESH_MAX_MS = 24 * 60 * 60 * 1000;
export const AGING_MAX_MS = 7 * FRESH_MAX_MS;

export type StaleBand = "fresh" | "aging" | "stale";

/** Pure: the band of a section last refreshed at `refreshedAt`, at `now` (edges inclusive: exactly 24 h is fresh). */
export function staleBand(refreshedAt: number, now: number): StaleBand {
  const since = now - refreshedAt;
  if (since <= FRESH_MAX_MS) return "fresh";
  return since <= AGING_MAX_MS ? "aging" : "stale";
}

/** Why a stored section's catalog fields are null: its kind or versions are not in the hub's catalog, or its copy does not fit them. */
export type SectionUnknownReason = "not_in_catalog" | "unreadable";

/** The section-level catalog fields lifted out of `data` (the rest of the section's catalog fields stay in `data`). */
const LIFTED = ["kind", "section_version", "consent_group", "observed_at", "source", "confidence"] as const;

const MEMBER_STATUSES: ReadonlySet<unknown> = new Set(["pending", "active", "suspended"]);
const ROLES: ReadonlySet<unknown> = new Set(["member", "officer", "owner"]);

const BAD = Symbol("bad");

/** Pure: `v` cut down to the catalog's fields under `node`, or BAD when it does not fit them (a type the catalog does not allow). */
function project(node: Node, v: unknown): unknown {
  if (node.node === "leaf") {
    if (v === null) return node.nullable ? null : BAD;
    if (node.type === "integer") return Number.isSafeInteger(v) ? v : BAD;
    return typeof v === node.type ? v : BAD;
  }
  if (node.node === "array") {
    if (!Array.isArray(v) || node.item === "section") return BAD;
    const item = node.item;
    const out = v.map((x) => project(item, x));
    return out.includes(BAD) ? BAD : out;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return BAD;
  const o = v as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, child] of node.props) {
    if (!Object.hasOwn(o, k)) continue;
    const p = project(child, o[k]);
    if (p === BAD) return BAD;
    out[k] = p;
  }
  return out;
}

const num = (v: unknown): number => {
  if (typeof v !== "number") throw new Error("me: a section time is not a number");
  return v;
};

/**
 * Pure: one stored section row (sectionListMember) as served at `now`. Hub fields: kind, consent group, audience (the
 * catalog's), versions, received_at, refreshed_at, expires_at; age_ms = now - observed_at (never below 0); stale_band
 * from refreshed_at. Catalog fields: source, confidence and observed_at (the stored stamp, exactly as uploaded) lifted,
 * and `data`, the section's other catalog fields. When the row's kind and versions are not in the current catalog, or
 * its stored copy does not fit them, source, confidence and data are null with `unknown_reason`, and observed_at is the
 * stored millisecond stamp (never a guess and never 0).
 */
export function serveSection(row: Readonly<Record<string, unknown>>, now: number): Record<string, unknown> {
  const kind = row["kind"];
  const sectionVersion = row["section_version"];
  const catalogVersion = row["catalog_version"];
  const observedMs = num(row["observed_at"]);
  const refreshedAt = num(row["refreshed_at"]);
  const hub = {
    kind,
    consent_group: row["consent_group"],
    catalog_version: catalogVersion,
    section_version: sectionVersion,
  };
  const timing = {
    age_ms: Math.max(0, now - observedMs),
    received_at: num(row["received_at"]),
    refreshed_at: refreshedAt,
    stale_band: staleBand(refreshedAt, now),
    expires_at: num(row["expires_at"]),
  };
  const def = typeof kind === "string" ? SECTIONS.get(kind) : undefined;
  const cat = CATALOG.sections.find((s) => s.kind === kind && s.section_version === sectionVersion);
  const unknown = (reason: SectionUnknownReason) => ({
    ...hub, audience: cat?.audience ?? null, source: null, confidence: null, observed_at: new Date(observedMs).toISOString(), ...timing, data: null, unknown_reason: reason,
  });
  if (!def || !cat || def.version !== sectionVersion || catalogVersion !== CATALOG.catalog_version) return unknown("not_in_catalog");
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(row["body"]));
  } catch {
    return unknown("unreadable");
  }
  const projected = project(def.node, parsed);
  if (projected === BAD || typeof projected !== "object" || projected === null) return unknown("unreadable");
  const fields = projected as Record<string, unknown>;
  if (fields["kind"] !== kind || typeof fields["observed_at"] !== "string") return unknown("unreadable");
  const data: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) if (!(LIFTED as readonly string[]).includes(k)) data[k] = v;
  return { ...hub, audience: cat.audience, source: fields["source"] ?? null, confidence: fields["confidence"] ?? null, observed_at: fields["observed_at"], ...timing, data };
}

const byKey = (key: string) => (a: Record<string, unknown>, b: Record<string, unknown>) => String(a[key]).localeCompare(String(b[key]));

/** GET /v1/me: see the top of this file for the order and docs/device-auth.md for the response shape. */
export async function readMe(request: Request, hub: HubDeps): Promise<Response> {
  // The one clock read of this request: everything below runs on `now`.
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at: Pick<SignerDeps, "tenant" | "clock" | "keys"> = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  const guild = { guildId: signer.guildId };
  const self = { guildId: signer.guildId, memberId: signer.memberId };
  const status = (await at.tenant.query(guild, "guildGet", {})).rows[0]?.["status"];
  if (status !== "active" && status !== "frozen") throw new HttpError(403, "guild_closed");
  const member = (await at.tenant.query(self, "memberGet", {})).rows[0];
  if (!member || !MEMBER_STATUSES.has(member["status"]) || !ROLES.has(member["role"])) throw new HttpError(401, "auth_invalid");
  const sections = (await at.tenant.query(self, "sectionListMember", {})).rows.map((r) => serveSection(r, now)).sort(byKey("kind"));
  const consents = (await at.tenant.query(self, "consentList", {})).rows
    .filter((r) => r["revoked_at"] === null)
    .map((r) => ({ consent_group: r["consent_group"], audience: r["audience"], catalog_version: r["catalog_version"], section_version: r["section_version"], granted_at: r["granted_at"] }))
    .sort(byKey("consent_group"));
  return json({ ok: true, served_at: now, member: { status: member["status"], role: member["role"] }, sections, consents });
}
