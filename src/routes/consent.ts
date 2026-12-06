// POST /v1/consent/grant (H-05c): a member's signed self-grant of share consent for one catalog consent group, at the
// current catalog version and that group's current section version (KITGUIDE §2 opt-in; MODULE rule 7). Contract:
// docs/device-auth.md "Consent grant (H-05c)". Revoke is H-07's; this route only grants (or re-grants).
//
// grantConsent, in this order. One clock read per request (fixedClock, Tenant.withClock), as in uploadShare.
//   0. Any "?" in the raw request URL, a bare trailing one included, is 400 bad_request and is never read: the member
//      and guild come only from the verified signer.
//   1. requireSigner with SIGNED_BODY_LIMIT (4,096; 413 body_too_large before any parsing), then the device pre-read
//      and the signature (401).
//   2. checkGrant (pure) on the verified bytes: the body is exactly {"consent_group","catalog_version",
//      "section_version"}; the group must be one the catalog names and both versions the current ones. A refusal here
//      (400 bad_request, 422 unknown_consent_group, 409 consent_version_mismatch) is answered only after guardFirst has
//      let replay (401 auth_replayed, never audited) and the guard's codes (403 guild_closed / guild_frozen (audited
//      once per request: no per-window marker, which is for uploads and heartbeats) / member_pending /
//      member_suspended) answer first. The probe never commits and writes nothing.
//   3. ONE signedBatch("consent_grant"): [guard, consentGrant, auditInsert (consent_grant; actor = subject = the
//      signer), trim]. The guard re-checks the device, the member (active, any role) and the guild (refused while
//      frozen or closed) inside the write's own transaction. consentGrant upserts the member's row for the group: a
//      re-grant at the same versions succeeds and clears an earlier revoked_at. The audience is the catalog's for the
//      group, never the body's.
//   4. 200 {"ok":true,"consent_group","audience","catalog_version","section_version","granted_at"}: catalog values
//      only, and the request's one clock reading.
// No error carries a body value. Nothing here logs.
import { guardFirst, requireSigner, signedBatch, type SignerDeps } from "../auth/device-key.ts";
import { AUDIENCES } from "../db/columns.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { CATALOG, type Catalog } from "../validate/catalog.ts";
import type { HubDeps } from "./deps.ts";

/** What a grant of one consent group binds: its section version and audience, from the catalog. */
export interface ConsentGroup {
  readonly sectionVersion: number;
  readonly audience: (typeof AUDIENCES)[number];
}

/**
 * Pure: the catalog's consent groups. A consent row holds one section version per group, so every section of a group
 * must share its section version and audience, and the audience must be one a consent row can hold (AUDIENCES).
 * Throws on any other shape, so a bad catalog fails closed at load (as src/validate/catalog.ts does).
 */
export function consentGroups(catalog: Pick<Catalog, "sections">): ReadonlyMap<string, ConsentGroup> {
  const out = new Map<string, ConsentGroup>();
  for (const s of catalog.sections) {
    const audience = AUDIENCES.find((a) => a === s.audience);
    if (!audience) throw new Error("catalog: a consent group's audience is not one a consent row can hold");
    const seen = out.get(s.consent_group);
    if (seen && (seen.sectionVersion !== s.section_version || seen.audience !== audience)) throw new Error("catalog: one consent group with two section versions or audiences");
    out.set(s.consent_group, { sectionVersion: s.section_version, audience });
  }
  return out;
}

/** The current catalog's consent groups (catalog v1: addons.inventory, section version 1, audience guild). */
export const CONSENT_GROUPS = consentGroups(CATALOG);

/** A grant the body asked for, checked against the current catalog. */
export interface Grant {
  readonly consentGroup: string;
  readonly audience: ConsentGroup["audience"];
  readonly catalogVersion: number;
  readonly sectionVersion: number;
}

export type GrantCheck =
  | { readonly ok: true; readonly grant: Grant }
  | { readonly ok: false; readonly status: 400 | 409 | 422; readonly error: "bad_request" | "unknown_consent_group" | "consent_version_mismatch" };

const BODY_KEYS = ["catalog_version", "consent_group", "section_version"] as const;

/**
 * Pure (no clock read, no I/O): the body's grant against `catalogVersion` and `groups` (default: the current catalog).
 * Not a JSON object of exactly the three keys (string group, integer versions): 400 bad_request. A group the catalog
 * does not name: 422 unknown_consent_group. A catalog or section version other than the current one: 409
 * consent_version_mismatch. Never echoes a value.
 */
export function checkGrant(body: Uint8Array, catalogVersion: number = CATALOG.catalog_version, groups: ReadonlyMap<string, ConsentGroup> = CONSENT_GROUPS): GrantCheck {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return { ok: false, status: 400, error: "bad_request" };
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return { ok: false, status: 400, error: "bad_request" };
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.length !== BODY_KEYS.length || keys.some((k, i) => k !== BODY_KEYS[i])) return { ok: false, status: 400, error: "bad_request" };
  const group = o["consent_group"];
  const cv = o["catalog_version"];
  const sv = o["section_version"];
  if (typeof group !== "string" || !Number.isSafeInteger(cv) || !Number.isSafeInteger(sv)) return { ok: false, status: 400, error: "bad_request" };
  const g = groups.get(group);
  if (!g) return { ok: false, status: 422, error: "unknown_consent_group" };
  if (cv !== catalogVersion || sv !== g.sectionVersion) return { ok: false, status: 409, error: "consent_version_mismatch" };
  return { ok: true, grant: { consentGroup: group, audience: g.audience, catalogVersion, sectionVersion: g.sectionVersion } };
}

/** POST /v1/consent/grant: see the top of this file for the order and the response shape. */
export async function grantConsent(request: Request, hub: HubDeps): Promise<Response> {
  if (request.url.includes("?")) throw new HttpError(400, "bad_request");
  // The one clock read of this request: everything below runs on `now`.
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at: Pick<SignerDeps, "tenant" | "clock" | "keys"> = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at);
  const checked = checkGrant(signer.body);
  if (!checked.ok) {
    await guardFirst(at, signer, "consent_grant");
    throw new HttpError(checked.status, checked.error);
  }
  const { grant } = checked;
  const [row] = await signedBatch(at, signer, "consent_grant", { guildId: signer.guildId, memberId: signer.memberId }, [
    ["consentGrant", { consent_group: grant.consentGroup, audience: grant.audience, catalog_version: grant.catalogVersion, section_version: grant.sectionVersion, granted_at: now }],
    ["auditInsert", { at: now, actor_member_id: signer.memberId, action: "consent_grant", subject_member_id: signer.memberId }],
  ]);
  // An upsert of the signer's own row: it inserts or updates exactly one row once the guard has passed.
  if (row?.changes !== 1) throw new Error("consent grant: row not written");
  return json({ ok: true, consent_group: grant.consentGroup, audience: grant.audience, catalog_version: grant.catalogVersion, section_version: grant.sectionVersion, granted_at: now });
}
