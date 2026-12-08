// GET /v1/guild/addons (H-06b): the guild addon matrix. The live, covered catalog sections (catalog v1:
// addons.inventory) of the active members of the signer's guild who share them, cut to what the viewer's role may see.
// Contract: docs/device-auth.md "Guild addon matrix (H-06b)"; tests: test/integration/guild-addons.test.ts (with the
// cross-tenant harness test/helpers-isolation.ts), test/unit/audience.test.ts and test/unit/read-matrix.test.ts.
//
// A signed READ, like GET /v1/me: KG-SIG-V1 over the GET, empty body, no query string. It writes nothing: no
// request_nonce row, no reservation, no audit. One clock read per request (fixedClock, Tenant.withClock): the expiry
// comparison, every age and every stale band use the same `now`, returned as served_at.
//
//   1. requireSigner (its readSignedRequest refuses any "?" first: 400 bad_request), then 401 auth_missing /
//      auth_stale, then the unrevoked device the header names in the header's guild and the signature against its
//      stored key (deviceFind): unknown, revoked or replaced device, another guild's, or a bad signature: 401
//      auth_invalid, with nothing about any member.
//   2. A body: 400 bad_request (a GET carries none).
//   3. guildGet: a closed guild is 403 guild_closed. A frozen guild still serves (freeze refuses writes, not this read).
//   4. memberGet: no member row (removed) is 401 auth_invalid; pending is 403 member_pending; suspended is 403
//      member_suspended. Active members, officers and owners read on.
//   5. memberListStatus (the guild's active members) and sectionMatrixGuild per kind in matrixKinds(role) (live, covered:
//      expires_at > now AND CONSENT_GUARD; a self-only kind is never read), guild-scoped, each at most MATRIX_LIMIT.
//      Hitting the cap is 500 matrix_too_large, never a truncated list that might omit a live sharer.
//
// Who is listed: a sharer is an active member of the signer's guild with at least one live, covered section of a kind
// the viewer's role may see. Everyone else (no section, consent revoked, expired, pending, suspended, removed, or only
// sections the viewer may not see) is not listed at all: no stub, no "not sharing" flag, no count (D-026).
// Who sees what (audienceVisible): a catalog audience "guild" is seen by members, officers and owners; "officers" by
// officers and owners only; "hub" and any audience the hub does not know by nobody. The rule applies to a whole
// section and to each of its fields (a hidden field takes its sub-fields with it). A self-only kind (F1:
// core.confirmation, D-022) is in no role's view, the viewer's own row included; only GET /v1/me and /kit serve it.
// A sharer is named by their hub member_id (opaque, per guild) and nothing else: never a guild id, device id, key,
// code, hash or Discord ID. Values go out through the catalog only (serveSection, as in GET /v1/me). Nothing here logs.
import { requireSigner, type SignerDeps } from "../auth/device-key.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { CATALOG, compileSection, type Catalog } from "../validate/catalog.ts";
import type { HubDeps } from "./deps.ts";
import { byKey, serveSection, type CatalogView, type ServedSectionDef } from "./me.ts";

export type ViewerRole = "member" | "officer" | "owner";

/**
 * Catalog audience -> the roles that may see it in the matrix. "hub" (never shown to other members) is deliberately
 * absent, and so is any audience the hub does not know: both are seen by nobody (fail closed).
 */
export const AUDIENCE_ROLES: Readonly<Record<string, readonly ViewerRole[]>> = {
  guild: ["member", "officer", "owner"],
  officers: ["officer", "owner"],
};

/** Pure: may a viewer with `role` see a section or field whose catalog audience is `audience`? */
export function audienceVisible(audience: string, role: ViewerRole): boolean {
  return Object.hasOwn(AUDIENCE_ROLES, audience) && (AUDIENCE_ROLES[audience] ?? []).includes(role);
}

/** Section kinds only their own member may see (D-022 "one self-only Hub interaction"): never in the matrix. */
export const SELF_ONLY_KINDS: ReadonlySet<string> = new Set(["core.confirmation"]);

/**
 * Pure: the part of `catalog` a viewer with `role` may see in other members' shares: each section whose audience is
 * visible and kind not self-only, holding only its visible fields. A field under a hidden field (`a` hides `a[].b`) is
 * hidden with it. A section whose own kind or observed_at field is hidden cannot be read and is served as `unreadable`.
 */
export function visibleCatalog(catalog: Catalog, role: ViewerRole): CatalogView {
  const sections = new Map<string, ServedSectionDef>();
  for (const s of catalog.sections) {
    if (SELF_ONLY_KINDS.has(s.kind) || !audienceVisible(s.audience, role)) continue;
    const hidden: string[] = [];
    const fields = s.fields.filter((f) => {
      const show = audienceVisible(f.audience, role) && !hidden.some((h) => f.path.startsWith(`${h}[].`) || f.path.startsWith(`${h}.`));
      if (!show) hidden.push(f.path);
      return show;
    });
    sections.set(s.kind, { section_version: s.section_version, audience: s.audience, node: compileSection(fields) });
  }
  return { catalogVersion: catalog.catalog_version, sections };
}

/** The hub catalog as each role sees it, compiled once. */
const VIEWS: Readonly<Record<ViewerRole, CatalogView>> = {
  member: visibleCatalog(CATALOG, "member"),
  officer: visibleCatalog(CATALOG, "officer"),
  owner: visibleCatalog(CATALOG, "owner"),
};

/** The section kinds a viewer with `role` may see in the matrix, from the catalog (VIEWS): each is one bound read. */
export function matrixKinds(role: ViewerRole): readonly string[] {
  return [...VIEWS[role].sections.keys()];
}

/**
 * Rows per guild-scoped read (memberListStatus, sectionMatrixGuild): the tenant layer's MAX_LIMIT. G1 has one matrix
 * kind and a guild of about 24 members (a few dozen at most), so neither read comes near it. There is no pagination:
 * requireComplete refuses a result that hits the cap, so a 200 is always a complete matrix.
 */
export const MATRIX_LIMIT = 1000;

/** Fail closed when a guild-scoped read hits `limit`: a 200 at the cap could silently omit a live sharer. */
export function requireComplete<T>(rows: readonly T[], limit: number = MATRIX_LIMIT): readonly T[] {
  if (rows.length >= limit) throw new HttpError(500, "matrix_too_large");
  return rows;
}

const isRole = (v: unknown): v is ViewerRole => v === "member" || v === "officer" || v === "owner";

/** GET /v1/guild/addons: see the top of this file for the order and docs/device-auth.md for the response shape. */
export async function readGuildAddons(request: Request, hub: HubDeps): Promise<Response> {
  // The one clock read of this request: everything below runs on `now`.
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at: Pick<SignerDeps, "tenant" | "clock" | "keys"> = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  const guild = { guildId: signer.guildId };
  const status = (await at.tenant.query(guild, "guildGet", {})).rows[0]?.["status"];
  if (status !== "active" && status !== "frozen") throw new HttpError(403, "guild_closed");
  const member = (await at.tenant.query({ guildId: signer.guildId, memberId: signer.memberId }, "memberGet", {})).rows[0];
  const role = member?.["role"];
  if (!member || !isRole(role)) throw new HttpError(401, "auth_invalid");
  if (member["status"] === "pending") throw new HttpError(403, "member_pending");
  if (member["status"] === "suspended") throw new HttpError(403, "member_suspended");
  if (member["status"] !== "active") throw new HttpError(401, "auth_invalid");

  const view = VIEWS[role];
  const active = new Set(requireComplete((await at.tenant.query(guild, "memberListStatus", { status: "active", limit: MATRIX_LIMIT })).rows).map((r) => r["member_id"]));
  const rows: Record<string, unknown>[] = [];
  for (const kind of matrixKinds(role)) rows.push(...requireComplete((await at.tenant.query(guild, "sectionMatrixGuild", { kind, limit: MATRIX_LIMIT })).rows));
  const byMember = new Map<string, Record<string, unknown>[]>();
  for (const r of rows) {
    const id = r["member_id"];
    const kind = r["kind"];
    if (typeof id !== "string" || !active.has(id) || typeof kind !== "string" || !view.sections.has(kind)) continue;
    const list = byMember.get(id) ?? [];
    list.push(serveSection(r, now, view));
    byMember.set(id, list);
  }
  const sharers = [...byMember.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([id, sections]) => ({ member_id: id, is_self: id === signer.memberId, sections: sections.sort(byKey("kind")) }));
  return json({ ok: true, served_at: now, viewer: { role }, sharers });
}
