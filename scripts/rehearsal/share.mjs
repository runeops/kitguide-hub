// Phase `share` (scripts/rehearsal-client.mjs): after pair, each guild's member grants addons.inventory at the catalog's current
// versions, uploads the committed synthetic share fixture (only its stamps reset from the injected clock) and reads back GET
// /v1/me and the guild matrix. Pure, no I/O: the fixture is a JSON import, cloned, never written; replies are checked by shape.
import fixture from "../../formats/guildhub/v1/fixtures/valid/share.json" with { type: "json" };
import { CATALOG } from "../../src/validate/catalog.ts";
const KIND = "addons.inventory";
const CELL = "age_ms,audience,catalog_version,confidence,consent_group,data,expires_at,kind,observed_at,received_at,refreshed_at,section_version,source,stale_band";
const ENTRIES = fixture.sections.flatMap((s) => s.entries);
const SEC = CATALOG.sections.find((s) => s.consent_group === KIND);
// Closed leaf sets from the hub source: roles and bands (src/routes/me.ts), contact kinds (src/db/columns.ts CONTACT_KINDS).
const [ROLES, BANDS, CONTACT] = [["member", "officer", "owner"], ["fresh", "aging", "stale"], ["board", "linked_role", "dm_weekly_recap", "dm_raid_ready"]];
// The catalog's own leaf rules: the served observed_at pattern and each entry field's type, nullability and enum.
const STAMP = new RegExp(SEC?.fields.find((f) => f.path === "sections[].observed_at")?.pattern ?? "^$");
const ENTRY = new Map((SEC?.fields ?? []).filter((f) => f.path.startsWith("sections[].entries[].")).map((f) => [f.path.slice(21), f]));
/** @param {any} f @param {unknown} v */
const fits = (f, v) => (v === null ? f?.nullable === true : f !== undefined && (f.type === "integer" ? Number.isSafeInteger(v) : typeof v === f.type) && (!f.enum || f.enum.includes(v)));
/** A non-negative safe integer; a hub timestamp (epoch ms) is also at or after the hub clock's floor, src/time.ts MIN_NOW_MS. */
const count = (/** @type {unknown} */ v) => Number.isSafeInteger(v) && /** @type {number} */ (v) >= 0;
const ms = (/** @type {unknown} */ v) => count(v) && /** @type {number} */ (v) >= Date.UTC(2026, 0, 1);
/** `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fraction). @param {number} t */
const stamp = (t) => new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");

/** The grant body at the catalog's current versions (src/validate/catalog.ts), never a literal. */
export const grantBody = () => ({ consent_group: KIND, catalog_version: CATALOG.catalog_version, section_version: SEC?.section_version });
/** The fixture as an upload body read at `now`: generated_at now - 1 s, each section's observed_at now - 5 s; nothing else. @param {number} now */
export function shareBody(now) {
  const doc = structuredClone(fixture);
  doc.generated_at = stamp(now - 1000);
  for (const s of doc.sections) s.observed_at = stamp(now - 5000);
  return doc;
}
/** The four replies' exact shapes (src/routes/consent.ts, upload.ts, me.ts serveSection, read.ts): every level's own keys and every
 * leaf typed (ids by the hub's ID_RE, timestamps safe integers, closed words, the catalog's versions and audience, the entries by
 * the catalog's field rules); one consent, one section, one sharer (the caller). @param {(v: any, keys: string) => boolean} exact
 * @param {RegExp} id @returns {Record<string, (j: any) => boolean>} */
export function shapes(exact, id) {
  const one = (/** @type {any} */ a, /** @type {(x: any) => boolean} */ f) => Array.isArray(a) && a.length === 1 && f(a[0]);
  const g = grantBody();
  const ours = (/** @type {any} */ o) => o.consent_group === KIND && o.catalog_version === g.catalog_version && o.section_version === g.section_version && o.audience === SEC?.audience;
  const entries = (/** @type {any} */ es) => Array.isArray(es) && es.length === ENTRIES.length
    && es.every((e, i) => exact(e, Object.keys(ENTRIES[i] ?? {}).sort().join()) && e.family === ENTRIES[i]?.family && Object.entries(e).every(([k, v]) => fits(ENTRY.get(k), v)));
  const cell = (/** @type {any} */ c) => exact(c, CELL) && c.kind === KIND && ours(c) && c.source === "addon_files" && c.confidence === "verified" && typeof c.observed_at === "string"
    && STAMP.test(c.observed_at) && count(c.age_ms) && [c.received_at, c.refreshed_at, c.expires_at].every(ms) && BANDS.includes(c.stale_band) && exact(c.data, "entries") && entries(c.data.entries);
  const contact = (/** @type {any} */ c) => exact(c, "kind,opted_in_at,stopped_at") && CONTACT.includes(c.kind) && ms(c.opted_in_at) && (c.stopped_at === null || ms(c.stopped_at));
  return {
    grant: (j) => exact(j, "audience,catalog_version,consent_group,granted_at,ok,section_version") && j.ok === true && ours(j) && ms(j.granted_at),
    upload: (j) => exact(j, "ok,received_at,sections") && j.ok === true && ms(j.received_at)
      && one(j.sections, (s) => exact(s, "expires_at,kind,result") && s.kind === KIND && ["stored", "kept_newer"].includes(s.result) && ms(s.expires_at)),
    mine: (j) => exact(j, "consents,contact,discord_linked,member,ok,sections,served_at") && j.ok === true && ms(j.served_at) && exact(j.member, "role,status") && j.member.status === "active"
      && ROLES.includes(j.member.role) && typeof j.discord_linked === "boolean" && Array.isArray(j.contact) && j.contact.every(contact)
      && one(j.consents, (c) => exact(c, "audience,catalog_version,consent_group,granted_at,section_version") && ours(c) && ms(c.granted_at)) && one(j.sections, cell),
    matrix: (j) => exact(j, "ok,served_at,sharers,viewer") && j.ok === true && ms(j.served_at) && exact(j.viewer, "role") && ROLES.includes(j.viewer.role)
      && one(j.sharers, (s) => exact(s, "is_self,member_id,sections") && s.is_self === true && typeof s.member_id === "string" && id.test(s.member_id) && one(s.sections, cell)),
  };
}
