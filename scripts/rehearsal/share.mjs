// Phase `share` (scripts/rehearsal-client.mjs): after pair, each guild's member grants addons.inventory at the catalog's current
// versions, uploads the committed synthetic share fixture (only its stamps reset from the injected clock) and reads back GET
// /v1/me and the guild matrix. Pure, no I/O: the fixture is a JSON import, cloned, never written; replies are checked by shape.
import fixture from "../../formats/guildhub/v1/fixtures/valid/share.json" with { type: "json" };
import { CATALOG } from "../../src/validate/catalog.ts";
const KIND = "addons.inventory";
const CELL = "age_ms,audience,catalog_version,confidence,consent_group,data,expires_at,kind,observed_at,received_at,refreshed_at,section_version,source,stale_band";
const FAMILIES = JSON.stringify(fixture.sections.flatMap((s) => s.entries.map((e) => e.family)));
/** `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fraction). @param {number} ms */
const stamp = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** The grant body at the catalog's current versions (src/validate/catalog.ts), never a literal. */
export const grantBody = () => ({ consent_group: KIND, catalog_version: CATALOG.catalog_version, section_version: CATALOG.sections.find((s) => s.consent_group === KIND)?.section_version });
/** The fixture as an upload body read at `now`: generated_at now - 1 s, each section's observed_at now - 5 s; nothing else. @param {number} now */
export function shareBody(now) {
  const doc = structuredClone(fixture);
  doc.generated_at = stamp(now - 1000);
  for (const s of doc.sections) s.observed_at = stamp(now - 5000);
  return doc;
}
/** The four replies' exact shapes (src/routes/consent.ts, upload.ts, me.ts serveSection, read.ts): every level's own keys, one
 * consent, one section, one sharer (the caller). @param {(v: any, keys: string) => boolean} exact @returns {Record<string, (j: any) => boolean>} */
export function shapes(exact) {
  const one = (/** @type {any} */ a, /** @type {(x: any) => boolean} */ f) => Array.isArray(a) && a.length === 1 && f(a[0]);
  const cell = (/** @type {any} */ c) => exact(c, CELL) && c.kind === KIND && c.source === "addon_files" && c.confidence === "verified" && Number.isInteger(c.age_ms)
    && exact(c.data, "entries") && Array.isArray(c.data.entries) && JSON.stringify(c.data.entries.map((/** @type {any} */ e) => e?.family)) === FAMILIES;
  const g = grantBody();
  return {
    grant: (j) => exact(j, "audience,catalog_version,consent_group,granted_at,ok,section_version") && j.ok === true && j.consent_group === KIND && j.catalog_version === g.catalog_version && j.section_version === g.section_version,
    upload: (j) => exact(j, "ok,received_at,sections") && j.ok === true && one(j.sections, (s) => exact(s, "expires_at,kind,result") && s.kind === KIND && ["stored", "kept_newer"].includes(s.result)),
    mine: (j) => exact(j, "consents,contact,discord_linked,member,ok,sections,served_at") && j.ok === true && exact(j.member, "role,status") && j.member.status === "active"
      && one(j.consents, (c) => exact(c, "audience,catalog_version,consent_group,granted_at,section_version") && c.consent_group === KIND) && one(j.sections, cell),
    matrix: (j) => exact(j, "ok,served_at,sharers,viewer") && j.ok === true && exact(j.viewer, "role") && one(j.sharers, (s) => exact(s, "is_self,member_id,sections") && s.is_self === true && one(s.sections, cell)),
  };
}
