// Phases `tenancy` and `forget` (scripts/rehearsal-client.mjs): the hub's exact refusals and the self-forget receipt. Pure, no
// I/O, nothing imported (the client passes its `exact` and the hub's ID_RE in, as share.mjs does).
/** Each refusal step and the one code it must answer, always with status 401 (src/auth/device-key.ts): a device unknown in the
 * header's guild, or a forgotten member's device, is auth_invalid (nothing confirms a forget); a replayed signed write auth_replayed. */
export const REFUSALS = Object.freeze({ cross_me: "auth_invalid", cross_matrix: "auth_invalid", replay: "auth_replayed", gone_me: "auth_invalid", gone_matrix: "auth_invalid", gone_device: "auth_invalid", gone_forget: "auth_invalid" });
/** One exact predicate per refusal step, and `forget`: the receipt of src/routes/forget.ts (keys exactly at, kind, ok, receipt_id;
 * the id by the hub's ID_RE; at a hub timestamp, a safe integer at or after 2026-01-01). @param {(v: any, keys: string) => boolean} exact
 * @param {RegExp} id @returns {Record<string, (j: any) => boolean>} */
export function shapes(exact, id) {
  const refused = Object.entries(REFUSALS).map(([step, code]) => [step, (/** @type {any} */ j) => exact(j, "error,ok") && j.ok === false && j.error === code]);
  return {
    ...Object.fromEntries(refused),
    forget: (j) => exact(j, "at,kind,ok,receipt_id") && j.ok === true && j.kind === "self_forget" && typeof j.receipt_id === "string" && id.test(j.receipt_id)
      && Number.isSafeInteger(j.at) && j.at >= Date.UTC(2026, 0, 1),
  };
}
