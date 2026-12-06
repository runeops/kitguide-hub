// H-08b: the hub-wide unsigned upload freeze (Kitguide Lead rulings 2026-12-06: env-var storage, option 2). The
// operator sets and clears the HUB_UPLOAD_FREEZE env var at deploy time; it is not a secret, not a binding and not a
// D1 row, and nothing in the hub writes it. This file only reads a value it is handed: no imports, no I/O, no writes.
//
// Only the exact string "off" allows uploads. "on", and every other input (missing, null, a non-string, empty,
// whitespace, other casing or spelling, "true", "false", "1", "0", anything else), is unreadable or invalid and fails
// closed: uploads are frozen. Fail closed freezes uploads only: hubDeps never throws for this flag, so reads and forget
// keep working. POST /v1/upload answers 503 upload_frozen after requireSigner (src/routes/upload.ts). Officers can't
// lift the hub-wide freeze; that's on purpose, since it's the operator's kill switch (docs/MODULE.md). The per-guild
// guild.status freeze and the signed config's upload_freeze field (H-08c) are separate.

/** The env var's name (docs/MODULE.md). */
export const UPLOAD_FREEZE_VAR = "HUB_UPLOAD_FREEZE";

/** Pure: true (uploads frozen) unless `raw` is exactly the string "off". */
export function uploadsFrozen(raw: unknown): boolean {
  return raw !== "off";
}
