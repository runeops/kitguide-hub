// Rehearsal device keys (scripts/rehearsal-client.mjs): one fresh Ed25519 key per guild, in memory only (the private key is
// non-extractable; only the raw public key is exported), signed over the hub's own canonical string (src/auth/device-key.ts).
import { canonicalString, deviceIdFor, HEADERS } from "../../src/auth/device-key.ts";

/** @typedef {Awaited<ReturnType<typeof crypto.subtle.importKey>>} Key */
const bytes = (/** @type {string} */ s) => new TextEncoder().encode(s);

/** Pure of I/O. @param {string} guildId */
export async function newDevice(guildId) {
  const { privateKey, publicKey } = /** @type {{ privateKey: Key, publicKey: Key }} */ (/** @type {unknown} */ (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])));
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  const deviceId = await deviceIdFor(raw);
  let last = 0;
  return {
    publicKey: Buffer.from(raw).toString("base64url"),
    deviceId,
    /** Signs the exact body bytes; the timestamp is max(now, last + 1), so none is reused. `guild` (default this device's) is named in
     * the header and the signed string. @param {string} method @param {string} path @param {string} body @param {number} now @param {string} [guild] */
    async signed(method, path, body, now, guild = guildId) {
      const timestamp = String((last = Math.max(now, last + 1)));
      const bodySha256Hex = Buffer.from(await crypto.subtle.digest("SHA-256", bytes(body))).toString("hex");
      const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, bytes(canonicalString({ method, path, timestamp, guildId: guild, deviceId, bodySha256Hex })));
      return { headers: { [HEADERS.guild]: guild, [HEADERS.device]: deviceId, [HEADERS.timestamp]: timestamp, [HEADERS.signature]: Buffer.from(signature).toString("base64") }, body };
    },
  };
}
