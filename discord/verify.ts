// Discord request-signature seam (D-025; H-12 adds the real verifier). Discord signs every interaction with the
// application's Ed25519 key over the UTF-8 bytes of `X-Signature-Timestamp + raw body`; the hub checks it against the
// application's public key (Worker secret DISCORD_PUBLIC_KEY, 64 hex chars; docs/secrets.md) and refuses a timestamp
// (unix seconds) more than 5 minutes off the injected clock. Nothing here reads Date.now, logs or calls out.
import { verifyEd25519 } from "../src/auth/device-key.ts";
import type { Clock } from "../src/time.ts";

export interface SignatureVerifier {
  verify(signature: string, timestamp: string, body: string): Promise<boolean>;
}

/** Fail-closed default: rejects every request (handleInteraction's default when no verifier is given). */
export const rejectAll: SignatureVerifier = {
  verify: () => Promise.resolve(false),
};

/** The application's public key: 32 bytes as 64 hex chars (either case). */
const PUBLIC_KEY_RE = /^[0-9a-fA-F]{64}$/;
/** X-Signature-Ed25519: 64 bytes as 128 hex chars (either case). */
const SIGNATURE_RE = /^[0-9a-fA-F]{128}$/;
/** X-Signature-Timestamp: unix seconds, decimal ASCII, no sign, no leading zero, at most 12 digits. */
const TIMESTAMP_RE = /^[1-9][0-9]{0,11}$/;
/** The timestamp must be within this of the clock, either side (inclusive). */
export const MAX_SKEW_MS = 5 * 60 * 1000;

/** Pure: the bytes of a hex string already checked against a hex regex. */
function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/**
 * The real verifier for the public key `publicKeyHex`, timed by `clock`; null when the key is missing or malformed
 * (the caller fails closed: 503 hub_not_configured). verify() is true only for a 128-hex signature, a decimal
 * unix-seconds timestamp within MAX_SKEW_MS of clock.now(), and a valid Ed25519 signature over utf8(timestamp + body).
 * It never throws: any error, bad input or broken clock is false.
 */
export function discordVerifier(publicKeyHex: unknown, clock: Clock): SignatureVerifier | null {
  if (typeof publicKeyHex !== "string" || !PUBLIC_KEY_RE.test(publicKeyHex)) return null;
  const publicKey = hexBytes(publicKeyHex);
  return {
    async verify(signature, timestamp, body) {
      try {
        if (typeof signature !== "string" || typeof timestamp !== "string" || typeof body !== "string") return false;
        if (!SIGNATURE_RE.test(signature) || !TIMESTAMP_RE.test(timestamp)) return false;
        const now: unknown = clock.now();
        if (typeof now !== "number" || !Number.isSafeInteger(now) || now <= 0) return false;
        if (Math.abs(Number(timestamp) * 1000 - now) > MAX_SKEW_MS) return false;
        return (await verifyEd25519(publicKey, hexBytes(signature), timestamp + body)) === true;
      } catch {
        return false;
      }
    },
  };
}
