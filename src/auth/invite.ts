// Officer invites (H-04b) and device pairing codes (H-04d). Only keyed hashes of either code are stored
// (src/crypto/at-rest.ts lookupHash, domains "invite-code" and "pairing-code"). An invite code is returned once, to
// the officer who made it; a pairing code once, to the member's browser at the end of the OAuth callback. Neither is
// logged. Enroll start (H-04c) checks an invite code without redeeming it; the OAuth callback (H-04d) redeems it and
// issues the pairing code; the pair route (H-04e) takes the pairing code.
import { randomBytes, toBase64Url } from "../crypto/encoding.ts";

/** Invites expire 7 days after creation (the schema allows at most 30). */
export const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** 128 random bits, base64url: 22 characters. */
export const newInviteCode = (): string => toBase64Url(randomBytes(16));
export const INVITE_CODE_RE = /^[A-Za-z0-9_-]{22}$/;

/** Pairing codes expire after 10 minutes (the schema allows no more). */
export const PAIRING_TTL_MS = 10 * 60 * 1000;

/** Crockford base32 (no I, L, O, U); 256 is a multiple of 32, so `byte % 32` is unbiased. */
const PAIR_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAIR_CHARS = 12;

/** 60 random bits shown as XXXX-XXXX-XXXX (typed into the App by the member, H-04e). */
export function newPairingCode(): string {
  const s = Array.from(randomBytes(PAIR_CHARS), (b) => PAIR_ALPHABET[b % 32]).join("");
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}`;
}

/** Canonical form of a typed pairing code (case, spaces and dashes ignored), or null if malformed. */
export function normalisePairingCode(input: string): string | null {
  const s = input.toUpperCase().replace(/[\s-]/g, "");
  return s.length === PAIR_CHARS && [...s].every((c) => PAIR_ALPHABET.includes(c)) ? s : null;
}
