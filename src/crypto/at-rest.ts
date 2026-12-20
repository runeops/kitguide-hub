// Encryption at rest and keyed lookup hashes (H-04a; D-025; KITGUIDE §6 Discord ID rule).
//
// * Envelope (AES-256-GCM): version (1 byte, 0x01) ‖ key id (4 bytes) ‖ IV (12 random bytes, fresh per write)
//   ‖ ciphertext with its 16-byte tag. The AAD binds the envelope header, the guild id, the member id and the
//   column name, so ciphertext cannot be moved to another row or column and still decrypt.
// * Keyed hash (HMAC-SHA-256) with a SEPARATE key, over a domain-separated input
//   ("kitguide-hub/<domain>/v1\0" ‖ value), so a hash made for one purpose never matches another.
// * Keys come only from the Worker secrets HUB_DATA_KEY and HUB_LOOKUP_KEY (docs/secrets.md), each base64 of
//   exactly 32 bytes, and must differ. They are imported as non-extractable CryptoKeys. A missing or malformed
//   key throws ConfigError before any read or write (failClosed in src/http.ts answers 503 hub_not_configured).
// Errors name what failed, never a value, a key or a plaintext.
import { bytesEqual, concatBytes, fromBase64, randomBytes, sha256, utf8Bytes } from "./encoding.ts";

export class ConfigError extends Error {
  readonly code = "hub_not_configured";
  constructor(what: string) {
    super(`hub not configured: ${what}`);
    this.name = "ConfigError";
  }
}

export class AtRestError extends Error {
  readonly code: "bad_envelope" | "key_mismatch" | "decrypt_failed";
  constructor(code: AtRestError["code"]) {
    super(`at-rest: ${code}`);
    this.name = "AtRestError";
    this.code = code;
  }
}

/** WebCrypto key type, named without a DOM or node:crypto type import. */
type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

export interface HubKeys {
  /** AES-256-GCM, non-extractable. */
  readonly data: CryptoKey;
  /** First 4 bytes of a domain-separated SHA-256 of the data key; picks the key on decrypt (rotation). */
  readonly dataKeyId: Uint8Array;
  /** HMAC-SHA-256, non-extractable, separate from the data key. */
  readonly lookup: CryptoKey;
}

export interface KeySecrets {
  readonly HUB_DATA_KEY?: string | undefined;
  readonly HUB_LOOKUP_KEY?: string | undefined;
}

const VERSION = 1;
const KEY_ID_BYTES = 4;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + KEY_ID_BYTES;

/** Columns that hold an at-rest envelope (src/db/columns.ts class "ciphertext"). */
export type EncColumn = "discord_id_enc" | "role_connection_enc";

/**
 * Keyed-hash purposes, one domain each: member.discord_id_hmac, invite.code_hash, (H-04b)
 * request_nonce.request_hash, the replay key of a signed request, and (H-04c) attempt.key_hash, since H-04d
 * attempt_counter.key_hash (a client address), oauth_state.state_hash (the OAuth state) and oauth_state.browser_hash (the browser-binding cookie), and
 * (H-04d) member.discord_login_hmac (the Discord ID, for login lookup only; a different domain from "discord-id",
 * so the login hash never equals the opt-in discord_id_hmac) and pairing.code_hash (the device pairing code).
 * (H-05b1, ruling F4; H-05b2 adds uploads) "refused-slot": the tombstone.key_hash of a frozen heartbeat's or upload's
 * refusal marker (one shared marker), a keyed hash of (device id, 15-minute window index of the hub clock), so a
 * frozen guild's refused heartbeats and uploads are audited once per device per window.
 * (H-07a) "forget-guild" and "forget-member": forget_event.guild_key_hash and member_key_hash in the forget_log D1, keyed
 * hashes of the hub guild id and member id, so that D1 never holds a raw hub id (src/forget/log.ts).
 * (H-07b) "member-tombstone": tombstone.key_hash of a forgotten member's one residue row (kind "member"), a keyed hash
 * of the member id in its own domain, so it never equals the forget_log member hash or any other key.
 * (hub-v-bnet-adapter) "bnet-browser" and "bnet-state": added for V5's Battle.net verify start (its browser cookie and state).
 * Later slices add theirs.
 */
export type LookupDomain = "discord-id" | "invite-code" | "signed-request" | "client" | "oauth-state" | "oauth-browser" | "discord-login" | "pairing-code" | "refused-slot" | "forget-guild" | "forget-member" | "member-tombstone" | "bnet-browser" | "bnet-state";

function keyBytes(name: keyof KeySecrets, value: string | undefined): Uint8Array {
  const raw = fromBase64(value);
  if (!raw || raw.byteLength !== 32) throw new ConfigError(`${name} must be base64 of exactly 32 bytes`);
  return raw;
}

/** Import both keys (fail closed). Call before touching the database. */
export async function importHubKeys(secrets: KeySecrets): Promise<HubKeys> {
  const dataRaw = keyBytes("HUB_DATA_KEY", secrets.HUB_DATA_KEY);
  const lookupRaw = keyBytes("HUB_LOOKUP_KEY", secrets.HUB_LOOKUP_KEY);
  if (bytesEqual(dataRaw, lookupRaw)) throw new ConfigError("HUB_DATA_KEY and HUB_LOOKUP_KEY must be different keys");
  const dataKeyId = (await sha256(concatBytes(utf8Bytes("kitguide-hub/data-key-id/v1\0"), dataRaw))).slice(0, KEY_ID_BYTES);
  const data = await crypto.subtle.importKey("raw", dataRaw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const lookup = await crypto.subtle.importKey("raw", lookupRaw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  dataRaw.fill(0);
  lookupRaw.fill(0);
  return { data, dataKeyId, lookup };
}

export interface RowBinding {
  readonly guildId: string;
  readonly memberId: string;
  readonly column: EncColumn;
}

const aad = (header: Uint8Array, row: RowBinding) =>
  concatBytes(utf8Bytes(`kitguide-hub/at-rest/v1\0${row.guildId}\0${row.memberId}\0${row.column}\0`), header);

/** Encrypt `plaintext` for one row and column. A fresh random IV every call. */
export async function encryptAtRest(keys: HubKeys, row: RowBinding, plaintext: string): Promise<Uint8Array> {
  const header = concatBytes(Uint8Array.of(VERSION), keys.dataKeyId);
  const iv = randomBytes(IV_BYTES);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(header, row), tagLength: TAG_BYTES * 8 }, keys.data, utf8Bytes(plaintext));
  return concatBytes(header, iv, new Uint8Array(ct));
}

/** Decrypt an envelope for the same row and column it was written for; throws AtRestError otherwise. */
export async function decryptAtRest(keys: HubKeys, row: RowBinding, envelope: Uint8Array): Promise<string> {
  if (!(envelope instanceof Uint8Array) || envelope.byteLength < HEADER_BYTES + IV_BYTES + TAG_BYTES || envelope[0] !== VERSION) throw new AtRestError("bad_envelope");
  const header = envelope.slice(0, HEADER_BYTES);
  if (!bytesEqual(header.slice(1), keys.dataKeyId)) throw new AtRestError("key_mismatch");
  const iv = envelope.slice(HEADER_BYTES, HEADER_BYTES + IV_BYTES);
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad(header, row), tagLength: TAG_BYTES * 8 }, keys.data, envelope.slice(HEADER_BYTES + IV_BYTES));
    return new TextDecoder("utf-8", { fatal: true }).decode(pt);
  } catch {
    throw new AtRestError("decrypt_failed");
  }
}

/** 32-byte keyed hash of `value` in `domain` (HUB_LOOKUP_KEY). */
export async function lookupHash(keys: HubKeys, domain: LookupDomain, value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign("HMAC", keys.lookup, utf8Bytes(`kitguide-hub/${domain}/v1\0${value}`)));
}
