// Sealed Battle.net verify ticket and state (hub-v-bnet-start-begin, V5; plan 3.2: sealed, not stored). AES-256-GCM
// under HUB_DATA_KEY: key id (4 bytes) || IV (12 random bytes) || ciphertext || tag (16), as unpadded base64url. The AAD
// is the purpose label, so a ticket never opens as a state, a state never as a ticket, and neither as an at-rest
// envelope. Every open failure is null: no decrypt detail, no partial plaintext, no throw. The ticket rides in begin_url;
// the state, "<guild id>.<sealed>", goes to Battle.net and comes back to the callback (V7), which also checks the
// browser hash against the __Host-kg_bnet cookie. Neither is stored or logged.
import type { HubKeys } from "../crypto/at-rest.ts";
import { bytesEqual, concatBytes, fromBase64, randomBytes, toBase64Url, utf8Bytes } from "../crypto/encoding.ts";
import { ID_RE } from "../db/tenant.ts";
import { OAUTH_STATE_TTL_MS } from "./oauth-state.ts";

const [TICKET, STATE] = ["kitguide-hub/bnet-ticket/v1", "kitguide-hub/bnet-state/v1"];
const [KEY_ID_BYTES, IV_BYTES, TAG_BYTES] = [4, 12, 16];
const HASH_RE = /^[A-Za-z0-9_-]{43}$/;

export interface BnetTicket { readonly guild_id: string; readonly member_id: string; readonly expires_at: number }
/** browser_hash: base64url of lookupHash(keys, "bnet-browser", <cookie binding>). */
export interface BnetState extends BnetTicket { readonly browser_hash: string }

async function seal(keys: HubKeys, purpose: string, payload: object): Promise<string> {
  const iv = randomBytes(IV_BYTES);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8Bytes(purpose), tagLength: TAG_BYTES * 8 }, keys.data, utf8Bytes(JSON.stringify(payload)));
  return toBase64Url(concatBytes(keys.dataKeyId, iv, new Uint8Array(ct)));
}

/** The payload if `text` is canonical base64url, under this key id and purpose, authentic, exactly `fields`, and unexpired; else null. */
async function open(keys: HubKeys, purpose: string, text: unknown, fields: readonly string[], now: number): Promise<Record<string, unknown> | null> {
  const raw = fromBase64(text);
  if (!raw || toBase64Url(raw) !== text || raw.byteLength <= KEY_ID_BYTES + IV_BYTES + TAG_BYTES || !bytesEqual(raw.slice(0, KEY_ID_BYTES), keys.dataKeyId)) return null;
  let v: unknown;
  try {
    const iv = raw.slice(KEY_ID_BYTES, KEY_ID_BYTES + IV_BYTES);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: utf8Bytes(purpose), tagLength: TAG_BYTES * 8 }, keys.data, raw.slice(KEY_ID_BYTES + IV_BYTES));
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt));
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const { guild_id: g, member_id: m, expires_at: exp } = o;
  if (Object.keys(o).sort().join() !== [...fields].sort().join() || typeof g !== "string" || !ID_RE.test(g) || typeof m !== "string" || !ID_RE.test(m)) return null;
  return typeof exp === "number" && Number.isSafeInteger(exp) && now < exp ? o : null;
}

const TICKET_FIELDS = ["guild_id", "member_id", "expires_at"] as const;

/** A 10-minute ticket for one member of one guild (begin_url's t). */
export const sealBnetTicket = (keys: HubKeys, who: { guild_id: string; member_id: string }, now: number): Promise<string> =>
  seal(keys, TICKET, { guild_id: who.guild_id, member_id: who.member_id, expires_at: now + OAUTH_STATE_TTL_MS });

export const openBnetTicket = async (keys: HubKeys, text: string, now: number): Promise<BnetTicket | null> =>
  (await open(keys, TICKET, text, TICKET_FIELDS, now)) as BnetTicket | null;

/** The 10-minute OAuth state: "<guild id>.<sealed>". */
export const sealBnetState = async (keys: HubKeys, s: { guild_id: string; member_id: string; browser_hash: string }, now: number): Promise<string> =>
  `${s.guild_id}.${await seal(keys, STATE, { guild_id: s.guild_id, member_id: s.member_id, expires_at: now + OAUTH_STATE_TTL_MS, browser_hash: s.browser_hash })}`;

/** The state's payload, or null; the guild prefix must equal the sealed guild id. */
export async function openBnetState(keys: HubKeys, state: string, now: number): Promise<BnetState | null> {
  const dot = typeof state === "string" ? state.indexOf(".") : -1;
  const prefix = dot === 32 ? state.slice(0, 32) : "";
  const o = ID_RE.test(prefix) ? await open(keys, STATE, state.slice(33), [...TICKET_FIELDS, "browser_hash"], now) : null;
  return o && o["guild_id"] === prefix && typeof o["browser_hash"] === "string" && HASH_RE.test(o["browser_hash"]) ? (o as unknown as BnetState) : null;
}
