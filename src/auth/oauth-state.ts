// OAuth state and its browser binding (H-04c; H-04d's callback, src/routes/oauth-callback.ts, consumes them).
//
// A start makes two random values and stores only keyed hashes of them (oauth_state, member migration 0004):
//   * the state, `<guild id>.<32 random bytes, base64url>`, sent to Discord in the authorize URL and returned to
//     the callback. The guild id prefix tells the callback which guild's row to look up; the random part is the
//     secret. It appears in the one-time authorize URL and nowhere else (no log, error or other response);
//   * the browser binding, 32 random bytes (base64url), set as the __Host- cookie on the browser that started
//     the login. The callback accepts a state only with the cookie whose hash is on its row (login CSRF).
// The row lives 10 minutes and is single use (the callback deletes it before calling Discord).
import { randomBytes, toBase64Url } from "../crypto/encoding.ts";

/** OAuth state lifetime: 10 minutes (the schema allows no more). */
export const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

/** `__Host-`: Secure, Path=/, no Domain, so only this exact hub origin can set or read it. */
export const STATE_COOKIE = "__Host-kg_oauth";

/** A state as the callback will receive it: the guild id, a dot, 43 base64url characters. */
export const STATE_RE = /^([0-9a-f]{32})\.[A-Za-z0-9_-]{43}$/;
/** A browser-binding cookie value: 43 base64url characters. */
export const BROWSER_RE = /^[A-Za-z0-9_-]{43}$/;

export const newState = (guildId: string): string => `${guildId}.${toBase64Url(randomBytes(32))}`;
export const newBrowserBinding = (): string => toBase64Url(randomBytes(32));

const ATTRS = "Path=/; HttpOnly; Secure; SameSite=Lax";

/** The Set-Cookie value that binds a start to its browser, for the state's lifetime. */
export const stateCookie = (binding: string): string => `${STATE_COOKIE}=${binding}; Max-Age=${OAUTH_STATE_TTL_MS / 1000}; ${ATTRS}`;
/** The Set-Cookie value that clears it (the callback, H-04d). */
export const CLEAR_STATE_COOKIE = `${STATE_COOKIE}=; Max-Age=0; ${ATTRS}`;

/** hub-v-bnet-start-begin: the Battle.net verify browser binding, its own cookie so a Discord login never reads or clears it. */
export const BNET_STATE_COOKIE = "__Host-kg_bnet";
export const bnetStateCookie = (binding: string): string => `${BNET_STATE_COOKIE}=${binding}; ${ATTRS}; Max-Age=${OAUTH_STATE_TTL_MS / 1000}`;
/** Clears it (the Battle.net callback, V7). */
export const CLEAR_BNET_STATE_COOKIE = `${BNET_STATE_COOKIE}=; ${ATTRS}; Max-Age=0`;
