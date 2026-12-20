// The Battle.net adapter (hub-v-bnet-adapter, V4; KITGUIDE D-034 / Guild trust G1; MODULE rule 13's Q-V1 carve-out).
// Member-initiated verify only: the authorize URL asks for exactly wow.profile. listCharacters exchanges the code
// server-side and reads the WoW profile once; only { granted, characters: [{ name, surname }] } leaves (D1; ruling 1):
// NFC, lower case, the V1 part rule, deduplicated, never joined (V7 joins). The token and profile are locals of one call
// (ruling 2). HttpBnetIdP runs on src/runtime.ts outboundFetch, constructed in src/ only by src/index.ts and in tests
// only by test/unit/bnet.test.ts (fake Blizzard). Every failure is BnetError with a fixed phrase: never a body, token,
// code, secret or URL. No route calls it yet (V5 start, V7 callback).
import { ConfigError } from "../crypto/at-rest.ts";
import type { Secrets } from "../env.ts";
import type { Fetcher } from "../runtime.ts";

/** The redirect path the Battle.net callback (V7) serves. */
export const BNET_CALLBACK_PATH = "/v1/verify/bnet/callback";
export interface BnetConfig { readonly clientId: string; readonly clientSecret: string; readonly redirectUri: string }
export interface BnetCharacter { readonly name: string; readonly surname: string }
/** D1: whether wow.profile was granted, and the account's normalised, deduplicated character names. */
export interface BnetCharacters { readonly granted: boolean; readonly characters: readonly BnetCharacter[] }
export interface BnetIdP {
  /** Browser URL for Battle.net's consent screen, asking for exactly wow.profile. */
  authorizeUrl(state: string): string;
  /** Exchange an authorization code and list the account's characters. Throws BnetError. */
  listCharacters(code: string): Promise<BnetCharacters>;
}

export class BnetError extends Error {
  readonly code = "bnet_unavailable";
  constructor(what: string) {
    super(`bnet: ${what}`);
    this.name = "BnetError";
  }
}

/** Read the Battle.net OAuth secrets (fail closed: ConfigError names the secret, never its value). */
export function bnetConfig(secrets: Secrets): BnetConfig {
  const { BNET_CLIENT_ID: clientId, BNET_CLIENT_SECRET: clientSecret, BNET_REDIRECT_URI: redirectUri } = secrets;
  if (typeof clientId !== "string" || !/^[\x21-\x7e]{1,128}$/.test(clientId)) throw new ConfigError("BNET_CLIENT_ID is missing or malformed");
  if (typeof clientSecret !== "string" || !/^[\x21-\x7e]{16,128}$/.test(clientSecret)) throw new ConfigError("BNET_CLIENT_SECRET is missing or malformed");
  const uri = typeof redirectUri === "string" ? URL.parse(redirectUri) : null;
  // Exact canonical text: an empty ? or #, empty userinfo, a default port, dot segments, backslashes or stripped whitespace all differ.
  if (!uri || uri.protocol !== "https:" || redirectUri !== `https://${uri.host}${BNET_CALLBACK_PATH}`) throw new ConfigError(`BNET_REDIRECT_URI must be https://<hub host>${BNET_CALLBACK_PATH}`);
  return { clientId, clientSecret, redirectUri: uri.href };
}

const [AUTHORIZE, TOKEN_URL] = ["https://oauth.battle.net/authorize", "https://oauth.battle.net/token"];
const PROFILE_URL = "https://us.api.blizzard.com/profile/user/wow?namespace=profile-forever-us&locale=en_US";
const [SCOPE, TIMEOUT_MS, MAX_BODY] = ["wow.profile", 5000, 1_048_576] as const;
/** The V1 part rule (src/verify/names.ts KEY_PATTERN's alphabet and lengths); test/unit/bnet.test.ts pins the parity. */
const PART = /^[a-z\u00df-\u00f6\u00f8-\u024f]{2,24}$/u;
/** Pure: the authorize URL for a config and state; the scope is always exactly wow.profile. */
export function buildBnetAuthorizeUrl(cfg: Pick<BnetConfig, "clientId" | "redirectUri">, state: string): string {
  const q = new URLSearchParams({ response_type: "code", client_id: cfg.clientId, redirect_uri: cfg.redirectUri, scope: SCOPE, state });
  return `${AUTHORIZE}?${q.toString()}`;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Production IdP: on outboundFetch in the Worker (src/index.ts), on the fake Blizzard in test/unit/bnet.test.ts. */
export class HttpBnetIdP implements BnetIdP {
  readonly #cfg: BnetConfig;
  readonly #fetch: Fetcher;
  constructor(cfg: BnetConfig, fetcher: Fetcher) {
    this.#cfg = cfg;
    this.#fetch = fetcher;
  }
  authorizeUrl(state: string): string {
    return buildBnetAuthorizeUrl(this.#cfg, state);
  }
  async listCharacters(code: string): Promise<BnetCharacters> {
    const form = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: this.#cfg.redirectUri });
    const basic = btoa(`${encodeURIComponent(this.#cfg.clientId)}:${encodeURIComponent(this.#cfg.clientSecret)}`);
    const tok = await this.#json(TOKEN_URL, { method: "POST", headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" }, body: form.toString() });
    const { access_token: at, token_type: type, scope } = tok;
    // Printable non-space ASCII only: the token goes into a header, and a header error would carry it.
    if (typeof at !== "string" || !/^[\x21-\x7e]+$/.test(at) || typeof type !== "string" || type.toLowerCase() !== "bearer" || typeof scope !== "string") throw new BnetError("bad token response");
    if (!scope.split(" ").includes(SCOPE)) return { granted: false, characters: [] };
    const accounts = (await this.#json(PROFILE_URL, { method: "GET", headers: { Authorization: `Bearer ${at}` } })).wow_accounts;
    if (!Array.isArray(accounts)) throw new BnetError("bad profile response");
    const [seen, characters] = [new Set<string>(), [] as BnetCharacter[]];
    for (const account of accounts) {
      const list: unknown = isObject(account) ? account.characters : null;
      if (!Array.isArray(list)) throw new BnetError("bad profile response");
      for (const c of list) {
        if (!isObject(c) || typeof c.name !== "string" || typeof c.surname !== "string") throw new BnetError("bad profile response");
        const [name, surname] = [c.name.normalize("NFC").toLowerCase(), c.surname.normalize("NFC").toLowerCase()];
        const pair = `${name}\u0000${surname}`;
        if (!PART.test(name) || !PART.test(surname) || seen.has(pair)) continue; // a hostile name is dropped, not fatal
        seen.add(pair);
        characters.push({ name, surname });
      }
    }
    return { granted: true, characters };
  }

  /** One request (redirect "error", a timeout, no retry); only a 200, its body capped while streaming and parsed strictly as a JSON object. */
  async #json(url: string, init: RequestInit): Promise<Record<string, unknown>> {
    let res: Response;
    try {
      res = await this.#fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) }); // a synchronous throw lands here too
    } catch {
      throw new BnetError("request failed");
    }
    if (res.status !== 200) throw new BnetError(`status ${res.status}`);
    const reader = res.body?.getReader();
    if (!reader) throw new BnetError("unreadable response");
    const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    let [text, total] = ["", 0]; // bytes summed while streaming: Content-Length is not trusted
    let doc: unknown;
    try {
      for (let r = await reader.read(); !r.done; r = await reader.read()) {
        if ((total += r.value.byteLength) > MAX_BODY) throw new BnetError("response too large");
        text += dec.decode(r.value, { stream: true });
      }
      doc = JSON.parse(text + dec.decode());
    } catch (e) {
      void reader.cancel().catch(() => undefined);
      throw e instanceof BnetError ? e : new BnetError("unreadable response");
    }
    if (!isObject(doc)) throw new BnetError("unreadable response");
    return doc;
  }
}
