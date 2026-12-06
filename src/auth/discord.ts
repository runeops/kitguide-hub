// Discord identity behind an interface (H-04c; D-025; KITGUIDE §4; MODULE rule 13; RULINGS-2026-12-02 #1).
//
// Scopes: `identify` always; `identify role_connections.write` only when the start request says
// `linked_roles: true`; nothing else (no email, guilds, bot, …). A caller names a scope SET, never a scope, so
// no other scope can be asked for. The bot's permissions are app configuration, not OAuth scopes.
// HttpDiscordIdP is the only code that would call discord.com, through the one outbound adapter
// (src/runtime.ts outboundFetch), and only src/index.ts constructs it. Tests never construct it: they inject a fake
// (test/fake-discord.ts). Tokens, codes, the client secret and response bodies never appear in an error message.
// H-04c's starts use authorizeUrl; H-04d's callback (src/routes/oauth-callback.ts) uses exchangeCode and fetchUserId.
import { ConfigError } from "../crypto/at-rest.ts";
import type { SCOPE_SETS } from "../db/columns.ts";
import type { Secrets } from "../env.ts";
import type { Fetcher } from "../runtime.ts";

export type ScopeSet = (typeof SCOPE_SETS)[number];

/** The exact scopes of each scope set. Nothing outside this table is ever requested. */
export const SCOPES: Readonly<Record<ScopeSet, readonly string[]>> = {
  identify: ["identify"],
  identify_linked_roles: ["identify", "role_connections.write"],
};

/** Pure: the scope set for a start request's `linked_roles` flag (only an explicit true asks for more). */
export const scopeSetFor = (linkedRoles: boolean | undefined): ScopeSet => (linkedRoles === true ? "identify_linked_roles" : "identify");

/** A Discord snowflake (application or user id). */
export const SNOWFLAKE_RE = /^[1-9][0-9]{16,19}$/;

export interface DiscordTokens {
  readonly accessToken: string;
  readonly refreshToken: string | null;
  readonly expiresInS: number;
  /** Scopes Discord says it granted. */
  readonly scopes: readonly string[];
}

export interface DiscordIdP {
  /** Browser URL for Discord's consent screen, asking for exactly SCOPES[scopeSet]. */
  authorizeUrl(state: string, scopeSet: ScopeSet): string;
  /** Exchange an authorization code (H-04d). Throws DiscordError. */
  exchangeCode(code: string): Promise<DiscordTokens>;
  /** The `@me` user id for an access token (H-04d). Throws DiscordError. */
  fetchUserId(accessToken: string): Promise<string>;
}

export class DiscordError extends Error {
  readonly code = "discord_unavailable";
  constructor(what: string) {
    super(`discord: ${what}`);
    this.name = "DiscordError";
  }
}

export interface DiscordConfig {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
}

/** The redirect path the callback route (H-04d, src/routes/oauth-callback.ts) serves. */
export const CALLBACK_PATH = "/v1/oauth/callback";

/** Read the Discord OAuth secrets (fail closed: ConfigError names the secret, never its value). */
export function discordConfig(secrets: Secrets): DiscordConfig {
  const { DISCORD_CLIENT_ID: clientId, DISCORD_CLIENT_SECRET: clientSecret, DISCORD_REDIRECT_URI: redirectUri } = secrets;
  if (typeof clientId !== "string" || !SNOWFLAKE_RE.test(clientId)) throw new ConfigError("DISCORD_CLIENT_ID must be a Discord application id");
  if (typeof clientSecret !== "string" || !/^[\x21-\x7e]{16,128}$/.test(clientSecret)) throw new ConfigError("DISCORD_CLIENT_SECRET is missing or malformed");
  let uri: URL | null;
  try {
    uri = typeof redirectUri === "string" ? new URL(redirectUri) : null;
  } catch {
    uri = null;
  }
  if (!uri || uri.protocol !== "https:" || uri.pathname !== CALLBACK_PATH || uri.search || uri.hash || uri.username || uri.password) {
    throw new ConfigError(`DISCORD_REDIRECT_URI must be https://<hub host>${CALLBACK_PATH}`);
  }
  return { clientId, clientSecret, redirectUri: uri.href };
}

const AUTHORIZE = "https://discord.com/oauth2/authorize";
const EXCHANGE_URL = "https://discord.com/api/v10/oauth2/token";
const ME_URL = "https://discord.com/api/v10/users/@me";

/** Pure: the authorize URL for a config, state and scope set. Refuses a name outside SCOPES. */
export function buildAuthorizeUrl(cfg: Pick<DiscordConfig, "clientId" | "redirectUri">, state: string, scopeSet: ScopeSet): string {
  if (!Object.hasOwn(SCOPES, scopeSet)) throw new Error("discord: unknown scope set");
  const q = new URLSearchParams({ response_type: "code", client_id: cfg.clientId, scope: SCOPES[scopeSet].join(" "), state, redirect_uri: cfg.redirectUri, prompt: "consent" });
  return `${AUTHORIZE}?${q.toString()}`;
}

/** Production IdP. Never constructed by tests (real Discord is first used in the H-11 / H-12 live checks). */
export class HttpDiscordIdP implements DiscordIdP {
  readonly #cfg: DiscordConfig;
  readonly #fetch: Fetcher;

  constructor(cfg: DiscordConfig, fetcher: Fetcher) {
    this.#cfg = cfg;
    this.#fetch = fetcher;
  }

  authorizeUrl(state: string, scopeSet: ScopeSet): string {
    return buildAuthorizeUrl(this.#cfg, state, scopeSet);
  }

  async exchangeCode(code: string): Promise<DiscordTokens> {
    const body = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: this.#cfg.redirectUri });
    const basic = btoa(`${encodeURIComponent(this.#cfg.clientId)}:${encodeURIComponent(this.#cfg.clientSecret)}`);
    const res = await this.#call(EXCHANGE_URL, { method: "POST", headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() });
    const j = (await this.#json(res)) as Record<string, unknown>;
    const { access_token: at, refresh_token: rt, expires_in: exp, scope, token_type: type } = j;
    if (typeof at !== "string" || !at || typeof type !== "string" || type.toLowerCase() !== "bearer" || typeof scope !== "string") throw new DiscordError("bad token response");
    return { accessToken: at, refreshToken: typeof rt === "string" ? rt : null, expiresInS: Number.isSafeInteger(exp) ? (exp as number) : 0, scopes: scope.split(" ").filter(Boolean) };
  }

  async fetchUserId(accessToken: string): Promise<string> {
    const res = await this.#call(ME_URL, { method: "GET", headers: { Authorization: `Bearer ${accessToken}` } });
    const id = ((await this.#json(res)) as { id?: unknown }).id;
    if (typeof id !== "string" || !SNOWFLAKE_RE.test(id)) throw new DiscordError("bad user response");
    return id;
  }

  async #call(url: string, init: RequestInit): Promise<Response> {
    let res: Response;
    try {
      res = await this.#fetch(url, { ...init, redirect: "error" });
    } catch {
      throw new DiscordError("request failed");
    }
    if (!res.ok) throw new DiscordError(`status ${res.status}`);
    return res;
  }

  async #json(res: Response): Promise<unknown> {
    try {
      const j: unknown = await res.json();
      if (typeof j !== "object" || j === null) throw new Error("not an object");
      return j;
    } catch {
      throw new DiscordError("unreadable response");
    }
  }
}
