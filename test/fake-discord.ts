// The fake Discord IdP (H-04c; H-04d adds the code exchange and @me). Hub tests inject it through hubDeps' IdP
// factory, so HttpDiscordIdP is never constructed and nothing calls discord.com. Its "secrets", codes, tokens and user
// ids are random values made at run time: never a real Discord application id, user id or token.
import { randomInt } from "node:crypto";
import { buildAuthorizeUrl, DiscordError, SCOPES, type DiscordConfig, type DiscordIdP, type DiscordTokens, type ScopeSet } from "../src/auth/discord.ts";
import { randomAlnum } from "./helpers.ts";

/** A random snowflake-shaped number (made at run time; not a real Discord id). */
export const fakeSnowflake = (): string => `${randomInt(1, 10)}${Array.from({ length: 17 }, () => randomInt(0, 10)).join("")}`;

/** Discord secrets for a test hub: random, made at run time. */
export const fakeDiscordSecrets = (host: string) => ({
  DISCORD_CLIENT_ID: fakeSnowflake(),
  DISCORD_CLIENT_SECRET: randomAlnum(32),
  DISCORD_REDIRECT_URI: `${host}/v1/oauth/callback`,
});

/** One consent at the fake Discord: the code it returns and what the code stands for (all random, run time). */
export interface Grant {
  readonly code: string;
  readonly discordId: string;
  readonly scopes: readonly string[];
  readonly accessToken: string;
  readonly refreshToken: string;
}

export interface AuthorizeCall {
  readonly state: string;
  readonly scopeSet: ScopeSet;
  readonly scopes: readonly string[];
}

export class FakeDiscordIdP implements DiscordIdP {
  readonly authorizeCalls: AuthorizeCall[] = [];
  /** Every config the hub built this fake from (the factory validates the secrets first). */
  readonly configs: DiscordConfig[] = [];

  authorizeUrl(state: string, scopeSet: ScopeSet): string {
    const cfg = this.configs.at(-1);
    if (!cfg) throw new Error("fake IdP used without a config");
    this.authorizeCalls.push({ state, scopeSet, scopes: SCOPES[scopeSet] });
    return buildAuthorizeUrl(cfg, state, scopeSet);
  }

  /** Codes Discord would accept: code -> the grant it stands for. A code is single use, as at Discord. */
  readonly #grants = new Map<string, Grant>();
  /** Access tokens issued: token -> user id. */
  readonly #users = new Map<string, string>();
  /** How many times the hub called each method. */
  readonly calls = { exchange: 0, me: 0 };
  /** Make the next calls fail: "exchange" or "me" rejects with a DiscordError, "throw" with a plain Error. */
  failNext: { readonly at: "exchange" | "me"; readonly how: "discord" | "throw" } | null = null;

  /**
   * The member consents at Discord: returns the authorization code the browser brings back to the callback, for
   * `discordId` and the scopes Discord will say it granted (default: exactly the set for `scopeSet`).
   */
  consent(discordId: string, scopeSet: ScopeSet, scopes: readonly string[] = SCOPES[scopeSet]): Grant {
    const grant: Grant = { code: randomAlnum(30), discordId, scopes, accessToken: randomAlnum(30), refreshToken: randomAlnum(30) };
    this.#grants.set(grant.code, grant);
    return grant;
  }

  exchangeCode(code: string): Promise<DiscordTokens> {
    this.calls.exchange++;
    const fail = this.#fail("exchange");
    if (fail) return Promise.reject(fail);
    const g = this.#grants.get(code);
    if (!g) return Promise.reject(new DiscordError("status 400"));
    this.#grants.delete(code);
    this.#users.set(g.accessToken, g.discordId);
    return Promise.resolve({ accessToken: g.accessToken, refreshToken: g.refreshToken, expiresInS: 604_800, scopes: g.scopes });
  }

  fetchUserId(accessToken: string): Promise<string> {
    this.calls.me++;
    const fail = this.#fail("me");
    if (fail) return Promise.reject(fail);
    const id = this.#users.get(accessToken);
    return id === undefined ? Promise.reject(new DiscordError("status 401")) : Promise.resolve(id);
  }

  #fail(at: "exchange" | "me"): Error | null {
    if (this.failNext?.at !== at) return null;
    const how = this.failNext.how;
    this.failNext = null;
    return how === "discord" ? new DiscordError("status 500") : new Error("fake IdP: unexpected failure");
  }

  /** The hubDeps IdP factory for this fake. */
  readonly factory = (cfg: DiscordConfig): DiscordIdP => {
    this.configs.push(cfg);
    return this;
  };
}
