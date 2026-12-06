// H-04c: the Discord IdP interface (src/auth/discord.ts). Exact scope sets (D-025): `identify`, or `identify
// role_connections.write` only on an explicit linked_roles true; nothing else can be asked for. The Discord
// secrets fail closed with a ConfigError that names the secret, never its value. HttpDiscordIdP is not constructed
// here (test/unit/outbound.test.ts checks no test does); every value below is random and made at run time.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { buildAuthorizeUrl, discordConfig, DiscordError, scopeSetFor, SCOPES, type ScopeSet } from "../../src/auth/discord.ts";
import { ConfigError } from "../../src/crypto/at-rest.ts";
import { SCOPE_SETS } from "../../src/db/columns.ts";
import { fakeDiscordSecrets, FakeDiscordIdP, fakeSnowflake } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";

const HOST = "https://hub.invalid";

describe("scope sets", () => {
  it("are exactly identify and identify + role_connections.write, the same names as the schema's", () => {
    expect(SCOPES).toEqual({ identify: ["identify"], identify_linked_roles: ["identify", "role_connections.write"] });
    expect(Object.keys(SCOPES).sort()).toEqual([...SCOPE_SETS].sort());
  });

  it("only an explicit true asks for linked roles", () => {
    expect(scopeSetFor(true)).toBe("identify_linked_roles");
    for (const v of [false, undefined]) expect(scopeSetFor(v)).toBe("identify");
    expect(scopeSetFor("true" as unknown as boolean)).toBe("identify");
  });

  it.each(SCOPE_SETS)("the authorize URL for %s carries exactly its scopes, code flow, consent prompt", (set) => {
    const cfg = discordConfig(fakeDiscordSecrets(HOST));
    const url = new URL(buildAuthorizeUrl(cfg, "s", set));
    expect(`${url.origin}${url.pathname}`).toBe("https://discord.com/oauth2/authorize");
    expect(Object.fromEntries(url.searchParams)).toEqual({ response_type: "code", client_id: cfg.clientId, scope: SCOPES[set].join(" "), state: "s", redirect_uri: `${HOST}/v1/oauth/callback`, prompt: "consent" });
  });

  it("refuses a scope set outside the table", () => {
    const cfg = discordConfig(fakeDiscordSecrets(HOST));
    for (const bad of ["identify email", "guilds", "__proto__", "toString"]) expect(() => buildAuthorizeUrl(cfg, "s", bad as ScopeSet)).toThrow("unknown scope set");
  });

  it("the auth, route and bot sources name no Discord scope but the two approved ones", () => {
    // (src/validate is left out: its canary labels, such as "email", are not scopes.)
    const files = ["src/auth", "src/routes", "discord"].flatMap((d) =>
      readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith(".ts")).map((e) => relative(ROOT, join(e.parentPath, e.name))));
    const OTHER = /["'`](email|guilds|guilds\.join|guilds\.members\.read|connections|bot|applications\.commands|messages\.read|rpc|webhook\.incoming|dm_channels\.read|relationships\.read|activities\.write)["'`]/;
    expect(files.filter((f) => OTHER.test(readFileSync(join(ROOT, f), "utf8")))).toEqual([]);
    expect(files).toContain("src/auth/discord.ts");
    expect(files.filter((f) => readFileSync(join(ROOT, f), "utf8").includes('"role_connections.write"'))).toEqual(["src/auth/discord.ts"]);
  });
});

describe("discordConfig fails closed", () => {
  it("accepts well-formed secrets", () => {
    const s = fakeDiscordSecrets(HOST);
    expect(discordConfig(s)).toEqual({ clientId: s.DISCORD_CLIENT_ID, clientSecret: s.DISCORD_CLIENT_SECRET, redirectUri: s.DISCORD_REDIRECT_URI });
  });

  it.each<[string, Record<string, string | undefined>]>([
    ["no client id", { DISCORD_CLIENT_ID: undefined }],
    ["a client id that is not a snowflake", { DISCORD_CLIENT_ID: "12345" }],
    ["no client secret", { DISCORD_CLIENT_SECRET: undefined }],
    ["a short client secret", { DISCORD_CLIENT_SECRET: "short" }],
    ["a client secret with a space", { DISCORD_CLIENT_SECRET: "a b c d e f g h i j" }],
    ["no redirect URI", { DISCORD_REDIRECT_URI: undefined }],
    ["an http redirect URI", { DISCORD_REDIRECT_URI: "http://hub.invalid/v1/oauth/callback" }],
    ["a redirect URI with a query", { DISCORD_REDIRECT_URI: "https://hub.invalid/v1/oauth/callback?x=1" }],
    ["a redirect URI with credentials", { DISCORD_REDIRECT_URI: "https://u:p@hub.invalid/v1/oauth/callback" }],
    ["a redirect URI on another path", { DISCORD_REDIRECT_URI: "https://hub.invalid/callback" }],
    ["a redirect URI that does not parse", { DISCORD_REDIRECT_URI: "not a url" }],
  ])("%s: ConfigError naming the secret, never a value", (_what, over) => {
    const s = { ...fakeDiscordSecrets(HOST), ...over };
    const e = (() => {
      try {
        discordConfig(s);
      } catch (x) {
        return x;
      }
      return null;
    })();
    expect(e).toBeInstanceOf(ConfigError);
    const msg = (e as Error).message;
    expect(msg).toMatch(/DISCORD_(CLIENT_ID|CLIENT_SECRET|REDIRECT_URI)/);
    for (const v of Object.values(s)) if (v && v.length >= 6 && !v.startsWith("https://<")) expect(msg).not.toContain(v);
  });
});

describe("the fake IdP", () => {
  it("records each authorize call and builds the URL from the config the hub validated", () => {
    const fake = new FakeDiscordIdP();
    const cfg = discordConfig(fakeDiscordSecrets(HOST));
    const idp = fake.factory(cfg);
    const url = new URL(idp.authorizeUrl("st", "identify_linked_roles"));
    expect(url.searchParams.get("client_id")).toBe(cfg.clientId);
    expect(fake.authorizeCalls).toEqual([{ state: "st", scopeSet: "identify_linked_roles", scopes: ["identify", "role_connections.write"] }]);
  });

  it("H-04d: a consented code exchanges once for the granted scopes; @me answers only for an issued token", async () => {
    const fake = new FakeDiscordIdP();
    const id = fakeSnowflake();
    const g = fake.consent(id, "identify");
    await expect(fake.exchangeCode("unknown")).rejects.toBeInstanceOf(DiscordError);
    const tokens = await fake.exchangeCode(g.code);
    expect(tokens.scopes).toEqual(["identify"]);
    await expect(fake.exchangeCode(g.code)).rejects.toBeInstanceOf(DiscordError);
    expect(await fake.fetchUserId(tokens.accessToken)).toBe(id);
    await expect(fake.fetchUserId("other")).rejects.toBeInstanceOf(DiscordError);
    fake.failNext = { at: "me", how: "throw" };
    await expect(fake.fetchUserId(tokens.accessToken)).rejects.not.toBeInstanceOf(DiscordError);
    expect(fake.calls).toEqual({ exchange: 3, me: 3 });
  });
});
