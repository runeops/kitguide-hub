// The Battle.net adapter (hub-v-bnet-adapter, V4; KITGUIDE D-034; MODULE rule 13's Q-V1 carve-out). This is the one test
// file that constructs HttpBnetIdP, always on run-time random BNET_* secrets and the fake Blizzard fetcher
// (test/fake-blizzard.ts; E1 + P1 (a)). The global fetch is spied and must stay uncalled. Characters are synthetic.
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import { bnetConfig, BnetError, buildBnetAuthorizeUrl, HttpBnetIdP, type BnetConfig, type BnetIdP } from "../../src/auth/bnet.ts";
import { ConfigError } from "../../src/crypto/at-rest.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { hubDeps } from "../../src/index.ts";
import { canonicalKey } from "../../src/verify/names.ts";
import { endless, FakeBlizzard, fakeBnetSecrets, jsonResponse, profileWithSentinels, sentinel, syncThrow } from "../fake-blizzard.ts";
import { randomAlnum, ROOT } from "../helpers.ts";

const HOST = "https://hub.example.com";
const EXCHANGE_URL = "https://oauth.battle.net/token";
const PROFILE_URL = "https://us.api.blizzard.com/profile/user/wow?namespace=profile-forever-us&locale=en_US";
const ch = (name: unknown, surname: unknown) => ({ name, surname });
// Counted here, not by the spy's call log: vitest clears mocks before every test (test/helpers-hub.ts).
let netCalls = 0;
const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => (netCalls++, Promise.reject(new Error("test: no network"))));
afterAll(() => fetchSpy.mockRestore());

function setup() {
  const secrets = fakeBnetSecrets(HOST);
  const cfg = bnetConfig(secrets);
  const fake = new FakeBlizzard();
  return { cfg, fake, idp: new HttpBnetIdP(cfg, fake.fetch), leaks: [secrets.BNET_CLIENT_ID, secrets.BNET_CLIENT_SECRET, fake.code, fake.accessToken] };
}
type Setup = ReturnType<typeof setup>;

/** The call rejects with BnetError bnet_unavailable, no cause, and no secret, code or token in its message or stack. */
async function bnetFails(s: Setup, ...replies: (Response | Error | (() => never))[]): Promise<BnetError> {
  s.fake.reply(...replies);
  const e: unknown = await s.idp.listCharacters(s.fake.code).then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(BnetError);
  const err = e as BnetError;
  expect([err.code, err.name, err.cause]).toEqual(["bnet_unavailable", "BnetError", undefined]);
  for (const v of s.leaks) expect(`${err.message}\n${err.stack ?? ""}`).not.toContain(v);
  return err;
}

/** Characters returned for one profile document (the token grants wow.profile). */
async function listed(doc: unknown): Promise<unknown> {
  const s = setup();
  s.fake.reply(s.fake.token(), jsonResponse(doc));
  return (await s.idp.listCharacters(s.fake.code)).characters;
}

describe("A bnetConfig", () => {
  it("accepts valid secrets", () => {
    const s = fakeBnetSecrets(HOST);
    expect(bnetConfig(s)).toEqual({ clientId: s.BNET_CLIENT_ID, clientSecret: s.BNET_CLIENT_SECRET, redirectUri: `${HOST}/v1/verify/bnet/callback` });
    expect(bnetConfig({ ...s, BNET_CLIENT_ID: "x" }).clientId).toBe("x");
    expect(bnetConfig({ ...s, BNET_REDIRECT_URI: "https://hub.example.com:8443/v1/verify/bnet/callback" }).redirectUri).toBe("https://hub.example.com:8443/v1/verify/bnet/callback");
  });

  const cb = `${HOST}/v1/verify/bnet/callback`;
  it.each<[string, string | undefined]>([
    ["BNET_CLIENT_ID", undefined], ["BNET_CLIENT_ID", ""], ["BNET_CLIENT_ID", "has space"], ["BNET_CLIENT_ID", "idé"], ["BNET_CLIENT_ID", "i".repeat(129)],
    ["BNET_CLIENT_SECRET", undefined], ["BNET_CLIENT_SECRET", "q".repeat(15)], ["BNET_CLIENT_SECRET", "q".repeat(129)], ["BNET_CLIENT_SECRET", "sixteen chars ok"],
    ["BNET_REDIRECT_URI", undefined], ["BNET_REDIRECT_URI", "not a url"], ["BNET_REDIRECT_URI", cb.replace("https:", "http:")], ["BNET_REDIRECT_URI", `${cb}/`],
    ["BNET_REDIRECT_URI", `${HOST}/v1/oauth/callback`], ["BNET_REDIRECT_URI", `${cb}?x=1`], ["BNET_REDIRECT_URI", `${cb}#f`], ["BNET_REDIRECT_URI", cb.replace("https://", "https://u:p@")],
    // Review 1 High 2: only the exact canonical text passes; URL.parse hides each of these (empty ?, #, userinfo; default port; case; dot segment; backslashes; whitespace).
    ...[`${cb}?`, `${cb}#`, cb.replace("https://", "https://@"), cb.replace("https://", "https://:@"), cb.replace(".com", ".com:443"), cb.replace("hub", "HUB"), cb.replace("/callback", "/./callback")]
      .concat([cb.split("/").join("\\"), ` ${cb}`, `${cb}\n`, cb.replace("callback", "call\tback")])
      .map((v): [string, string] => ["BNET_REDIRECT_URI", v]),
  ])("refuses %s = %j with ConfigError naming the secret, never the value", (name, value) => {
    let e: unknown = null;
    try {
      bnetConfig({ ...fakeBnetSecrets(HOST), [name]: value });
    } catch (x) {
      e = x;
    }
    expect(e).toBeInstanceOf(ConfigError);
    expect((e as Error).message).toContain(name);
    if (value) expect((e as Error).message).not.toContain(value);
  });
});

describe("B authorize URL", () => {
  it("is https://oauth.battle.net/authorize with exactly response_type, client_id, redirect_uri, scope=wow.profile and state", () => {
    const { cfg, idp } = setup();
    const state = randomAlnum(43);
    const url = idp.authorizeUrl(state);
    const u = new URL(url);
    expect([url, u.origin + u.pathname]).toEqual([buildBnetAuthorizeUrl(cfg, state), "https://oauth.battle.net/authorize"]);
    expect([...u.searchParams].sort()).toEqual([["client_id", cfg.clientId], ["redirect_uri", cfg.redirectUri], ["response_type", "code"], ["scope", "wow.profile"], ["state", state]]);
    expect(url).not.toMatch(/openid|prompt|code_challenge/);
  });
});

describe("C, D the two requests and the scope gate", () => {
  it("C POSTs the token (Basic, form fields) then GETs the profile once (Bearer), each with redirect error and a timeout signal", async () => {
    const s = setup();
    s.fake.reply(s.fake.token(), jsonResponse(profileWithSentinels([[ch("Testalpha", "Testbravo")]]).doc));
    expect(await s.idp.listCharacters(s.fake.code)).toEqual({ granted: true, characters: [{ name: "testalpha", surname: "testbravo" }] });
    const [tok, prof, ...rest] = s.fake.calls;
    expect([tok?.url, tok?.method, prof?.url, prof?.method, rest.length]).toEqual([EXCHANGE_URL, "POST", PROFILE_URL, "GET", 0]);
    expect([tok?.headers.get("authorization"), tok?.headers.get("content-type")]).toEqual([`Basic ${btoa(`${s.cfg.clientId}:${s.cfg.clientSecret}`)}`, "application/x-www-form-urlencoded"]);
    expect([...new URLSearchParams(tok?.body)]).toEqual([["grant_type", "authorization_code"], ["code", s.fake.code], ["redirect_uri", s.cfg.redirectUri]]);
    expect([prof?.headers.get("authorization"), prof?.body]).toEqual([`Bearer ${s.fake.accessToken}`, ""]);
    for (const c of [tok, prof]) expect([c?.init.redirect, c?.init.signal instanceof AbortSignal]).toEqual(["error", true]);
  });

  it.each(["", "openid", "wow.profile.extra", "WOW.PROFILE", "openid sc2.profile"])("D scope %j: granted false, characters [], no profile GET", async (scope) => {
    const s = setup();
    s.fake.reply(s.fake.token({ scope }));
    expect(await s.idp.listCharacters(s.fake.code)).toEqual({ granted: false, characters: [] });
    expect(s.fake.calls.map((c) => c.url)).toEqual([EXCHANGE_URL]);
  });

  it("D wow.profile among other scopes and spaces is granted; token_type Bearer in any case", async () => {
    const s = setup();
    s.fake.reply(s.fake.token({ scope: " openid  wow.profile ", token_type: "BEARER" }), jsonResponse({ wow_accounts: [] }));
    expect(await s.idp.listCharacters(s.fake.code)).toEqual({ granted: true, characters: [] });
  });

  it.each([{ token_type: "mac" }, { token_type: undefined }, { token_type: 1 }, { access_token: "" }, { access_token: undefined }, { access_token: 7 }, { scope: undefined }, { scope: ["wow.profile"] }, { access_token: "a\nb" }, { access_token: "a b" }, { access_token: "t\u00f6k" }, { access_token: " " }])(
    "D token reply %j is BnetError with no profile GET",
    async (over) => {
      const s = setup();
      expect((await bnetFails(s, s.fake.token(over))).message).toBe("bnet: bad token response");
      expect(s.fake.calls.length).toBe(1);
    },
  );
});

describe("E, F, G fail closed", () => {
  it.each([201, 302, 400, 401, 403, 429, 500, 503])("E status %i on either call is BnetError after one attempt", async (status) => {
    const a = setup();
    expect((await bnetFails(a, jsonResponse({ error: sentinel() }, status))).message).toBe(`bnet: status ${status}`);
    expect(a.fake.calls.length).toBe(1);
    const b = setup();
    await bnetFails(b, b.fake.token(), jsonResponse({}, status));
    expect(b.fake.calls.length).toBe(2);
  });

  it.each([new TypeError("network down"), new DOMException("timed out", "TimeoutError")])("E a rejected fetch (%s) on either call is BnetError, no retry", async (err) => {
    const a = setup();
    expect((await bnetFails(a, err)).message).toBe("bnet: request failed");
    const b = setup();
    await bnetFails(b, b.fake.token(), err);
    expect([a.fake.calls.length, b.fake.calls.length]).toEqual([1, 2]);
  });

  it("E a fetcher that throws synchronously (a header error naming the token) on either call is BnetError, never the throw", async () => {
    const a = setup();
    expect((await bnetFails(a, syncThrow(new TypeError(`Invalid header value: ${a.fake.code}`)))).message).toBe("bnet: request failed");
    const b = setup();
    expect((await bnetFails(b, b.fake.token(), syncThrow(new TypeError(`Invalid header value: Bearer ${b.fake.accessToken}`)))).message).toBe("bnet: request failed");
    expect([a.fake.calls.length, b.fake.calls.length]).toEqual([1, 2]);
  });

  it.each([{}, { "Content-Length": "100" }])("F an endless chunked body (headers %j) stops just past 1 MiB with BnetError on either call", async (headers) => {
    const [a, b, sent] = [setup(), setup(), [{ bytes: 0 }, { bytes: 0 }] as const];
    expect((await bnetFails(a, endless(headers, sent[0]))).message).toBe("bnet: response too large");
    expect((await bnetFails(b, b.fake.token(), endless(headers, sent[1]))).message).toBe("bnet: response too large");
    for (const s of sent) expect([s.bytes > 1_048_576, s.bytes <= 1_048_576 + 4 * 65_536]).toEqual([true, true]);
  });

  const good = ch("Testalpha", "Testbravo");
  it.each<[string, string | Uint8Array]>([
    ["malformed JSON", "{"], ["empty body", ""], ["a BOM", `\ufeff${JSON.stringify({ wow_accounts: [] })}`], ["invalid UTF-8 in a string", new Uint8Array([...Buffer.from('{"wow_accounts":[],"x":"'), 0xff, ...Buffer.from('"}')])],
    ["null", "null"], ["an array", "[]"], ["a string", '"x"'], ["no wow_accounts", "{}"], ["wow_accounts an object", '{"wow_accounts":{}}'],
    ["an account not an object", '{"wow_accounts":["x"]}'], ["no characters", '{"wow_accounts":[{}]}'], ["characters an object", '{"wow_accounts":[{"characters":{}}]}'],
    ["a character not an object", '{"wow_accounts":[{"characters":["x"]}]}'], ["a numeric name", JSON.stringify({ wow_accounts: [{ characters: [ch(7, "Testbravo")] }] })],
    ["no surname", JSON.stringify({ wow_accounts: [{ characters: [{ name: "Testalpha" }] }] })],
    ["a good account then a drifted one", JSON.stringify({ wow_accounts: [{ characters: [good] }, { characters: [ch("Testalpha", null)] }] })],
  ])("G a profile with %s is BnetError, never a partial result", async (_what, body) => {
    const s = setup();
    await bnetFails(s, s.fake.token(), jsonResponse(body));
    expect(s.fake.calls.length).toBe(2);
  });

  it("G a malformed token body is BnetError with no profile GET", async () => {
    const s = setup();
    expect((await bnetFails(s, jsonResponse("{"))).message).toBe("bnet: unreadable response");
    expect(s.fake.calls.length).toBe(1);
  });
});

describe("H, I the result", () => {
  it("H removes duplicate pairs (case and NFD folded), drops hostile names, keeps first-seen order and never joins the parts", async () => {
    const hostile = ["Test4", "Te'st", "Te st", "Тест", "Ｔｅｓｔ", "T", "t".repeat(25), "", "Te-st"];
    const doc = profileWithSentinels([
      [ch("Testalpha", "Testbravo"), ch("Te\u0301sta", "Testbravo"), ...hostile.map((h) => ch(h, "Testbravo")), ...hostile.map((h) => ch("Testalpha", h))],
      [ch("TESTALPHA", "testbravo"), ch("TÉSTA", "TESTBRAVO"), ch("Testalpha", "Testcharlie"), ch("Testalpha", "Testbravo")],
    ]).doc;
    expect(await listed(doc)).toEqual([ch("testalpha", "testbravo"), ch("tésta", "testbravo"), ch("testalpha", "testcharlie")]);
  });

  it("H keeps a part exactly when V1 canonicalKey accepts it, in either position", async () => {
    const parts = ["Testalpha", "ßab", "Te\u0301sta", "Xy", "Q", "x".repeat(24), "x".repeat(25), "Æbc", "Øbc", "ǅab", "ſab", "İab", "Ⱥab", "÷ab", "×ab", "ﬀab", "ʰab", "Test4", "Тест", "Ｔｅｓｔ", "Te st"];
    const kept = parts.flatMap((p) => (canonicalKey(`${p}-xy`) === null ? [] : [p.normalize("NFC").toLowerCase()]));
    expect(kept.length).toBeGreaterThan(5);
    expect(await listed({ wow_accounts: [{ characters: parts.map((p) => ch(p, "Xy")) }] })).toEqual(kept.map((k) => ch(k, "xy")));
    const keptSurname = parts.flatMap((p) => (canonicalKey(`xy-${p}`) === null ? [] : [p.normalize("NFC").toLowerCase()]));
    expect(await listed({ wow_accounts: [{ characters: parts.map((p) => ch("Xy", p)) }] })).toEqual(keptSurname.map((k) => ch("xy", k)));
  });

  it("I returns exactly granted and characters, each exactly name and surname; no other Blizzard field reaches the result, an error or the console", async () => {
    const logs: unknown[] = [];
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logs.push(...a)));
    const s = setup();
    const ok = profileWithSentinels([[ch("Testalpha", "Testbravo")], [ch("Testcharlie", "Testdelta")]]);
    const tokenExtra = sentinel();
    s.fake.reply(s.fake.token({ sub: tokenExtra }), jsonResponse(ok.doc));
    const r = await s.idp.listCharacters(s.fake.code);
    expect([Object.keys(r).sort(), r.characters.map((c) => Object.keys(c).sort())]).toEqual([["characters", "granted"], [["name", "surname"], ["name", "surname"]]]);
    const t = setup();
    const bad = profileWithSentinels([[ch("Testalpha", "Testbravo"), ch("Testalpha", 7)]]);
    const err = await bnetFails(t, t.fake.token({ sub: tokenExtra }), jsonResponse(bad.doc));
    spies.forEach((sp) => sp.mockRestore());
    const dump = [JSON.stringify(r), err.message, err.stack ?? "", ...logs.map((l) => (typeof l === "string" ? l : JSON.stringify(l)))].join("\n");
    expect(ok.sentinels.length + bad.sentinels.length).toBeGreaterThan(15);
    for (const v of [...ok.sentinels, ...bad.sentinels, tokenExtra, ...s.leaks]) expect(dump).not.toContain(v);
  });
});

const sources = ["src", "discord"].flatMap((d) =>
  readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(".ts"))
    .map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/")),
);
const text = (f: string) => readFileSync(join(ROOT, f), "utf8");

describe("J, K static checks and the hub factory", () => {
  it("J access_token is read (property, element or destructuring) only in src/auth/bnet.ts and src/auth/discord.ts", () => {
    const key = (n: ts.Node | undefined) => n !== undefined && (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) && n.text === "access_token";
    const reads = (n: ts.Node): boolean =>
      (ts.isPropertyAccessExpression(n) && key(n.name)) || (ts.isElementAccessExpression(n) && key(n.argumentExpression)) || (ts.isBindingElement(n) && key(n.propertyName ?? n.name)) || ts.forEachChild(n, reads) === true;
    expect(sources.filter((f) => reads(ts.createSourceFile(f, text(f), ts.ScriptTarget.ES2024, true)))).toEqual(["src/auth/bnet.ts", "src/auth/discord.ts"]);
  });

  it("J no module under src/ or discord/ names an AI or model binding, host or client", () => {
    const ai = /anthropic|openai|claude|\bgpt|gemini|mistral|cohere|ollama|\bllm\b|workers-ai|@cf\/|\bmodel\b/i;
    expect(sources.filter((f) => ai.test(text(f)) || /\bAI\b/.test(text(f)))).toEqual([]);
  });

  it("K hubDeps exposes a lazy bnet: ConfigError without BNET_*, else built once per call from the validated config", async () => {
    const env = { members: {} as D1Database, HUB_DATA_KEY: randomBytes(32).toString("base64"), HUB_LOOKUP_KEY: randomBytes(32).toString("base64") };
    const clock = { now: () => 0 };
    const noIdp = () => {
      throw new Error("unused");
    };
    const made: BnetConfig[] = [];
    const stub: BnetIdP = { authorizeUrl: () => "", listCharacters: () => Promise.reject(new Error("unused")) };
    const factory = (cfg: BnetConfig) => (made.push(cfg), stub);
    await expect(hubDeps(env, clock, noIdp).then((h) => h.bnet())).rejects.toBeInstanceOf(ConfigError);
    await expect(hubDeps(env, clock, noIdp, undefined, factory).then((h) => h.bnet())).rejects.toBeInstanceOf(ConfigError);
    const secrets = fakeBnetSecrets(HOST);
    const hub = await hubDeps({ ...env, ...secrets }, clock, noIdp, undefined, factory);
    expect(made).toEqual([]);
    expect(hub.bnet()).toBe(stub);
    expect(made).toEqual([bnetConfig(secrets)]);
  });

  it("never reached the network: the global fetch was not called", () => {
    expect(netCalls).toBe(0);
  });
});
