import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { assert, describe, expect, it } from "vitest";
import worker, { CALLBACK_ROUTES, handle, PAIR_ROUTES, SIGNED_READ_ROUTES, SIGNED_ROUTES, START_ROUTES } from "../../src/index.ts";
import { CLEAR_BNET_STATE_COOKIE } from "../../src/auth/oauth-state.ts";
import { ROOT } from "../helpers.ts";

// H-09 serving: the Worker serves the consent page, the OAuth callback landing page and tokens.css (src/web.ts).
const url = (path: string) => `https://hub.invalid${path}`;
const file = (f: string) => readFileSync(join(ROOT, "web", f));
const COMMON = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY" };
const CSP = "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HTML = { ...COMMON, "content-type": "text/html; charset=utf-8", "content-security-policy": CSP, "cache-control": "no-cache" };
const CSS = { ...COMMON, "content-type": "text/css; charset=utf-8", "cache-control": "public, max-age=3600" };
const PAGES: [string, string, Record<string, string>][] = [
  ["/consent/", "consent/index.html", HTML],
  ["/oauth-callback/", "oauth-callback/index.html", HTML],
  ["/tokens.css", "tokens.css", CSS],
];
const NEAR_MISSES = ["/consent", "/oauth-callback", "/consent/index.html", "/tokens", "/Consent/", "/consent//", "/web/tokens.css", "/oauth-callback/x", "/__proto__", "/constructor"];
const throws = (): never => assert.fail("a static page read a dependency");

describe("H-09 static pages", () => {
  it.each(PAGES)("GET and HEAD %s serve %s byte for byte with exactly its headers", async (path, f, headers) => {
    const get = await worker.fetch(new Request(url(path)));
    expect(get.status).toBe(200);
    expect(Object.fromEntries(get.headers)).toEqual(headers);
    expect(Buffer.from(await get.arrayBuffer()).equals(file(f))).toBe(true);
    const head = await worker.fetch(new Request(url(path), { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(Object.fromEntries(head.headers)).toEqual(headers);
    expect((await head.arrayBuffer()).byteLength).toBe(0);
  });

  it.each(PAGES.flatMap(([path]) => ["POST", "PUT", "DELETE", "PATCH"].map((m) => [m, path])))("%s %s is 405 JSON", async (method, path) => {
    const res = await handle(new Request(url(path), { method }));
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("GET, HEAD");
    expect(res.headers.get("Content-Type")).toBe("application/json");
    expect(await res.text()).toBe('{"ok":false,"error":"method not allowed"}');
  });

  it.each(NEAR_MISSES)("near miss %s is 404 JSON", async (path) => {
    const res = await handle(new Request(url(path)));
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toBe("application/json");
    expect(await res.json()).toEqual({ ok: false, error: "not found" });
  });

  it("serves the pinned tokens; each page's ../tokens.css resolves to /tokens.css; no script, script-src 'none'", async () => {
    const tokens = Buffer.from(await (await handle(new Request(url("/tokens.css")))).arrayBuffer());
    const pin = readFileSync(join(ROOT, "web/TOKENS.sha256"), "utf8").split(/\s+/)[0];
    expect(createHash("sha256").update(tokens).digest("hex")).toBe(pin);
    for (const path of ["/consent/", "/oauth-callback/"]) {
      const res = await handle(new Request(url(path)));
      expect(res.headers.get("Content-Security-Policy")).toContain("script-src 'none'");
      const html = await res.text();
      expect(html).not.toMatch(/<script/i);
      const href = /<link rel="stylesheet" href="([^"]+)">/.exec(html)?.[1];
      expect(href).toBe("../tokens.css");
      expect(new URL(href ?? "", url(path)).pathname).toBe("/tokens.css");
    }
  });

  it("reads no env, hub or interactions dependency", async () => {
    const env = new Proxy({}, { get: throws });
    const fetchWithEnv = worker.fetch as (r: Request, e: unknown) => Promise<Response>;
    for (const [path] of PAGES) {
      expect((await handle(new Request(url(path)), { hub: throws, interactionVerifier: throws })).status).toBe(200);
      expect((await fetchWithEnv(new Request(url(path)), env)).status).toBe(200);
    }
  });

  it("GET /v1/oauth/callback stays JSON: no CSP, no HTML, the state cookie cleared", async () => {
    const res = await handle(new Request(url("/v1/oauth/callback")));
    expect(res.headers.get("Content-Type")).toBe("application/json");
    expect(res.headers.has("Content-Security-Policy")).toBe(false);
    expect(res.headers.get("Set-Cookie")).toMatch(/^__Host-kg_oauth=; Max-Age=0/);
    const body = await res.text();
    expect(body).not.toMatch(/<html|<!doctype/i);
    expect(JSON.parse(body)).toMatchObject({ ok: false });
  });
});

// hub-h-callback-wire (Kitguide Lead ruling 2026-12-08 14:24 (Q3a); MODULE rule 8): the only markup is the three static
// paths above and GET /v1/oauth/callback with Accept text/html (src/callback-page.ts); everything else answers JSON.
describe("no other route serves markup", () => {
  const ROUTE_PATHS = [SIGNED_ROUTES, START_ROUTES, CALLBACK_ROUTES, PAIR_ROUTES, SIGNED_READ_ROUTES].flatMap((t) => Object.keys(t));
  const UNKNOWN = ["/", "/v1", "/v1/", "/v1/oauth/callback/", "/v1/oauth/Callback", "/v1/oauth", "/v1/unknown", "/health/", "/index.html"];
  const PATHS = [...ROUTE_PATHS, "/health", "/discord/interactions", ...UNKNOWN, ...NEAR_MISSES, ...PAGES.map(([p]) => p)];
  const CALLBACK_PAGE = { ...HTML, "cache-control": "no-store", "set-cookie": expect.stringMatching(/^__Host-kg_oauth=; Max-Age=0/) as unknown };
  it.each(PATHS.flatMap((p) => ["GET", "POST", "HEAD", "PUT"].map((m) => [m, p])))("%s %s with Accept text/html", async (method, path) => {
    const res = await handle(new Request(url(path), { method, headers: { Accept: "text/html" } }));
    const page = PAGES.find(([p]) => p === path);
    const headers = Object.fromEntries(res.headers);
    if (page && (method === "GET" || method === "HEAD")) return expect([res.status, headers]).toEqual([200, page[2]]);
    if (path === "/v1/verify/bnet/callback" && method === "GET") return expect([res.status, headers, /^<!doctype html>[\s\S]*<code>hub_not_configured<\/code>/.test(await res.text())]).toEqual([503, { ...CALLBACK_PAGE, "set-cookie": CLEAR_BNET_STATE_COOKIE }, true]);
    if (path === "/v1/oauth/callback" && method === "GET") return expect([res.status, headers, /^<!doctype html>[\s\S]*<code>hub_not_configured<\/code>/.test(await res.text())]).toEqual([503, CALLBACK_PAGE, true]);
    expect([headers["content-type"], res.headers.has("Content-Security-Policy")]).toEqual(["application/json", false]);
    expect(JSON.parse(await res.text())).toMatchObject({ ok: expect.any(Boolean) as unknown });
  });
});
