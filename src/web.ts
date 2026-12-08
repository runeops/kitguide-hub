// H-09 serving: the consent page, the OAuth callback landing page and the vendored tokens.css they link, imported as
// Text modules (the bytes of web/, never copies) and served at paths mirroring web/ (so ../tokens.css is /tokens.css).
// Static informational pages only: no env, binding, secret, clock or hub dependency. No script: script-src 'none'.
import consent from "../web/consent/index.html";
import oauthCallback from "../web/oauth-callback/index.html";
import tokens from "../web/tokens.css";
import { error } from "./http.ts";

export const PAGE_CSP = "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const COMMON = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY" } as const;
const HTML = { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": PAGE_CSP, ...COMMON, "Cache-Control": "no-cache" } as const;
const CSS = { "Content-Type": "text/css; charset=utf-8", ...COMMON, "Cache-Control": "public, max-age=3600" } as const;

export const STATIC_ASSETS: Readonly<Record<string, readonly [string, Readonly<Record<string, string>>]>> = {
  "/consent/": [consent, HTML],
  "/oauth-callback/": [oauthCallback, HTML],
  "/tokens.css": [tokens, CSS],
};

/** The static response for `pathname` (GET and HEAD only; any other method 405), or null when it is not a static path. */
export function serveStatic(request: Request, pathname: string): Response | null {
  const asset = Object.hasOwn(STATIC_ASSETS, pathname) ? STATIC_ASSETS[pathname] : undefined;
  if (!asset) return null;
  if (request.method !== "GET" && request.method !== "HEAD") return error(405, "method not allowed", { Allow: "GET, HEAD" });
  const [body, headers] = asset;
  return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
}
