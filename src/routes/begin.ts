// Browser entry to the OAuth starts (hub-h-browser-begin; Kitguide Lead ruling Q1 b): GET /v1/enroll/begin and
// GET /v1/login/begin turn a strict query into the POST start's JSON body, call startEnroll / startLogin unchanged
// (same limiter, same reservation, same one state batch; no new statement, table or write) and answer 302 to the
// start's authorize URL with the start's browser-binding cookie. No markup, no script, no CORS. An error is thrown as
// the start throws it: src/index.ts answers the fixed-message page for a browser, the start's JSON otherwise. A
// prefetch (Sec-Purpose or Purpose naming prefetch) is refused before the start, so it reserves and stores nothing
// (Lead 2026-12-11 08:38). The invite code is in the URL and is never logged, stored or echoed.
import { HttpError } from "../http.ts";
import type { HubDeps, HubRoute } from "./deps.ts";
import { startEnroll, startLogin } from "./enroll.ts";

const PREFETCH = /prefetch/i;

const begin = (start: HubRoute, keys: readonly string[]): HubRoute => async (request: Request, hub: HubDeps): Promise<Response> => {
  if (PREFETCH.test(request.headers.get("Sec-Purpose") ?? "") || PREFETCH.test(request.headers.get("Purpose") ?? "")) throw new HttpError(400, "bad_request");
  const body: Record<string, string> = {};
  for (const [k, v] of new URL(request.url).searchParams) {
    if (!keys.includes(k) || Object.hasOwn(body, k)) throw new HttpError(400, "bad_request");
    body[k] = v;
  }
  // The original headers (the client address the limiter keys on) minus a client-sent length: the body is ours.
  const headers = new Headers(request.headers);
  headers.delete("Content-Length");
  const started = await start(new Request(request.url, { method: "POST", headers, body: JSON.stringify(body) }), hub);
  const location = ((await started.json()) as { authorize_url?: unknown }).authorize_url;
  const cookie = started.headers.get("Set-Cookie");
  if (typeof location !== "string" || !cookie) throw new Error("begin: the start gave no authorize url or cookie");
  return new Response(null, { status: 302, headers: { Location: location, "Set-Cookie": cookie, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" } });
};

export const beginEnroll = begin(startEnroll, ["guild_id", "invite_code"]);
export const beginLogin = begin(startLogin, ["guild_id"]);
