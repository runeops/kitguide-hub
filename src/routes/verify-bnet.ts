// Battle.net verify start and begin (hub-v-bnet-start-begin, V5; KITGUIDE D-034; contract: docs/device-auth.md). Nothing
// here logs or stores the ticket, state or binding, and no error carries a member id or request value.
//   POST /v1/verify/bnet/start (signed, action bnet_start): config first (503), empty body only (400, no batch), ONE
//     signedBatch [guard, trim], then 200 the guildhub-verify start document; begin_url's host comes only from the
//     validated BNET_REDIRECT_URI (redirect_uri of an authorize URL), never request.url or Host.
//   GET /v1/verify/bnet/begin?t=<ticket>, in order: prefetch 400; exactly one non-empty t (400); config (503); ticket
//     (400 oauth_state_invalid); one oauth reservation, the starts' limiter (429 + Retry-After; the only write); then
//     302 to Battle.net with the sealed state and the __Host-kg_bnet cookie. No markup, no script, no CORS.
import { openBnetTicket, sealBnetState, sealBnetTicket } from "../auth/bnet-seal.ts";
import { requireSigner, signedBatch } from "../auth/device-key.ts";
import { bnetStateCookie, newBrowserBinding, OAUTH_STATE_TTL_MS } from "../auth/oauth-state.ts";
import { clientKey, reserveAttempts } from "../auth/rate-limit.ts";
import { ConfigError, lookupHash } from "../crypto/at-rest.ts";
import { toBase64Url } from "../crypto/encoding.ts";
import { HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { isoSecond } from "./characters.ts";
import type { HubDeps } from "./deps.ts";

export const BNET_BEGIN_PATH = "/v1/verify/bnet/begin";
const PREFETCH = /prefetch/i;

export async function startBnetVerify(request: Request, hub: HubDeps): Promise<Response> {
  const bnet = hub.bnet();
  const redirect = URL.parse(new URL(bnet.authorizeUrl("x")).searchParams.get("redirect_uri") ?? "");
  if (redirect?.protocol !== "https:") throw new ConfigError("BNET_REDIRECT_URI");
  const now = hub.clock.now();
  const clock = fixedClock(now);
  const at = { tenant: hub.tenant.withClock(clock), clock, keys: hub.keys };
  const signer = await requireSigner(request, at);
  if (signer.body.byteLength !== 0) throw new HttpError(400, "bad_request");
  await signedBatch(at, signer, "bnet_start", { guildId: signer.guildId }, []);
  const ticket = await sealBnetTicket(hub.keys, { guild_id: signer.guildId, member_id: signer.memberId }, now);
  const begin_url = `${redirect.origin}${BNET_BEGIN_PATH}?t=${ticket}`;
  return json({ format: "guildhub-verify", schema_version: 1, kind: "start", begin_url, expires_at: isoSecond(now + OAUTH_STATE_TTL_MS) });
}

export async function beginBnetVerify(request: Request, hub: HubDeps): Promise<Response> {
  if (PREFETCH.test(request.headers.get("Sec-Purpose") ?? "") || PREFETCH.test(request.headers.get("Purpose") ?? "")) throw new HttpError(400, "bad_request");
  const query = [...new URL(request.url).searchParams];
  const [key, t] = query[0] ?? [];
  if (query.length !== 1 || key !== "t" || !t) throw new HttpError(400, "bad_request");
  const bnet = hub.bnet();
  const now = hub.clock.now();
  const ticket = await openBnetTicket(hub.keys, t, now);
  if (!ticket) throw new HttpError(400, "oauth_state_invalid");
  await reserveAttempts(hub.tenant, hub.clock, ticket.guild_id, ["oauth"], await clientKey(hub.keys, request), hub.limits);
  const binding = newBrowserBinding();
  const browser_hash = toBase64Url(await lookupHash(hub.keys, "bnet-browser", binding));
  const state = await sealBnetState(hub.keys, { guild_id: ticket.guild_id, member_id: ticket.member_id, browser_hash }, now);
  const headers = { Location: bnet.authorizeUrl(state), "Set-Cookie": bnetStateCookie(binding), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" };
  return new Response(null, { status: 302, headers });
}
