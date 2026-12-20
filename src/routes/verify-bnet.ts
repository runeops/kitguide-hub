// Battle.net verify start and begin (hub-v-bnet-start-begin, V5; KITGUIDE D-034; contract: docs/device-auth.md). Nothing
// here logs or stores the ticket, state or binding, and no error carries a member id or request value.
//   POST /v1/verify/bnet/start (signed, action bnet_start): config first (503), empty body only (400, no batch), ONE
//     signedBatch [guard, trim], then 200 the guildhub-verify start document; begin_url's host comes only from the
//     validated BNET_REDIRECT_URI (redirect_uri of an authorize URL), never request.url or Host.
//   GET /v1/verify/bnet/begin?t=<ticket>, in order: prefetch 400; exactly one non-empty t (400); config (503); ticket
//     (400 oauth_state_invalid); one oauth reservation, the starts' limiter (429 + Retry-After; the only write); then
//     302 to Battle.net with the sealed state and the __Host-kg_bnet cookie. No markup, no script, no CORS.
//   GET /v1/verify/bnet/callback (V7): config (503); the query (400); the state and cookie hash (400); the take [tombstoneAdd
//     bnet_state] (a replay: 400, before Battle.net); Battle.net (502); pre-reads that only choose targets and codes; ONE batch
//     [auditInsert bnet_verify (member migration 0014's guard), per-key UPDATE, characterClaimList]; the page or JSON (own matched keys, counts).
import { openBnetState, openBnetTicket, sealBnetState, sealBnetTicket } from "../auth/bnet-seal.ts";
import { requireSigner, signedBatch } from "../auth/device-key.ts";
import { BNET_STATE_COOKIE, bnetStateCookie, BROWSER_RE, newBrowserBinding, OAUTH_STATE_TTL_MS } from "../auth/oauth-state.ts";
import { clientKey, reserveAttempts } from "../auth/rate-limit.ts";
import { bnetResultPage, prefersHtml } from "../callback-page.ts";
import { ConfigError, lookupHash } from "../crypto/at-rest.ts";
import { bytesEqual, fromBase64, toBase64Url } from "../crypto/encoding.ts";
import { MAX_LIMIT, type Call, type QueryResult, type Tenant, type TenantContext } from "../db/tenant.ts";
import { cookieValue, HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import { bnetCharacterKey } from "../verify/names.ts";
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

const CODE_RE = /^[\x21-\x7e]{1,512}$/;
const errorText = (e: unknown): string => (e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "");

export async function callbackBnetVerify(request: Request, hub: HubDeps): Promise<Response> {
  const bnet = hub.bnet();
  const q = new URL(request.url).searchParams;
  if (q.has("error")) throw new HttpError(400, "oauth_denied");
  const [[code, ...codes], [state, ...states]] = [q.getAll("code"), q.getAll("state")];
  if (!code || !state || codes.length + states.length > 0) throw new HttpError(400, "oauth_state_invalid");
  if ([...q].some(([k, v]) => k.includes("\0") || v.includes("\0")) || !CODE_RE.test(code)) throw new HttpError(400, "oauth_denied");
  const now = hub.clock.now();
  const tenant = hub.tenant.withClock(fixedClock(now));
  const st = await openBnetState(hub.keys, state, now);
  const binding = cookieValue(request, BNET_STATE_COOKIE) ?? "";
  const sealed = st ? fromBase64(st.browser_hash) : null;
  if (!st || !sealed || !BROWSER_RE.test(binding) || !bytesEqual(await lookupHash(hub.keys, "bnet-browser", binding), sealed)) throw new HttpError(400, "oauth_state_invalid");
  const [G, self, me] = [{ guildId: st.guild_id }, { guildId: st.guild_id, memberId: st.member_id }, st.member_id];
  await takeBnetState(tenant, G, await lookupHash(hub.keys, "bnet-state", state), st.expires_at);
  let found;
  try {
    found = await bnet.listCharacters(code);
  } catch {
    throw new HttpError(502, "bnet_unavailable");
  }
  if (!found.granted) throw new HttpError(502, "bnet_scope_mismatch");
  if (!Array.isArray(found.characters)) throw new HttpError(502, "bnet_unavailable");
  const listed = new Set(found.characters.map((c) => bnetCharacterKey(c.name, c.surname)));
  const status = (await tenant.query(G, "guildGet", {})).rows[0]?.["status"];
  if (status === "frozen") throw new HttpError(403, "guild_frozen");
  if (status !== "active") throw new HttpError(403, "guild_closed");
  const member = (await tenant.query(self, "memberGet", {})).rows[0]?.["status"];
  if (member === "suspended") throw new HttpError(403, "member_suspended");
  if (member !== "active") throw new HttpError(403, "member_not_active");
  const own = (await tenant.query(self, "characterClaimList", {})).rows.map((r) => [String(r["char_key"]), r["state"]] as const).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const calls: Call[] = [["auditInsert", { at: now, actor_member_id: me, action: "bnet_verify", subject_member_id: me }]];
  const want: (readonly [string, unknown])[] = []; // each matched own key and the state the commit leaves it in
  for (const [key, was] of own) {
    if (!listed.has(key)) continue;
    const held = was === "verified" || was === "approved"; // stays as it is: no UPDATE
    const rows = held ? [] : (await tenant.query(G, "characterClaimKey", { char_key: key, limit: MAX_LIMIT })).rows;
    if (rows.length >= MAX_LIMIT) throw new Error("verify-bnet: one key's claims at MAX_LIMIT"); // fail closed: a cut read may miss the holder or the own row
    const to = held ? was : rows.some((r) => r["member_id"] !== me && (r["state"] === "verified" || r["state"] === "approved")) ? "contested" : "verified";
    want.push([key, to]);
    if (held) continue;
    const set = { char_key: key, state: to, verified_at: to === "verified" ? now : null };
    if (was === "rejected") calls.push(["characterClaimVerifyRejected", { ...set, decided_at: rows.find((r) => r["member_id"] === me)?.["decided_at"] ?? null }]);
    else if (was !== to) calls.push(["characterClaimVerify", set]);
  }
  // The batch ends by re-reading the member's rows; all three values come from it (a key unlinked meanwhile is never named or counted).
  const after = new Map((await commitBnetVerify(tenant, self, [...calls, ["characterClaimList", {}]])).at(-1)?.rows.map((r) => [r["char_key"], r["state"]]));
  const kept = want.filter(([k, s]) => after.get(k) === s);
  const result = { matched: kept.map(([k]) => k), contested: kept.filter(([, s]) => s === "contested").length, unmatched: [...after.keys()].filter((k) => !listed.has(String(k))).length };
  return prefersHtml(request) ? bnetResultPage(result) : json(result);
}

/** The single-use take (the named W1 exception before Battle.net): one plain tombstone insert; its key clash is a replay. */
async function takeBnetState(tenant: Tenant, G: TenantContext, key_hash: Uint8Array, expires_at: number): Promise<void> {
  try {
    await tenant.batch(G, [["tombstoneAdd", { kind: "bnet_state", key_hash, expires_at }]]);
  } catch (e) {
    if (/\bUNIQUE constraint failed: tombstone\./.test(errorText(e))) throw new HttpError(400, "oauth_state_invalid");
    throw e;
  }
}

/** RAISE tokens of member migration 0014's guard -> the stable 403 code each one means. */
const ABORTS: Readonly<Record<string, string>> = { kg_bnet_frozen: "guild_frozen", kg_bnet_closed: "guild_closed", kg_bnet_suspended: "member_suspended", kg_bnet_member: "member_not_active" };

/** The commit: ONE batch; a 0014 abort or a holder-index clash (another member verified meanwhile) rolls all of it back. */
async function commitBnetVerify(tenant: Tenant, self: TenantContext, calls: readonly Call[]): Promise<QueryResult[]> {
  try {
    return await tenant.batch(self, calls);
  } catch (e) {
    const text = errorText(e);
    const hit = ABORTS[/\bkg_bnet_[a-z]+\b/.exec(text)?.[0] ?? ""];
    if (hit) throw new HttpError(403, hit);
    if (/\bUNIQUE constraint failed: character_claim\./.test(text)) throw new HttpError(409, "character_taken");
    throw e;
  }
}
