// OAuth callback (H-04d). GET /v1/oauth/callback?code&state, the redirect Discord sends the member's browser to
// after an enroll or login start (src/routes/enroll.ts). Contract: docs/device-auth.md "OAuth callback"; design:
// docs/adr/0002-signed-writes.md "H-04d". This route answers JSON, or for a browser that asks for text/html (Accept) a
// server-rendered page with the pairing code (src/callback-page.ts; Kitguide Lead ruling 2026-12-08 14:24 (Q3a)); the
// static page at GET and HEAD /oauth-callback/ (src/web.ts) is separate.
//
// Flow (W1: at most one state-changing batch, every authorizing predicate enforced inside it):
//   1. The Discord secrets first (hub.idp(): 503 before any read or write).
//   2. The state and the __Host-kg_oauth cookie must both be well formed; then the state is TAKEN (takeState): a
//      pre-read of the live row for this state AND this browser, then a one-statement batch deleting it, which
//      must change exactly that row. This take is the named W1 exception before the Discord call, and fails
//      closed: a taken state is gone whatever happens next (a forwarded link without the cookie takes nothing).
//   3. Discord: exchange the code, require the granted scopes to EQUAL the requested set (else 502
//      discord_scope_mismatch, nothing stored), then @me. Any IdP failure is 502 discord_unavailable.
//   4. ONE batch (commitCallback), guarded by member migration 0005's triggers:
//      enroll (state bound to an invite): [memberEnroll (pending, keyed login hash only), inviteRedeem, invite_redeem
//        audit (aborts unless the invite is now redeemed by this new member), member_enroll audit, (linked roles),
//        pairingPut (aborts unless the guild is active and the member pending or active)];
//      login (no invite): [pairingPut (same guard), (linked roles), memberLoginCount, memberLoginRoll].
//      H-10a (member migration 0010): at most 6 callback logins per member per UTC day; a seventh fails kg_login_member:
//      429 login_throttled, Retry-After to 00:00 UTC, nothing written. Enroll is not counted.
//      Linked roles (scope set identify_linked_roles chosen at the start, D-025: enabling a Discord feature): the
//      raw Discord ID and the role-connection token, each AES-GCM encrypted for this row and column, the ID's lookup
//      hash, the linked_role contact opt-in and two audit rows. Without it the tokens are dropped here and no
//      Discord ID is stored, only the keyed login hash.
//      The pre-reads (guild, member by login hash, invite) only choose the error code.
//   5. 200 {ok, member_id, pairing_code, status} (or the page), Cache-Control: no-store. src/index.ts clears the state cookie on
//      every response of this path, success or not.
// Nothing here logs. The Discord ID, tokens, code, state, cookie and pairing code never appear in an error, and the
// pairing code appears only in its owner's success response.
import { SCOPES, SNOWFLAKE_RE, type DiscordIdP, type DiscordTokens, type ScopeSet } from "../auth/discord.ts";
import { newPairingCode, normalisePairingCode, PAIRING_TTL_MS } from "../auth/invite.ts";
import { BROWSER_RE, STATE_COOKIE, STATE_RE } from "../auth/oauth-state.ts";
import { dayEnd } from "../auth/rate-limit.ts";
import { pairingPage, prefersHtml } from "../callback-page.ts";
import { encryptAtRest, lookupHash } from "../crypto/at-rest.ts";
import { newHubId } from "../crypto/encoding.ts";
import { SCOPE_SETS } from "../db/columns.ts";
import type { Call, TenantContext } from "../db/tenant.ts";
import { cookieValue, HttpError, json } from "../http.ts";
import { fixedClock } from "../time.ts";
import type { HubDeps } from "./deps.ts";

/** An OAuth authorization code as Discord sends it (printable ASCII; Discord's are about 30 characters). */
const CODE_RE = /^[\x21-\x7e]{1,512}$/;
/** A token the hub will keep (linked roles only): printable ASCII, bounded so the envelope fits its CHECK. */
const TOKEN_RE = /^[\x21-\x7e]{1,512}$/;

interface TakenState {
  readonly inviteId: string | null;
  readonly scopeSet: ScopeSet;
}

/** The one query value named `name`, or null when it is absent or repeated. */
const single = (q: URLSearchParams, name: string): string | null => {
  const all = q.getAll(name);
  return all.length === 1 ? (all[0] ?? null) : null;
};

/** Pure: the granted scopes are exactly the requested set (no more, no fewer, no repeats). */
export const sameScopes = (granted: readonly string[], requested: readonly string[]): boolean =>
  granted.length === requested.length && new Set(granted).size === granted.length && granted.every((s) => requested.includes(s));

export async function oauthCallback(request: Request, hub: HubDeps): Promise<Response> {
  const idp = hub.idp();
  const q = new URL(request.url).searchParams;
  const state = single(q, "state") ?? "";
  const binding = cookieValue(request, STATE_COOKIE) ?? "";
  const guildId = STATE_RE.exec(state)?.[1];
  if (guildId === undefined || !BROWSER_RE.test(binding)) throw new HttpError(400, "oauth_state_invalid");
  // A NUL in any parameter is refused before the state take writes (ADR 0001, "The NUL blind spot"); else a bad code takes the state.
  if ([...q.values()].some((v) => v.includes("\0"))) throw new HttpError(400, "oauth_denied");
  const G: TenantContext = { guildId };
  const taken = await takeState(hub, guildId, state, binding);

  const code = single(q, "code") ?? "";
  if (q.has("error") || !CODE_RE.test(code)) throw new HttpError(400, "oauth_denied");
  const status = (await hub.tenant.query(G, "guildGet", {})).rows[0]?.["status"];
  if (status === "frozen") throw new HttpError(403, "guild_frozen");
  if (status !== "active") throw new HttpError(403, "guild_closed");

  const { tokens, discordId } = await askDiscord(idp, code, taken.scopeSet);
  const loginHmac = await lookupHash(hub.keys, "discord-login", discordId);
  const existing = (await hub.tenant.query(G, "memberFindByLogin", { discord_login_hmac: loginHmac })).rows[0];
  const now = hub.clock.now();

  let memberId: string;
  let memberStatus: string;
  const calls: Call[] = [];
  if (taken.inviteId !== null) {
    if (existing) throw new HttpError(409, "already_enrolled");
    const role = await liveInviteRole(hub, G, taken.inviteId, now);
    memberId = newHubId();
    memberStatus = "pending";
    calls.push(
      ["memberEnroll", { role, status: memberStatus, discord_login_hmac: loginHmac, created_at: now, updated_at: now }],
      ["inviteRedeem", { invite_id: taken.inviteId, redeemed_by: memberId }],
      ["auditInsert", { at: now, actor_member_id: memberId, action: "invite_redeem", subject_member_id: memberId }],
      ["auditInsert", { at: now, actor_member_id: memberId, action: "member_enroll", subject_member_id: memberId }],
    );
  } else {
    if (!existing || typeof existing["member_id"] !== "string") throw new HttpError(403, "not_enrolled");
    memberId = existing["member_id"];
    memberStatus = String(existing["status"]);
    if (memberStatus !== "pending" && memberStatus !== "active") throw new HttpError(403, "member_suspended");
  }

  const pairingCode = newPairingCode();
  const pairing: Call = ["pairingPut", { code_hash: await lookupHash(hub.keys, "pairing-code", normalisePairingCode(pairingCode) ?? ""), expires_at: now + PAIRING_TTL_MS }];
  const link = taken.scopeSet === "identify_linked_roles" ? await linkCalls(hub, guildId, memberId, discordId, tokens, now) : [];
  // Enroll: the pairing guard needs the member row, so it follows the member writes. Login: the guard goes first.
  const loginDay: Call[] = [["memberLoginCount", {}], ["memberLoginRoll", { login_day_n: 1, login_day_end: dayEnd(now) }]];
  await commitCallback(hub, { guildId, memberId }, taken.inviteId !== null ? [...calls, ...link, pairing] : [pairing, ...link, ...loginDay], now);
  if (prefersHtml(request)) return pairingPage(pairingCode);
  return json({ ok: true, member_id: memberId, pairing_code: pairingCode, status: memberStatus });
}

/**
 * The single-use take (the named W1 exception): a pre-read of the live state row for this state and this browser,
 * then a batch of one DELETE with the same predicates that must change exactly one row. Two callbacks racing on one
 * state both may read it; only one delete changes it.
 */
async function takeState(hub: HubDeps, guildId: string, state: string, binding: string): Promise<TakenState> {
  const G = { guildId };
  const key = { state_hash: await lookupHash(hub.keys, "oauth-state", state), browser_hash: await lookupHash(hub.keys, "oauth-browser", binding) };
  const row = (await hub.tenant.query(G, "oauthStateGet", key)).rows[0];
  if (!row) throw new HttpError(400, "oauth_state_invalid");
  const [take] = await hub.tenant.batch(G, [["oauthStateTake", key]]);
  if (take?.changes !== 1) throw new HttpError(400, "oauth_state_invalid");
  const inviteId = row["invite_id"];
  const scopeSet = row["scope_set"];
  if ((inviteId !== null && typeof inviteId !== "string") || !(SCOPE_SETS as readonly unknown[]).includes(scopeSet)) throw new Error("oauth callback: bad state row");
  return { inviteId, scopeSet: scopeSet as ScopeSet };
}

/** Exchange the code, check the granted scopes against the requested set, then read @me. */
async function askDiscord(idp: DiscordIdP, code: string, scopeSet: ScopeSet): Promise<{ tokens: DiscordTokens; discordId: string }> {
  let tokens: DiscordTokens;
  try {
    tokens = await idp.exchangeCode(code);
  } catch {
    throw new HttpError(502, "discord_unavailable");
  }
  if (!Array.isArray(tokens.scopes) || !sameScopes(tokens.scopes, SCOPES[scopeSet])) throw new HttpError(502, "discord_scope_mismatch");
  let discordId: string;
  try {
    discordId = await idp.fetchUserId(tokens.accessToken);
  } catch {
    throw new HttpError(502, "discord_unavailable");
  }
  if (typeof discordId !== "string" || !SNOWFLAKE_RE.test(discordId)) throw new HttpError(502, "discord_unavailable");
  return { tokens, discordId };
}

/** Pre-read: the invite's role if it is still live (unredeemed, unrevoked, unexpired). The batch's guard decides. */
async function liveInviteRole(hub: HubDeps, G: TenantContext, inviteId: string, now: number): Promise<string> {
  const inv = (await hub.tenant.query(G, "inviteGet", { invite_id: inviteId })).rows[0];
  const role = inv?.["role"];
  const expires = inv?.["expires_at"];
  const live = inv && inv["redeemed_at"] === null && inv["revoked_at"] === null && typeof expires === "number" && expires > now;
  if (!live || (role !== "member" && role !== "officer")) throw new HttpError(403, "invite_invalid");
  return role;
}

/**
 * Linked roles (D-025; MODULE rule 5): the raw Discord ID and the role-connection token, each AES-GCM encrypted with
 * AAD bound to this guild, member and column, the ID's keyed lookup hash, the linked_role opt-in and its audits.
 */
async function linkCalls(hub: HubDeps, guildId: string, memberId: string, discordId: string, tokens: DiscordTokens, now: number): Promise<Call[]> {
  const { accessToken, refreshToken, expiresInS } = tokens;
  if (!TOKEN_RE.test(accessToken) || (refreshToken !== null && !TOKEN_RE.test(refreshToken))) throw new HttpError(502, "discord_unavailable");
  const row = { guildId, memberId };
  const connection = JSON.stringify({ access_token: accessToken, refresh_token: refreshToken, expires_at: now + Math.max(0, expiresInS) * 1000 });
  return [
    ["memberLinkDiscord", {
      discord_id_enc: await encryptAtRest(hub.keys, { ...row, column: "discord_id_enc" }, discordId),
      discord_id_hmac: await lookupHash(hub.keys, "discord-id", discordId),
      role_connection_enc: await encryptAtRest(hub.keys, { ...row, column: "role_connection_enc" }, connection),
      updated_at: now,
    }],
    ["contactOptIn", { kind: "linked_role", opted_in_at: now }],
    ["auditInsert", { at: now, actor_member_id: memberId, action: "discord_link", subject_member_id: memberId }],
    ["auditInsert", { at: now, actor_member_id: memberId, action: "contact_opt_in", subject_member_id: memberId }],
  ];
}

/** RAISE tokens of member migration 0005's guards → the stable error each one means. */
const ABORTS: Readonly<Record<string, readonly [number, string]>> = {
  kg_redeem_invite: [403, "invite_invalid"],
  kg_pairing_closed: [403, "guild_closed"],
  kg_pairing_frozen: [403, "guild_frozen"],
  kg_pairing_member: [403, "not_enrolled"],
  kg_pairing_status: [403, "member_suspended"],
};
const TOKEN = /\bkg_(?:redeem|pairing)_[a-z_]+\b/;
/** One Discord account, one membership per guild: the login hash (0005) or the opt-in lookup hash (0001). */
const ENROLLED = /\bUNIQUE constraint failed: member\.guild_id, member\.(?:discord_login_hmac|discord_id_hmac)\b/;

/** H-10a: member migration 0010's named CHECK, failed by a seventh callback login in a member's UTC day. */
const LOGIN_DAY = /\bkg_login_member\b/;
const LOGIN_DAY_CALLS: readonly string[] = ["memberLoginCount", "memberLoginRoll"];

/** Pure: the HttpError a D1 abort from the callback batch stands for, or null for any other error (→ 500). */
export function callbackAbort(e: unknown, now?: number): HttpError | null {
  const text = e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "";
  if (ENROLLED.test(text)) return new HttpError(409, "already_enrolled");
  if (LOGIN_DAY.test(text)) return new HttpError(429, "login_throttled", now === undefined ? {} : { "Retry-After": String(Math.max(1, Math.ceil((dayEnd(now) - now) / 1000))) });
  const token = TOKEN.exec(text)?.[0];
  const hit = token !== undefined && Object.hasOwn(ABORTS, token) ? ABORTS[token] : undefined;
  return hit ? new HttpError(hit[0], hit[1]) : null;
}

/** The callback's one state-changing batch. An abort anywhere rolls all of it back. */
async function commitCallback(hub: HubDeps, ctx: TenantContext, calls: readonly Call[], now: number): Promise<void> {
  let results;
  try {
    results = await hub.tenant.withClock(fixedClock(now)).batch(ctx, calls);
  } catch (e) {
    throw callbackAbort(e, now) ?? e;
  }
  // Every statement writes one row (the guards abort otherwise), the login day's two exactly one between them;
  // anything else is a 500, and no pairing code is shown.
  const isDay = (i: number) => LOGIN_DAY_CALLS.includes(calls[i]?.[0] ?? "");
  const day = results.filter((_, i) => isDay(i)).map((r) => r.changes).join();
  if (results.length !== calls.length || !["", "0,1", "1,0"].includes(day) || results.some((r, i) => !isDay(i) && r.changes < 1)) throw new Error("oauth callback: a write changed nothing");
}
