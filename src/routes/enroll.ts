// OAuth start routes (H-04c). Unsigned: the browser starting a Discord login calls them. Contract:
// docs/device-auth.md "Enroll and login start"; design: docs/adr/0002-signed-writes.md "H-04c".
//   POST /v1/enroll/start {guild_id, invite_code, linked_roles?} -> 200 {ok, authorize_url} + the state cookie.
//     The invite is checked, not redeemed (the callback, H-04d, redeems it).
//   POST /v1/login/start  {guild_id, linked_roles?}              -> 200 {ok, authorize_url} + the state cookie.
// Unknown body fields are refused, so the only scope choice is linked_roles (src/auth/discord.ts).
//
// W1. A start makes the attempt reservation (the named exception, one batch that aborts when it refuses;
// src/auth/rate-limit.ts; both starts count in the oauth window and its UTC-day budget) and at most ONE state batch
// [oauthStatePut, (enroll: the invite slot's release, client and guild counters), oauthStateTrim (at most
// CLEANUP_CAP.states expired states)]. A refusal by the guild's full day budget also writes the limiter's once-a-day
// lockout audit (its own batch, src/auth/rate-limit.ts). The pre-reads (guild, invite) only choose an error code.
// member migration 0004's oauth_state_guard_v1 re-checks, inside the state batch, that the guild is active and that
// the invite is this guild's, unredeemed, unrevoked and outlives the state (expires after the state's expires_at, so
// a start never leaves a state alive past its invite); if either changed after the pre-read the whole batch aborts,
// so no state is stored and the invite reservation is kept (it counts as a failed invite). Nothing here logs. The raw
// state, the cookie value, the invite code and the client address are never stored, logged or put in an error.
import { scopeSetFor, type DiscordIdP, type ScopeSet } from "../auth/discord.ts";
import { INVITE_CODE_RE } from "../auth/invite.ts";
import { newBrowserBinding, newState, OAUTH_STATE_TTL_MS, stateCookie } from "../auth/oauth-state.ts";
import { CLEANUP_CAP, clientKey, releaseCalls, reserveAttempts, type Reservation } from "../auth/rate-limit.ts";
import { lookupHash } from "../crypto/at-rest.ts";
import { ID_RE, type Call } from "../db/tenant.ts";
import { HttpError, json, parseJsonObject, readBody } from "../http.ts";
import type { HubDeps } from "./deps.ts";

const START_BODY_LIMIT = 1024;

export async function startEnroll(request: Request, hub: HubDeps): Promise<Response> {
  const body = parseJsonObject(await readBody(request, START_BODY_LIMIT), { guild_id: "string", invite_code: "string", linked_roles: "boolean?" });
  const idp = hub.idp();
  const guildId = await openGuild(hub, body.guild_id);
  if (body.invite_code.includes("\0")) throw new HttpError(403, "invite_invalid"); // a NUL never reaches a write (ADR 0001, "The NUL blind spot")
  // Reserve before checking. The invite reservation counts as a failed invite unless the state batch releases it.
  const [, invite] = await reserveAttempts(hub.tenant, hub.clock, guildId, ["oauth", "invite"], await clientKey(hub.keys, request), hub.limits);
  if (!invite) throw new Error("oauth start: no invite reservation");
  const inviteId = await liveInvite(hub, guildId, body.invite_code);
  if (inviteId === null) throw new HttpError(403, "invite_invalid");
  return beginOAuth(hub, idp, guildId, scopeSetFor(body.linked_roles), inviteId, invite);
}

export async function startLogin(request: Request, hub: HubDeps): Promise<Response> {
  const body = parseJsonObject(await readBody(request, START_BODY_LIMIT), { guild_id: "string", linked_roles: "boolean?" });
  const idp = hub.idp();
  const guildId = await openGuild(hub, body.guild_id);
  await reserveAttempts(hub.tenant, hub.clock, guildId, ["oauth"], await clientKey(hub.keys, request), hub.limits);
  return beginOAuth(hub, idp, guildId, scopeSetFor(body.linked_roles), null, null);
}

/** Pre-read: the guild id if well-formed (400), known (404) and active (403 guild_frozen / guild_closed). */
async function openGuild(hub: HubDeps, guildId: string): Promise<string> {
  if (!ID_RE.test(guildId)) throw new HttpError(400, "bad_request");
  const status = (await hub.tenant.query({ guildId }, "guildGet", {})).rows[0]?.["status"];
  if (status === undefined) throw new HttpError(404, "guild_not_found");
  if (status === "frozen") throw new HttpError(403, "guild_frozen");
  if (status !== "active") throw new HttpError(403, "guild_closed");
  return guildId;
}

/**
 * Pre-read: the invite id if the code names an invite of this guild that is unredeemed, unrevoked and outlives a
 * state started now (expires after now + OAUTH_STATE_TTL_MS, the trigger's rule), else null. The trigger decides.
 */
async function liveInvite(hub: HubDeps, guildId: string, code: string): Promise<string | null> {
  if (!INVITE_CODE_RE.test(code)) return null;
  const row = (await hub.tenant.query({ guildId }, "inviteFindByCode", { code_hash: await lookupHash(hub.keys, "invite-code", code) })).rows[0];
  const expires = row?.["expires_at"];
  const live = row && row["redeemed_at"] === null && row["revoked_at"] === null && typeof expires === "number" && expires > hub.clock.now() + OAUTH_STATE_TTL_MS;
  return live && typeof row["invite_id"] === "string" ? row["invite_id"] : null;
}

/** RAISE tokens of oauth_state_guard_v1 → the stable error each one means. */
const ABORTS: Readonly<Record<string, readonly [number, string]>> = {
  kg_oauth_closed: [403, "guild_closed"],
  kg_oauth_frozen: [403, "guild_frozen"],
  kg_oauth_invite: [403, "invite_invalid"],
};
const TOKEN = /\bkg_oauth_[a-z_]+\b/;

/** Pure: the HttpError a D1 abort from the state batch stands for, or null for any other error (→ 500). */
export function startAbort(e: unknown): HttpError | null {
  const text = e instanceof Error ? `${e.message}\n${e.cause instanceof Error ? e.cause.message : ""}` : "";
  const token = TOKEN.exec(text)?.[0];
  const hit = token !== undefined && Object.hasOwn(ABORTS, token) ? ABORTS[token] : undefined;
  return hit ? new HttpError(hit[0], hit[1]) : null;
}

/** The one state batch, then the authorize URL and the browser-binding cookie. */
async function beginOAuth(hub: HubDeps, idp: DiscordIdP, guildId: string, scopeSet: ScopeSet, inviteId: string | null, release: Reservation | null): Promise<Response> {
  const state = newState(guildId);
  const binding = newBrowserBinding();
  const put: Call = ["oauthStatePut", {
    state_hash: await lookupHash(hub.keys, "oauth-state", state),
    browser_hash: await lookupHash(hub.keys, "oauth-browser", binding),
    invite_id: inviteId,
    scope_set: scopeSet,
    expires_at: hub.clock.now() + OAUTH_STATE_TTL_MS,
  }];
  let written: boolean;
  try {
    const results = await hub.tenant.batch({ guildId }, [put, ...(release ? releaseCalls(release) : []), ["oauthStateTrim", { limit: CLEANUP_CAP.states }]]);
    written = results[0]?.changes === 1;
  } catch (e) {
    throw startAbort(e) ?? e;
  }
  if (!written) throw new Error("oauth start: state not written");
  return json({ ok: true, authorize_url: idp.authorizeUrl(state, scopeSet) }, 200, { "Set-Cookie": stateCookie(binding) });
}
