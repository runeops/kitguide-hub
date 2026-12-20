// Worker entry (H-01; H-04b mounts the signed /v1 routes (H-05b2 adds the upload, H-05c the consent grant and the heartbeat, H-07a the consent revoke, H-07b the forget routes), H-04c the OAuth start routes, H-04d the OAuth callback, H-06a GET /v1/me, H-06b GET /v1/guild/addons). Router, security
// headers, JSON error shape. /health reads no env, secrets or clock. H-12: /discord/interactions reads only
// DISCORD_PUBLIC_KEY and the one real clock to verify (missing or malformed key: 503 hub_not_configured before the
// body is read), and only a verified /kit builds the hub dependencies, whose kitBinding (KIT_HUB_GUILD_ID +
// KIT_DISCORD_GUILD_ID) binds the deployment to one Discord guild and one hub guild (discord/kit/kit.ts). A /v1 route gets its
// dependencies from `deps.hub()`, built only when one is hit: the members binding (and, H-07a, the forget_log binding
// when present), the one real clock and the one outbound fetch (src/runtime.ts), the keys and the Discord IdP; a
// missing binding, key or Discord secret answers
// 503 before any read or write. Nothing here logs; every error is a stable code ({"ok":false,"error":"<code>"}),
// never a message or a request value.
// H-07c: `scheduled` runs the cron (wrangler.jsonc triggers.crons; src/forget/purge.ts scheduledTick): the expiry purge
// and the forget replay, on the members and forget_log bindings and the keys. It is not a route: nothing reaches it over
// HTTP. A missing binding or key fails the invocation (ConfigError) before any read or write; so does a verifier finding
// after a replay (counts only in the error, never an id or a value).
// H-08b: hubDeps also carries the raw HUB_UPLOAD_FREEZE env var (a plain var, not a binding or secret) for POST
// /v1/upload only; a missing or invalid value never fails hubDeps, it freezes uploads (src/killswitch/freeze.ts).
// H-09: GET and HEAD /consent/, /oauth-callback/ and /tokens.css serve the static pages and tokens (src/web.ts), like
// /health reading no env, secret or clock, before any /v1 lookup. GET /v1/oauth/callback answers JSON, or for a GET
// whose Accept prefers text/html the server-rendered page, errors included (src/callback-page.ts; Kitguide Lead ruling
// 2026-12-08 14:24 (Q3a)); every other response stays JSON. hub-h-browser-begin: the GET begin routes' errors take the
// same choice; their success is a bodyless 302 (src/routes/begin.ts). hub-v-bnet-start-begin: the Battle.net begin's
// browser errors use the Battle.net page instead (bnetErrorPage, Retry-After kept); so do the Battle.net callback's (V7).
import { handleInteraction } from "../discord/index.ts";
import { parseKitBinding } from "../discord/kit/kit.ts";
import { discordVerifier, type SignatureVerifier } from "../discord/verify.ts";
import { BNET_CALLBACK_PATH, bnetConfig, HttpBnetIdP, type BnetConfig, type BnetIdP } from "./auth/bnet.ts";
import { CALLBACK_PATH, discordConfig, HttpDiscordIdP, type DiscordConfig, type DiscordIdP } from "./auth/discord.ts";
import { CLEAR_BNET_STATE_COOKIE, CLEAR_STATE_COOKIE } from "./auth/oauth-state.ts";
import { LIMITS, type Limits } from "./auth/rate-limit.ts";
import { ConfigError, importHubKeys } from "./crypto/at-rest.ts";
import { Tenant } from "./db/tenant.ts";
import type { Env, WorkerEnv } from "./env.ts";
import { error, failClosed, failure, json } from "./http.ts";
import { bnetErrorPage, callbackErrorPage, prefersHtml } from "./callback-page.ts";
import { approveMember, createInvite, freezeGuild, unfreezeGuild } from "./routes/admin.ts";
import { beginEnroll, beginLogin } from "./routes/begin.ts";
import { grantConsent, revokeConsent } from "./routes/consent.ts";
import type { HubDeps, HubRoute } from "./routes/deps.ts";
import { startEnroll, startLogin } from "./routes/enroll.ts";
import { forgetMe, removeMember } from "./routes/forget.ts";
import { oauthCallback } from "./routes/oauth-callback.ts";
import { deviceMe } from "./routes/devices-me.ts";
import { postHeartbeat } from "./routes/heartbeat.ts";
import { readMe } from "./routes/me.ts";
import { pairDevice } from "./routes/pair.ts";
import { readGuildAddons } from "./routes/read.ts";
import { uploadShare } from "./routes/upload.ts";
import { claimCharacters, decideCharacter, readCharacterQueue, readCharacters, unlinkCharacters } from "./routes/characters.ts";
import { beginBnetVerify, BNET_BEGIN_PATH, callbackBnetVerify, startBnetVerify } from "./routes/verify-bnet.ts";
import { scheduledTick, type TickResult } from "./forget/purge.ts";
import { outboundFetch, systemClock } from "./runtime.ts";
import type { Clock } from "./time.ts";
import { serveStatic } from "./web.ts";

export type { HubDeps } from "./routes/deps.ts";

export interface Deps {
  /** A fixed interactions verifier (tests). Takes precedence over interactionVerifier. */
  verifier?: SignatureVerifier;
  /**
   * H-12: builds the interactions verifier on first use (the Worker: DISCORD_PUBLIC_KEY on the one real clock); null
   * when the key is missing or malformed. With neither this nor `verifier`, /discord/interactions answers 503.
   */
  interactionVerifier?: () => SignatureVerifier | null;
  /** The /v1 routes' dependencies; called only when one of them is hit. */
  hub?: () => Promise<HubDeps>;
}

/**
 * The mounted signed write routes: path -> [method, handler]. Each writes only through signedBatch (W1;
 * test/integration/signed-routes.test.ts checks every entry here, test/unit/signed-write-ban.test.ts the code).
 */
export const SIGNED_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  "/v1/admin/invites": ["POST", createInvite],
  "/v1/admin/approve": ["POST", approveMember],
  /** H-05b2: a guildhub-share upload through H-05b1's commitUpload (body cap: the catalog's max_bytes, not SIGNED_BODY_LIMIT). */
  "/v1/upload": ["POST", uploadShare],
  /** H-05c: the signer's own share consent for one catalog group at the current versions (H-07a adds the revoke). */
  "/v1/consent/grant": ["POST", grantConsent],
  /** H-05c: H-05b1's commitHeartbeat; shares the member's 15-minute slot with uploads; a used slot is a 200 no-op. */
  "/v1/heartbeat": ["POST", postHeartbeat],
  /** H-07a: turn the signer's own consent group off (its sections go with it), bracketed by forget_log requested / completed (option B). */
  "/v1/consent/revoke": ["POST", revokeConsent],
  /**
   * H-07b: leave and forget me (self_forget): the signer's full-member forget, bracketed by forget_log requested /
   * completed (option B, strict write-ahead); allowed in active, frozen and closed guilds (request_nonce guard v2).
   */
  "/v1/me/forget": ["POST", forgetMe],
  /** H-07b: an officer or owner removes (forgets) another member of the guild (member_remove), the same cycle. */
  "/v1/admin/members/remove": ["POST", removeMember],
  /** hub-h-guild-freeze-routes: an active officer or owner freezes / unfreezes their own guild (last, in this order). */
  "/v1/admin/freeze": ["POST", freezeGuild],
  "/v1/admin/unfreeze": ["POST", unfreezeGuild],
  /** hub-v-claim-routes: the member's own character claim set, then unlink (src/routes/characters.ts; after unfreeze). */
  "/v1/verify/bnet/claim": ["POST", claimCharacters],
  "/v1/verify/bnet/unlink": ["POST", unlinkCharacters],
  /** hub-v-officer-decide: an active officer or owner approves or rejects one claim of their guild (character_decide). */
  "/v1/admin/characters/decide": ["POST", decideCharacter],
  /** hub-v-bnet-start-begin: an active member's Battle.net verify start (action bnet_start; only the replay row; returns begin_url). */
  "/v1/verify/bnet/start": ["POST", startBnetVerify],
};

/**
 * The mounted unsigned routes (H-04c): the OAuth starts. Each writes one attempt reservation (the W1 exception)
 * and one state batch guarded by member migration 0004's trigger (test/integration/oauth-start.test.ts).
 */
export const START_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  "/v1/enroll/start": ["POST", startEnroll],
  "/v1/login/start": ["POST", startLogin],
};

/** hub-h-browser-begin: the browser entry to the starts, a 302 to Discord (src/routes/begin.ts); same functions, no new write. An error answers the callback's fixed-message page for Accept text/html, else JSON. */
export const BEGIN_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  "/v1/enroll/begin": ["GET", beginEnroll],
  "/v1/login/begin": ["GET", beginLogin],
  /** hub-v-bnet-start-begin: a start's ticket -> 302 to Battle.net with the __Host-kg_bnet cookie; writes only the oauth reservation. */
  [BNET_BEGIN_PATH]: ["GET", beginBnetVerify],
};

/**
 * The OAuth callback (H-04d): one state take (the W1 exception before the Discord call) and one write batch guarded
 * by member migration 0005's triggers (test/integration/oauth-callback.test.ts). Every response on this path, success
 * or error (405, 503 and 500 included), clears the state cookie.
 */
export const CALLBACK_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  [CALLBACK_PATH]: ["GET", oauthCallback],
  /** hub-v-bnet-callback: the Battle.net verify callback (one tombstone take, one commit batch guarded by member migration 0014). */
  [BNET_CALLBACK_PATH]: ["GET", callbackBnetVerify],
};

/**
 * Device pairing (H-04e): signed by the NEW device's key, so it cannot use signedBatch (there is no device row to
 * guard on yet). One attempt reservation (the W1 exception) and one batch guarded by member migration 0006's trigger
 * (test/integration/pair.test.ts).
 */
export const PAIR_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  "/v1/devices/pair": ["POST", pairDevice],
};

/**
 * Signed reads (H-04e): the calling device's own status. Verified like a signed write (KG-SIG-V1) but writes nothing
 * (no replay row, no reservation): src/routes/devices-me.ts, test/integration/enroll-e2e.test.ts. H-06a adds the
 * member's own-data export (src/routes/me.ts, test/integration/me.test.ts); H-06b the guild addon matrix
 * (src/routes/read.ts, test/integration/guild-addons.test.ts).
 */
export const SIGNED_READ_ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = {
  "/v1/devices/me": ["GET", deviceMe],
  /** H-06a: my-sharing, the signer's own live, covered sections and unrevoked consent grants. */
  "/v1/me": ["GET", readMe],
  /** H-06b: the guild addon matrix, the live, covered sections of the guild's active sharers that the viewer may see. */
  "/v1/guild/addons": ["GET", readGuildAddons],
  /** hub-v-claim-routes: the member's own character claims as the guildhub-verify characters document. */
  "/v1/me/characters": ["GET", readCharacters],
  /** hub-v-officer-queue: the guild's unresolved claims by key, for an active officer or owner (guildhub-verify queue). */
  "/v1/admin/characters": ["GET", readCharacterQueue],
};

const ROUTES: Readonly<Record<string, readonly [string, HubRoute]>> = { ...SIGNED_ROUTES, ...START_ROUTES, ...BEGIN_ROUTES, ...CALLBACK_ROUTES, ...PAIR_ROUTES, ...SIGNED_READ_ROUTES };

async function runHubRoute(request: Request, route: HubRoute, deps: Deps, fail: (e: unknown) => Response = failClosed): Promise<Response> {
  try {
    if (!deps.hub) throw new ConfigError("no hub dependencies");
    return await route(request, await deps.hub());
  } catch (e) {
    return fail(e);
  }
}

/** The callback's browser mode: the same status, code and headers as failClosed, as a fixed-message page. */
const errorPage = (e: unknown): Response => {
  const f = failure(e);
  return callbackErrorPage(f.status, f.code, f.headers);
};

/** The Battle.net begin's browser mode: the Battle.net page, with failClosed's headers (Retry-After) copied onto it. */
const bnetPage = (e: unknown): Response => {
  const f = failure(e);
  const res = bnetErrorPage(f.status, f.code);
  for (const [k, v] of Object.entries(f.headers)) res.headers.set(k, v);
  return res;
};

export async function handle(request: Request, deps: Deps = {}): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (pathname === "/health") {
    if (request.method !== "GET") return error(405, "method not allowed", { Allow: "GET" });
    return json({ ok: true, service: "kitguide-hub" });
  }
  if (pathname === "/discord/interactions") {
    if (request.method !== "POST") return error(405, "method not allowed", { Allow: "POST" });
    // H-12: fail closed before the body is read or any D1 is touched when no public key is configured.
    const verifier = deps.verifier ?? deps.interactionVerifier?.() ?? null;
    if (!verifier) return error(503, "hub_not_configured");
    return handleInteraction(request, verifier, deps.hub);
  }
  // H-09: the static pages read nothing and sit outside /v1.
  const page = serveStatic(request, pathname);
  if (page) return page;
  const route = Object.hasOwn(ROUTES, pathname) ? ROUTES[pathname] : undefined;
  if (route) {
    const [method, handler] = route;
    const isCallback = Object.hasOwn(CALLBACK_ROUTES, pathname);
    const htmlFail = pathname === BNET_BEGIN_PATH || pathname === BNET_CALLBACK_PATH ? bnetPage : errorPage;
    const fail = (isCallback || Object.hasOwn(BEGIN_ROUTES, pathname)) && request.method === "GET" && prefersHtml(request) ? htmlFail : failClosed;
    const res = request.method !== method ? error(405, "method not allowed", { Allow: method }) : await runHubRoute(request, handler, deps, fail);
    if (isCallback) res.headers.set("Set-Cookie", pathname === BNET_CALLBACK_PATH ? CLEAR_BNET_STATE_COOKIE : CLEAR_STATE_COOKIE);
    return res;
  }
  return error(404, "not found");
}

/** Makes the Discord IdP from validated Discord secrets: HttpDiscordIdP in the Worker, a fake in tests. */
export type IdpFactory = (cfg: DiscordConfig) => DiscordIdP;

/** hub-v-bnet-adapter: makes the Battle.net IdP from validated BNET_* secrets (HttpBnetIdP in the Worker; no route calls it yet). */
export type BnetFactory = (cfg: BnetConfig) => BnetIdP;

/**
 * Build the hub dependencies, failing closed: a missing `members` binding or a missing, malformed or reused
 * key throws ConfigError before any read or write (failClosed in src/http.ts maps it to 503). The Discord secrets
 * are validated when a route first asks for the IdP, so the signed routes do not need them. `limits` is the
 * limiter's (H-04e1): LIMITS unless a test passes smaller ones; the Worker passes LIMITS (workerHubDeps). The
 * `forget_log` binding (H-07a) is passed through when present and is not required here: POST /v1/consent/revoke
 * (and, H-07b, POST /v1/me/forget and POST /v1/admin/members/remove) answers 503 hub_not_configured without it, before
 * any read or write.
 * H-08b: `uploadFreeze` is the raw HUB_UPLOAD_FREEZE value, passed through as the env holds it (undefined when unset)
 * and never defaulted: POST /v1/upload treats anything but the exact "off" as frozen. It never throws here, so a
 * missing or invalid value freezes uploads and leaves every other route up.
 * hub-v-bnet-adapter: `bnet` is built on first use from the BNET_* secrets (ConfigError when missing or malformed).
 */
export async function hubDeps(env: WorkerEnv | undefined, clock: Clock, makeIdp: IdpFactory, limits: Limits = LIMITS, makeBnet: BnetFactory = httpBnet): Promise<HubDeps> {
  if (!env?.members) throw new ConfigError("members binding");
  const keys = await importHubKeys(env);
  const base = { tenant: new Tenant(env.members, clock), clock, keys, idp: () => makeIdp(discordConfig(env)), bnet: () => makeBnet(bnetConfig(env)), limits, uploadFreeze: env.HUB_UPLOAD_FREEZE };
  // H-07a: forget_log is passed through when bound; only a route that appends to it requires it (ConfigError there).
  const withLog: HubDeps = env.forget_log ? { ...base, forgetLog: env.forget_log } : base;
  // H-12: the /kit binding only when both secrets are well-formed; never a throw (/kit answers not-available).
  const kitBinding = parseKitBinding(env.KIT_HUB_GUILD_ID, env.KIT_DISCORD_GUILD_ID);
  return kitBinding ? { ...withLog, kitBinding } : withLog;
}

/** The Worker's IdP: the only construction of HttpDiscordIdP, on the one outbound fetch (src/runtime.ts). */
const httpIdp: IdpFactory = (cfg) => new HttpDiscordIdP(cfg, outboundFetch);
/** The Worker's Battle.net IdP: the only construction of HttpBnetIdP in src/, on the one outbound fetch. */
const httpBnet: BnetFactory = (cfg) => new HttpBnetIdP(cfg, outboundFetch);

/**
 * The Worker's hub dependencies, on the one real clock and the one outbound fetch (src/runtime.ts), and always the
 * production limiter limits (LIMITS; H-04e1: the test-only limits seam is hubDeps' last argument, never set here).
 */
export const workerHubDeps = (env: WorkerEnv | undefined): Promise<HubDeps> => hubDeps(env, systemClock, httpIdp, LIMITS);

/**
 * H-07c: one scheduled tick on `env`, at the injected clock's reading (the Worker passes its one real clock; tests a
 * fixed one). Fails closed: no members or forget_log binding, or a missing or malformed key, throws ConfigError before
 * any read or write. A replay whose verifier finds anything throws after the tick (the invocation fails; the error
 * carries a count only).
 */
export async function runScheduled(env: Env | undefined, clock: Clock): Promise<TickResult> {
  if (!env?.members) throw new ConfigError("members binding");
  if (!env.forget_log) throw new ConfigError("forget_log binding");
  const keys = await importHubKeys(env);
  const result = await scheduledTick({ tenant: new Tenant(env.members, clock), forgetLog: env.forget_log, keys, members: env.members }, clock.now());
  if (result.replay.findings.length) throw new Error(`scheduled: the forget verifier reported ${String(result.replay.findings.length)} finding(s) after replay`);
  return result;
}

export default {
  /** The runtime env also holds the plain vars (WorkerEnv; H-08b HUB_UPLOAD_FREEZE), which workerHubDeps reads. */
  fetch: (request: Request, env?: Env): Promise<Response> =>
    handle(request, { hub: () => workerHubDeps(env), interactionVerifier: () => discordVerifier(env?.DISCORD_PUBLIC_KEY, systemClock) }),
  /** H-07c: the cron (wrangler.jsonc triggers.crons). The controller's cron and time are not read: the clock is. */
  scheduled: async (_controller: unknown, env?: Env): Promise<void> => {
    await runScheduled(env, systemClock);
  },
};
