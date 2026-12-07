// H-12 test harness for the Discord interactions endpoint. Everything here is synthetic and made while the test runs:
// a throwaway Ed25519 "application" key pair (never a real Discord application or public key), snowflake-shaped ids
// from fakeSnowflake, and interaction bodies shaped like Discord's. Requests are signed the way Discord signs them:
// Ed25519 over the UTF-8 bytes of `timestamp + raw body`, the timestamp in unix seconds, both as hex/decimal headers.
// No test reaches Discord: the hub's global fetch rejects and openHub's dispose() fails a file that called it.
import { importHubKeys, lookupHash } from "../src/crypto/at-rest.ts";
import { randomBytes, toHex, utf8Bytes } from "../src/crypto/encoding.ts";
import { handle } from "../src/index.ts";
import type { HubDeps } from "../src/routes/deps.ts";
import type { Clock } from "../src/time.ts";
import { discordVerifier } from "../discord/verify.ts";
import { fakeSnowflake } from "./fake-discord.ts";
import { HOST, type Hub } from "./helpers-hub.ts";

export const INTERACTIONS = `${HOST}/discord/interactions`;

type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

/** A synthetic Discord application: a throwaway Ed25519 key pair; `publicKeyHex` is what DISCORD_PUBLIC_KEY would hold. */
export class TestApp {
  readonly publicKeyHex: string;
  readonly #priv: CryptoKey;

  private constructor(priv: CryptoKey, publicKeyHex: string) {
    this.#priv = priv;
    this.publicKeyHex = publicKeyHex;
  }

  static async create(): Promise<TestApp> {
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as { privateKey: CryptoKey; publicKey: CryptoKey };
    return new TestApp(kp.privateKey, toHex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))));
  }

  /** Discord's signature: hex of Ed25519 over utf8(timestamp + body). */
  async sign(timestamp: string, body: string | Uint8Array): Promise<string> {
    const bodyBytes = typeof body === "string" ? utf8Bytes(body) : body;
    const msg = new Uint8Array([...utf8Bytes(timestamp), ...bodyBytes]);
    return toHex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this.#priv, msg)));
  }
}

/** Epoch ms -> Discord's X-Signature-Timestamp (unix seconds, decimal). */
export const unixSeconds = (ms: number): string => String(Math.floor(ms / 1000));

export interface SignedOpts {
  /** Sign with this timestamp (default: the clock's now in seconds). */
  readonly timestamp?: string;
  /** Send this timestamp header instead of the signed one. */
  readonly sendTimestamp?: string;
  /** Send this signature header instead of the real one. */
  readonly signature?: string;
  /** Send these body bytes instead of the signed ones (tamper tests). */
  readonly sendBody?: string | Uint8Array;
  /** Leave these headers out. */
  readonly omit?: readonly ("X-Signature-Ed25519" | "X-Signature-Timestamp")[];
}

/** A POST to the interactions route, signed by `app` at `nowMs` (not sent). */
export async function signedInteraction(app: TestApp, body: string | Uint8Array, nowMs: number, opts: SignedOpts = {}): Promise<Request> {
  const ts = opts.timestamp ?? unixSeconds(nowMs);
  const headers = new Headers({
    "Content-Type": "application/json",
    "X-Signature-Ed25519": opts.signature ?? (await app.sign(ts, body)),
    "X-Signature-Timestamp": opts.sendTimestamp ?? ts,
  });
  for (const h of opts.omit ?? []) headers.delete(h);
  return new Request(INTERACTIONS, { method: "POST", headers, body: opts.sendBody ?? body });
}

/** A Discord user id and the guild it calls from (both fakeSnowflake, made at run time). */
export interface Caller {
  readonly userId: string;
}

export interface KitOpts {
  /** The Discord guild the command runs in; null: a DM (no guild_id, the user at top level). */
  readonly guildId: string | null;
  /** The command name (default "kit"). */
  readonly name?: string;
  /** The interaction type (default 2, APPLICATION_COMMAND). */
  readonly type?: number;
}

/**
 * An APPLICATION_COMMAND interaction as Discord sends it for a chat-input command: interaction, application and
 * command ids, a per-interaction token, and in a guild `guild_id` plus `member.user`; in a DM, `user` only. Every
 * id and the token are random, made here.
 */
export function kitInteraction(caller: Caller, opts: KitOpts): Record<string, unknown> {
  const base: Record<string, unknown> = {
    id: fakeSnowflake(),
    application_id: fakeSnowflake(),
    type: opts.type ?? 2,
    token: toHex(randomBytes(24)),
    version: 1,
    data: { id: fakeSnowflake(), name: opts.name ?? "kit", type: 1 },
  };
  if (opts.guildId === null) return { ...base, context: 1, user: { id: caller.userId, username: "synthetic-user" } };
  return { ...base, context: 0, guild_id: opts.guildId, channel_id: fakeSnowflake(), member: { user: { id: caller.userId, username: "synthetic-user" }, roles: [], permissions: "0" } };
}

/**
 * Store `discordUserId`'s login hash on `memberId` (what the H-04d callback stores: HMAC-SHA-256 under the hub's lookup
 * key in the "discord-login" domain), the only link /kit resolves a caller through. Returns the hash.
 */
export async function linkLogin(hub: Hub, guildId: string, memberId: string, discordUserId: string): Promise<Uint8Array> {
  const login = await lookupHash(await importHubKeys(hub.secrets), "discord-login", discordUserId);
  await hub.raw("UPDATE member SET discord_login_hmac = ? WHERE guild_id = ? AND member_id = ?", login, guildId, memberId);
  return login;
}

export interface KitHarness {
  readonly app: TestApp;
  /** How many times the hub dependencies were built through this harness. */
  readonly depsBuilt: () => number;
  /** Bind the deployment: KIT_HUB_GUILD_ID and KIT_DISCORD_GUILD_ID (pass undefined to unset either). */
  bind(hubGuildId: string | undefined, discordGuildId: string | undefined): void;
  /** Sign and send `body` through the router at the hub clock (deps from `hub.deps`, optionally on another D1). */
  send(body: string | Uint8Array, opts?: SignedOpts, deps?: () => Promise<HubDeps>): Promise<Response>;
  /** Send a /kit interaction for `caller` from `guildId` (null: a DM). */
  kit(caller: Caller, guildId: string | null, deps?: () => Promise<HubDeps>): Promise<Response>;
}

/** A synthetic app on `hub`: the real verifier on the hub clock, and the router's /discord/interactions path. */
export async function kitHarness(hub: Hub): Promise<KitHarness> {
  const app = await TestApp.create();
  const clock: Clock = { now: () => hub.now };
  const verifier = discordVerifier(app.publicKeyHex, clock);
  if (!verifier) throw new Error("test: the throwaway public key did not parse");
  let built = 0;
  const counted = (deps: () => Promise<HubDeps>) => () => {
    built++;
    return deps();
  };
  const harness: KitHarness = {
    app,
    depsBuilt: () => built,
    bind(hubGuildId, discordGuildId) {
      hub.kitEnv = { ...(hubGuildId === undefined ? {} : { KIT_HUB_GUILD_ID: hubGuildId }), ...(discordGuildId === undefined ? {} : { KIT_DISCORD_GUILD_ID: discordGuildId }) };
    },
    async send(body, opts, deps) {
      const req = await signedInteraction(app, body, hub.now, opts);
      return handle(req, { verifier, hub: counted(deps ?? (() => hub.deps())) });
    },
    kit: (caller, guildId, deps) => harness.send(JSON.stringify(kitInteraction(caller, { guildId })), {}, deps),
  };
  return harness;
}

/** A response as bytes that matter: status, the headers, and the body text (consumes the body). */
export async function snapshot(res: Response): Promise<{ status: number; headers: [string, string][]; body: string }> {
  return { status: res.status, headers: [...res.headers.entries()].sort(([a], [b]) => (a < b ? -1 : 1)), body: await res.text() };
}
