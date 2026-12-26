// H-04b test harness: a local hub (two in-memory D1s, a settable clock, throwaway keys made at run time) and
// Ed25519 test devices that sign requests per docs/device-auth.md. Nothing here is a real Discord id, key or
// secret: every key is random and made while the test runs. Members and devices are seeded directly, because
// the pairing route arrives in H-04e (the v0 bootstrap of the first owner is the owner's). H-04d adds startFlow and
// callbackRequest for the OAuth callback.
// H-04c: the hub's Discord IdP is a fake (test/fake-discord.ts) with random Discord secrets, and the global fetch
// rejects and must stay uncalled: dispose() fails the file if anything called it.
import { randomBytes } from "node:crypto";
import { expect, vi, type MockInstance } from "vitest";
import { canonicalString, deviceIdFor, HEADERS } from "../src/auth/device-key.ts";
import { LIMITS, type Limits } from "../src/auth/rate-limit.ts";
import { toBase64Url, toHex } from "../src/crypto/encoding.ts";
import type { D1Database } from "../src/db/d1.ts";
import { Tenant } from "../src/db/tenant.ts";
import { handle, hubDeps, type HubDeps } from "../src/index.ts";
import { localD1s, newId, type LocalD1s } from "./helpers-d1.ts";
import { gatedD1 } from "./helpers-d1-gate.ts";
import { fakeDiscordSecrets, FakeDiscordIdP } from "./fake-discord.ts";

export const T0 = 1_800_000_000_000;
export const HOST = "https://hub.invalid";
export const MIN = 60_000;

export const b64Key = (): string => randomBytes(32).toString("base64");

type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

/** An Ed25519 device with a throwaway key pair. Like the App, it never reuses a timestamp (contract (b)). */
export class TestDevice {
  readonly publicKey: Uint8Array;
  readonly deviceId: string;
  readonly #priv: CryptoKey;
  /** The last Kitguide-Timestamp this device sent. */
  lastSent = 0;

  private constructor(priv: CryptoKey, pub: Uint8Array, deviceId: string) {
    this.#priv = priv;
    this.publicKey = pub;
    this.deviceId = deviceId;
  }

  static async create(): Promise<TestDevice> {
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as { privateKey: CryptoKey; publicKey: CryptoKey };
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    return new TestDevice(kp.privateKey, pub, await deviceIdFor(pub));
  }

  async sign(message: string): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this.#priv, new TextEncoder().encode(message)));
  }

  /** The App's rule: max(now, last sent + 1), remembered. */
  nextTimestamp(now: number): number {
    this.lastSent = Math.max(now, this.lastSent + 1);
    return this.lastSent;
  }
}

export interface SignOpts {
  /** Use this timestamp (and do not advance the device's counter). */
  readonly timestamp?: number;
  /** Sign this path but send to `sendPath` (wrong-path tests). */
  readonly sendPath?: string;
  /** Send this body instead of the signed one (tamper tests). */
  readonly sendBody?: string;
  /** Sign with this device but name another in the headers (wrong-key tests). */
  readonly headerDeviceId?: string;
  readonly headerGuildId?: string;
  /** H-05b2: sign and send these exact bytes (or text) instead of JSON.stringify(body) (fixture files, padding). */
  readonly rawBody?: string | Uint8Array;
}

export interface Hub {
  readonly d1: LocalD1s;
  /** A tenant on the local members D1 and the hub clock (for seeding). */
  readonly tenant: Tenant;
  readonly secrets: { readonly HUB_DATA_KEY: string; readonly HUB_LOOKUP_KEY: string; readonly DISCORD_CLIENT_ID: string; readonly DISCORD_CLIENT_SECRET: string; readonly DISCORD_REDIRECT_URI: string };
  readonly fetchSpy: MockInstance;
  /** The fake Discord IdP every route of this hub gets. */
  readonly idp: FakeDiscordIdP;
  /** The hub clock (epoch ms); tests move it. */
  now: number;
  /** The limiter limits every route of this hub gets: LIMITS unless openHub was given others (H-04e1). */
  readonly limits: Limits;
  /**
   * H-08b: the HUB_UPLOAD_FREEZE env var every route of this hub sees, read again on every deps() call so a test can
   * flip it between requests. TEST-ONLY default: "off" (uploads allowed), so the pre-H-08b upload tests stay green.
   * The Worker has no default: a missing or invalid value fails closed (src/killswitch/freeze.ts). undefined omits
   * the key from the env entirely (the var not set).
   */
  uploadFreeze: string | undefined;
  /**
   * H-12: the /kit binding secrets every deps() call passes (KIT_HUB_GUILD_ID, KIT_DISCORD_GUILD_ID), read again on
   * every call so a test can set, clear or break them between requests. Default: none (the binding is unset).
   */
  kitEnv: { KIT_HUB_GUILD_ID?: string; KIT_DISCORD_GUILD_ID?: string };
  /** The route dependencies, on `db` (default: the local members D1) and `forgetLog` (default: the local forget_log D1; H-07a). */
  deps(db?: D1Database, forgetLog?: D1Database): Promise<HubDeps>;
  call(req: Request, db?: D1Database, forgetLog?: D1Database): Promise<Response>;
  /** A signed request (not sent). */
  sign(device: TestDevice, guildId: string, method: string, path: string, body?: unknown, opts?: SignOpts): Promise<Request>;
  signed(device: TestDevice, guildId: string, method: string, path: string, body?: unknown, opts?: SignOpts): Promise<Response>;
  raw(sql: string, ...binds: (string | number | null | Uint8Array)[]): Promise<unknown>;
  count(sql: string, ...binds: (string | number)[]): Promise<number>;
  dispose(): Promise<void>;
}

export interface HubOpts {
  /**
   * The limiter limits (H-04e1, the test-only seam): scaled-down limits (test/helpers-limits.ts) let a flood test
   * reach a cap in tens of requests. Default: the production LIMITS. The Worker never takes this path.
   */
  readonly limits?: Limits;
}

/** A hub on fresh local D1s. The global fetch rejects and must stay uncalled in every test (checked in dispose). */
export async function openHub(opts: HubOpts = {}): Promise<Hub> {
  const limits = opts.limits ?? LIMITS;
  const local = await localD1s();
  const d1: LocalD1s = { members: gatedD1(local.members), forgetLog: gatedD1(local.forgetLog), dispose: () => local.dispose() };
  const secrets = { HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key(), ...fakeDiscordSecrets(HOST) };
  const idp = new FakeDiscordIdP();
  // Counted here, not by fetchSpy.mock.calls: vitest 5 defaults to clearMocks, which empties a spy's call log
  // before every test, so a call in any test but a file's last would go unseen at dispose (found in H-04c).
  let fetchCalls = 0;
  const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => {
    fetchCalls++;
    return Promise.reject(new Error("test: no network"));
  });
  const clock = { now: () => hub.now };
  const hub: Hub = {
    d1,
    secrets,
    fetchSpy,
    idp,
    now: T0,
    limits,
    uploadFreeze: "off",
    kitEnv: {},
    tenant: new Tenant(d1.members, clock),
    deps: (db, forgetLog) => hubDeps({ members: db ?? d1.members, forget_log: forgetLog ?? d1.forgetLog, ...secrets, ...hub.kitEnv, ...(hub.uploadFreeze === undefined ? {} : { HUB_UPLOAD_FREEZE: hub.uploadFreeze }) }, clock, idp.factory, limits),
    call: (req, db, forgetLog) => handle(req, { hub: () => hub.deps(db, forgetLog) }),
    async sign(device, guildId, method, path, body, opts = {}) {
      const text = opts.rawBody ?? (body === undefined ? "" : JSON.stringify(body));
      const ts = String(opts.timestamp ?? device.nextTimestamp(hub.now));
      const bodyHash = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", typeof text === "string" ? new TextEncoder().encode(text) : text)));
      const msg = canonicalString({ method, path, timestamp: ts, guildId, deviceId: device.deviceId, bodySha256Hex: bodyHash });
      const headers: Record<string, string> = {
        [HEADERS.guild]: opts.headerGuildId ?? guildId,
        [HEADERS.device]: opts.headerDeviceId ?? device.deviceId,
        [HEADERS.timestamp]: ts,
        [HEADERS.signature]: toBase64Url(await device.sign(msg)),
        "Content-Type": "application/json",
      };
      return new Request(`${HOST}${opts.sendPath ?? path}`, { method, headers, ...(method === "GET" ? {} : { body: opts.sendBody ?? text }) });
    },
    async signed(device, guildId, method, path, body, opts) {
      return hub.call(await hub.sign(device, guildId, method, path, body, opts));
    },
    raw: (sql, ...binds) => d1.members.prepare(sql).bind(...binds).run(),
    async count(sql, ...binds) {
      const r = await d1.members.prepare(sql).bind(...binds).all<{ n: number }>();
      return r.results[0]?.n ?? -1;
    },
    async dispose() {
      const calls = fetchCalls;
      fetchSpy.mockRestore();
      await d1.dispose();
      expect(calls, "the global fetch must never be called").toBe(0);
    },
  };
  return hub;
}

/** H-08b: HUB_UPLOAD_FREEZE values that must fail closed (frozen): missing, empty, whitespace, casing, spelling, booleans, numbers, look-alikes. */
export const FAIL_CLOSED_STRINGS: readonly string[] = [
  "", " ", "\t", "\n", "\r\n",
  " off", "off ", "\toff", "off\n", "off\r\n", "﻿off", "off​", " off",
  "OFF", "Off", "oFF", "ofF", "ON", "On", "oN",
  "true", "false", "TRUE", "FALSE", "1", "0", "yes", "no", "y", "n", "enabled", "disabled", "frozen", "open",
  "of", "offf", "o f f", "'off'", "\"off\"", "off;", "off,on", "off=1", "null", "undefined",
  "ｏｆｆ", "оff", // full-width; Cyrillic о
  "x".repeat(1_000_000),
];

export type Role = "member" | "officer" | "owner";
export type Status = "pending" | "active" | "suspended";

export interface TestMember {
  readonly memberId: string;
  readonly device: TestDevice;
}

/** A member of `guildId` with one paired device (seeded directly). */
export async function addMember(hub: Hub, guildId: string, role: Role = "member", status: Status = "active"): Promise<TestMember> {
  const memberId = newId();
  const device = await TestDevice.create();
  const ctx = { guildId, memberId };
  await hub.tenant.query(ctx, "memberInsert", { role, status, created_at: T0, updated_at: T0 });
  await hub.tenant.query(ctx, "deviceInsert", { device_id: device.deviceId, key_alg: "ed25519", public_key: device.publicKey, created_at: T0 });
  return { memberId, device };
}

export interface Seeded {
  readonly guildId: string;
  readonly owner: TestMember;
}

/** An active guild with an active owner holding one device. */
export async function seedGuild(hub: Hub, status: "active" | "frozen" | "closed" = "active"): Promise<Seeded> {
  const guildId = newId();
  await hub.tenant.query({ guildId }, "guildInsert", { status, created_at: T0 });
  return { guildId, owner: await addMember(hub, guildId, "owner") };
}

/** A pending member with no device (what H-04d's callback will create). */
export async function addPending(hub: Hub, guildId: string): Promise<string> {
  const memberId = newId();
  await hub.tenant.query({ guildId, memberId }, "memberInsert", { role: "member", status: "pending", created_at: T0, updated_at: T0 });
  return memberId;
}

/** Statements a D1 ran, in order: each with its SQL and, after it ran, its D1 meta. */
export interface Recorded {
  readonly sql: string;
  readonly batch: number | null;
  meta?: { rows_read: number; rows_written: number; changes: number };
}

/**
 * A D1 that records every statement (and which batch it ran in), and can run `before(stmts)` just before
 * each batch: the seam for "something changed between the pre-read and the write".
 */
export function recordingD1(real: D1Database, before?: (sqls: readonly string[]) => Promise<unknown> | undefined): { db: D1Database; log: Recorded[] } {
  const log: Recorded[] = [];
  const sqlOf = new WeakMap<object, string>();
  const inner = new WeakMap<object, ReturnType<D1Database["prepare"]>>();
  let batches = 0;
  const wrap = (stmt: ReturnType<D1Database["prepare"]>, sql: string): ReturnType<D1Database["prepare"]> => {
    const w: ReturnType<D1Database["prepare"]> = {
      bind: (...v) => wrap(stmt.bind(...v), sql),
      run: async () => {
        const entry: Recorded = { sql, batch: null };
        log.push(entry);
        const r = await stmt.run();
        entry.meta = { rows_read: r.meta.rows_read ?? 0, rows_written: r.meta.rows_written ?? 0, changes: r.meta.changes ?? 0 };
        return r as never;
      },
      all: async () => {
        const entry: Recorded = { sql, batch: null };
        log.push(entry);
        const r = await stmt.all();
        entry.meta = { rows_read: r.meta.rows_read ?? 0, rows_written: r.meta.rows_written ?? 0, changes: r.meta.changes ?? 0 };
        return r as never;
      },
    };
    sqlOf.set(w, sql);
    inner.set(w, stmt);
    return w;
  };
  const db: D1Database = {
    prepare: (sql) => wrap(real.prepare(sql), sql),
    batch: async (stmts) => {
      const sqls = stmts.map((s) => sqlOf.get(s) ?? "?");
      if (before) await before(sqls);
      const n = batches++;
      const entries: Recorded[] = sqls.map((sql) => ({ sql, batch: n }));
      log.push(...entries);
      const rs = await real.batch(stmts.map((s) => inner.get(s) ?? s));
      rs.forEach((r, i) => {
        const e = entries[i];
        if (e) e.meta = { rows_read: r.meta.rows_read ?? 0, rows_written: r.meta.rows_written ?? 0, changes: r.meta.changes ?? 0 };
      });
      return rs as never;
    },
  };
  return { db, log };
}

/** Pure: which of `needles` occur in any of `texts`. */
export function findLeaks(texts: readonly string[], needles: readonly string[]): string[] {
  return needles.filter((n) => n.length >= 6 && texts.some((t) => t.includes(n)));
}

/** A POST with a JSON body from a client address (unsigned: the OAuth start routes). */
export function post(path: string, body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(`${HOST}${path}`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
}

/** A fresh member invite code for `g`, made by its owner through the officer route. */
export async function createInvite(hub: Hub, g: Seeded, role: "member" | "officer" = "member"): Promise<{ code: string; inviteId: string }> {
  const res = await hub.signed(g.owner.device, g.guildId, "POST", "/v1/admin/invites", role === "member" ? {} : { role });
  expect(res.status).toBe(201);
  const j = (await res.json()) as { invite_code: string; invite_id: string };
  return { code: j.invite_code, inviteId: j.invite_id };
}

// ---- H-04d: the OAuth callback ----

/** What a start hands the browser: the state (inside the authorize URL) and the browser-binding cookie. */
export interface StartedFlow {
  readonly state: string;
  readonly cookie: string;
}

let startIp = 0;
/** Run an enroll (with `inviteCode`) or login start for `guildId` from a fresh client address; it must succeed. */
export async function startFlow(hub: Hub, guildId: string, opts: { readonly inviteCode?: string; readonly linkedRoles?: boolean } = {}): Promise<StartedFlow> {
  const body: Record<string, unknown> = { guild_id: guildId };
  if (opts.inviteCode !== undefined) body["invite_code"] = opts.inviteCode;
  if (opts.linkedRoles !== undefined) body["linked_roles"] = opts.linkedRoles;
  const res = await hub.call(post(opts.inviteCode === undefined ? "/v1/login/start" : "/v1/enroll/start", body, { "CF-Connecting-IP": `192.0.2.${(++startIp % 250) + 1}` }));
  expect(res.status).toBe(200);
  const url = new URL(((await res.json()) as { authorize_url: string }).authorize_url);
  const cookie = /^__Host-kg_oauth=([^;]+);/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
  return { state: url.searchParams.get("state") ?? "", cookie };
}

/** The browser's GET of the callback: query params as given, and the state cookie when `cookie` is set. */
export function callbackRequest(params: Record<string, string>, cookie?: string, extraQuery = ""): Request {
  const q = new URLSearchParams(params).toString();
  const headers: Record<string, string> = cookie === undefined ? {} : { Cookie: `__Host-kg_oauth=${cookie}` };
  return new Request(`${HOST}/v1/oauth/callback?${q}${extraQuery}`, { method: "GET", headers });
}
