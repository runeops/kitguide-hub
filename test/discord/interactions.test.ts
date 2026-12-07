// The Discord HTTP interactions endpoint (D-025; H-12 replaces the H-01 stub's fail-closed placeholder with real
// Ed25519 verification and one command, /kit). Contract: docs/discord-kit.md. Order: method, public key configured
// (503), signature headers (401), 16 KiB body cap (413), signature and timestamp (401), JSON (400), dispatch: PING,
// /kit, else 501. The hub dependencies are built only for a verified /kit. Everything is synthetic and made at run
// time: a throwaway key pair, fakeSnowflake ids. The global fetch is stubbed and must stay uncalled; nothing logs.
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { handleInteraction, INTERACTION_BODY_LIMIT, readCappedBody } from "../../discord/index.ts";
import { discordVerifier, rejectAll, type SignatureVerifier } from "../../discord/verify.ts";
import worker, { handle, type Deps } from "../../src/index.ts";
import type { HubDeps } from "../../src/routes/deps.ts";
import { fixedClock } from "../../src/time.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { INTERACTIONS, kitInteraction, signedInteraction, TestApp, unixSeconds } from "../helpers-discord.ts";

const NOW = 1_800_000_000_000;
const clock = fixedClock(NOW);
const UNAUTHORIZED = '{"ok":false,"error":"unauthorized"}';
const NOT_IMPLEMENTED = '{"ok":false,"error":"not implemented (H-12)"}';

let app: TestApp;
let verifier: SignatureVerifier;
let hubSpy: ReturnType<typeof vi.fn<() => Promise<HubDeps>>>;
const fetchMock = vi.fn();
let logSpies: MockInstance[];

beforeEach(async () => {
  app = await TestApp.create();
  const v = discordVerifier(app.publicKeyHex, clock);
  if (!v) throw new Error("test: no verifier");
  verifier = v;
  hubSpy = vi.fn(() => Promise.reject(new Error("test: the hub must not be built here")));
  vi.stubGlobal("fetch", fetchMock);
  logSpies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((m) => vi.spyOn(console, m));
});

afterEach(() => {
  // No outbound network and no console output, in any test of this file.
  expect(fetchMock).not.toHaveBeenCalled();
  for (const s of logSpies) expect(s).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const deps = (): Deps => ({ verifier, hub: hubSpy });
const send = async (body: string | Uint8Array, opts: Parameters<typeof signedInteraction>[3] = {}) => handle(await signedInteraction(app, body, NOW, opts), deps());

describe("PING", () => {
  it("a valid signed PING answers {\"type\":1}; the hub dependencies are never built", async () => {
    const res = await send('{"type":1}');
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('{"type":1}');
    expect(res.headers.get("Content-Type")).toBe("application/json");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("a PING with extra Discord fields still answers {\"type\":1}", async () => {
    const res = await send(JSON.stringify({ type: 1, id: fakeSnowflake(), application_id: fakeSnowflake(), version: 1 }));
    expect(await res.text()).toBe('{"type":1}');
    expect(hubSpy).not.toHaveBeenCalled();
  });
});

describe("signature first: 401 with the same body, before parsing, never reaching a handler", () => {
  const kit = () => JSON.stringify(kitInteraction({ userId: fakeSnowflake() }, { guildId: fakeSnowflake() }));
  const cases: [string, () => Promise<Response>][] = [
    ["no signature headers", () => send('{"type":1}', { omit: ["X-Signature-Ed25519", "X-Signature-Timestamp"] })],
    ["no signature header", () => send('{"type":1}', { omit: ["X-Signature-Ed25519"] })],
    ["no timestamp header", () => send('{"type":1}', { omit: ["X-Signature-Timestamp"] })],
    ["an empty signature", () => send('{"type":1}', { signature: "" })],
    ["a wrong key", async () => handle(await signedInteraction(await TestApp.create(), '{"type":1}', NOW), deps())],
    ["a flipped body byte", () => send('{"type":1}', { sendBody: '{"type":2}' })],
    ["a flipped body byte on /kit", async () => send(kit(), { sendBody: kit() })],
    ["a changed timestamp", () => send('{"type":1}', { sendTimestamp: String(Number(unixSeconds(NOW)) + 1) })],
    ["a non-hex signature", () => send('{"type":1}', { signature: "x".repeat(128) })],
    ["a short signature", () => send('{"type":1}', { signature: "a".repeat(126) })],
    ["a long signature", () => send('{"type":1}', { signature: "a".repeat(130) })],
    ["a timestamp 301 s old", () => send('{"type":1}', { timestamp: unixSeconds(NOW - 301_000) })],
    ["a timestamp 301 s ahead", () => send('{"type":1}', { timestamp: unixSeconds(NOW + 301_000) })],
    ["a millisecond timestamp", () => send('{"type":1}', { timestamp: String(NOW) })],
    ["a signed garbage body", () => send("not json", { signature: "0".repeat(128) })],
  ];
  it.each(cases)("%s", async (_n, run) => {
    const res = await run();
    expect(res.status).toBe(401);
    expect(await res.text()).toBe(UNAUTHORIZED);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("an invalid UTF-8 body is 401 even when its bytes are signed (it cannot be verified as text)", async () => {
    const bytes = new Uint8Array([0x7b, 0xff, 0x7d]);
    const res = await send(bytes);
    expect(res.status).toBe(401);
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("a byte-order mark is kept, so its signature still covers it (then 400: not JSON)", async () => {
    const res = await send(new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode('{"type":1}')]));
    expect(res.status).toBe(400);
  });

  it.each([
    ["rejecting", { verify: () => Promise.resolve(false) }],
    ["throwing", { verify: () => { throw new Error("boom"); } }],
    ["rejecting its promise", { verify: () => Promise.reject(new Error("boom")) }],
    ["truthy but not true", { verify: () => Promise.resolve(1 as unknown as boolean) }],
  ] as [string, SignatureVerifier][])("a %s verifier is 401", async (_n, v) => {
    const res = await handle(await signedInteraction(app, '{"type":1}', NOW), { verifier: v, hub: hubSpy });
    expect(res.status).toBe(401);
    expect(await res.text()).toBe(UNAUTHORIZED);
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("passes the signature, timestamp and raw body text to the verifier", async () => {
    const verify = vi.fn(() => Promise.resolve(false));
    await handleInteraction(new Request(INTERACTIONS, { method: "POST", headers: { "X-Signature-Ed25519": "aa", "X-Signature-Timestamp": "1" }, body: ' {"type":1} ' }), { verify });
    expect(verify).toHaveBeenCalledWith("aa", "1", ' {"type":1} ');
  });

  it("handleInteraction's default verifier rejects everything (fail closed)", async () => {
    expect(await rejectAll.verify("aa", "1", '{"type":1}')).toBe(false);
    const res = await handleInteraction(await signedInteraction(app, '{"type":1}', NOW));
    expect(res.status).toBe(401);
  });
});

describe("the body cap", () => {
  it("a body over 16 KiB is 413 before the verifier runs", async () => {
    expect(INTERACTION_BODY_LIMIT).toBe(16 * 1024);
    const verify = vi.fn(() => Promise.resolve(true));
    const big = JSON.stringify({ type: 1, pad: "x".repeat(INTERACTION_BODY_LIMIT) });
    const res = await handle(await signedInteraction(app, big, NOW), { verifier: { verify }, hub: hubSpy });
    expect(res.status).toBe(413);
    expect(await res.text()).toBe('{"ok":false,"error":"body_too_large"}');
    expect(verify).not.toHaveBeenCalled();
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("a body of exactly 16 KiB is read and verified", async () => {
    const head = '{"type":1,"pad":"';
    const exact = `${head}${"x".repeat(INTERACTION_BODY_LIMIT - head.length - 2)}"}`;
    expect(new TextEncoder().encode(exact).byteLength).toBe(INTERACTION_BODY_LIMIT);
    const res = await send(exact);
    expect(await res.text()).toBe('{"type":1}');
  });

  it("a Content-Length over the cap is 413 without reading the body", async () => {
    const req = await signedInteraction(app, '{"type":1}', NOW);
    const headers = new Headers(req.headers);
    headers.set("Content-Length", String(INTERACTION_BODY_LIMIT + 1));
    const lying = new Request(INTERACTIONS, { method: "POST", headers, body: '{"type":1}' });
    expect((await handle(lying, deps())).status).toBe(413);
  });

  // A streamed body with no Content-Length: count the bytes the endpoint pulls from the source. The read must stop
  // near the cap (one chunk past it at most, plus the stream's small read-ahead), never buffer the whole 1 MiB.
  const CHUNK = 1024;
  const SOURCE_BYTES = 1024 * 1024;
  const streamed = (headers: Headers) => {
    const state = { pulled: 0, cancelled: false };
    const body = new ReadableStream<Uint8Array>({
      pull(c) {
        if (state.pulled >= SOURCE_BYTES) return c.close();
        state.pulled += CHUNK;
        c.enqueue(new Uint8Array(CHUNK).fill(0x20));
      },
      cancel() {
        state.cancelled = true;
      },
    }, { highWaterMark: 0 });
    headers.delete("Content-Length");
    const req = new Request(INTERACTIONS, { method: "POST", headers, body, duplex: "half" } as RequestInit);
    expect(req.headers.get("Content-Length")).toBeNull();
    return { req, state };
  };

  it("a streamed body with no Content-Length is 413 after reading only about 16 KiB, before the verifier", async () => {
    const signed = await signedInteraction(app, '{"type":1}', NOW);
    const { req, state } = streamed(new Headers(signed.headers));
    const verify = vi.fn(() => Promise.resolve(true));
    const res = await handle(req, { verifier: { verify }, hub: hubSpy });
    expect(res.status).toBe(413);
    expect(await res.text()).toBe('{"ok":false,"error":"body_too_large"}');
    expect(state.pulled).toBeGreaterThan(INTERACTION_BODY_LIMIT);
    expect(state.pulled).toBeLessThanOrEqual(INTERACTION_BODY_LIMIT + 4 * CHUNK);
    expect(state.cancelled).toBe(true);
    expect(verify).not.toHaveBeenCalled();
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("readCappedBody streams a body under the cap whole (no Content-Length), and an exactly-at-cap one", async () => {
    const parts = ['{"type":1,', '"pad":"', "y".repeat(100), '"}'];
    const text = parts.join("");
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        for (const p of parts) c.enqueue(new TextEncoder().encode(p));
        c.close();
      },
    });
    const req = new Request(INTERACTIONS, { method: "POST", body, duplex: "half" } as RequestInit);
    expect(new TextDecoder().decode(await readCappedBody(req, INTERACTION_BODY_LIMIT))).toBe(text);
    const at = new Request(INTERACTIONS, { method: "POST", body: new Uint8Array(64) });
    expect((await readCappedBody(at, 64)).byteLength).toBe(64);
    const over = new Request(INTERACTIONS, { method: "POST", body: new Uint8Array(65) });
    await expect(readCappedBody(over, 64)).rejects.toMatchObject({ status: 413, code: "body_too_large" });
    expect((await readCappedBody(new Request(INTERACTIONS, { method: "POST" }), 64)).byteLength).toBe(0);
  });
});

describe("after the signature", () => {
  it.each(["not json", "", "null", "[]", "3", '"x"', "{"])("a verified but unparseable or non-object body %j is 400", async (body) => {
    const res = await send(body);
    expect(res.status).toBe(400);
    expect(await res.text()).toBe('{"ok":false,"error":"bad request"}');
    expect(hubSpy).not.toHaveBeenCalled();
  });

  const other = (type: number, name = "kit") => JSON.stringify(kitInteraction({ userId: fakeSnowflake() }, { guildId: fakeSnowflake(), type, name }));
  it.each([
    ["a component (3)", other(3)],
    ["autocomplete (4)", other(4)],
    ["a modal submit (5)", other(5)],
    ["an unknown type (99)", other(99)],
    ["type as a string", JSON.stringify({ type: "1" })],
    ["no type", JSON.stringify({})],
    ["an unknown command name", other(2, "board")],
    ["a command name in another case", other(2, "Kit")],
    ["a command with no data", JSON.stringify({ type: 2, guild_id: fakeSnowflake() })],
    ["a command whose data is null", JSON.stringify({ type: 2, data: null })],
  ])("%s answers 501 not implemented, without building the hub", async (_n, body) => {
    const res = await send(body);
    expect(res.status).toBe(501);
    expect(await res.text()).toBe(NOT_IMPLEMENTED);
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it("a verified /kit builds the hub dependencies once", async () => {
    const res = await send(JSON.stringify(kitInteraction({ userId: fakeSnowflake() }, { guildId: fakeSnowflake() })));
    expect(hubSpy).toHaveBeenCalledTimes(1);
    // The spy's factory rejects with a plain Error: the endpoint fails closed with a stable code, never the message.
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('{"ok":false,"error":"internal_error"}');
  });

  it("a verified /kit with no hub factory is 503 hub_not_configured", async () => {
    const res = await handle(await signedInteraction(app, JSON.stringify(kitInteraction({ userId: fakeSnowflake() }, { guildId: fakeSnowflake() })), NOW), { verifier });
    expect(res.status).toBe(503);
    expect(await res.text()).toBe('{"ok":false,"error":"hub_not_configured"}');
  });
});

describe("the route and the public key", () => {
  it.each(["GET", "PUT", "DELETE"])("%s /discord/interactions is 405 (Allow: POST)", async (method) => {
    const res = await handle(new Request(INTERACTIONS, { method }), deps());
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("POST");
  });

  it("no verifier configured is 503 hub_not_configured before the body is read or the hub built", async () => {
    const req = await signedInteraction(app, '{"type":1}', NOW);
    const read = vi.spyOn(req, "arrayBuffer");
    const text = vi.spyOn(req, "text");
    const res = await handle(req, { hub: hubSpy });
    expect(res.status).toBe(503);
    expect(await res.text()).toBe('{"ok":false,"error":"hub_not_configured"}');
    expect(read).not.toHaveBeenCalled();
    expect(text).not.toHaveBeenCalled();
    expect(req.bodyUsed).toBe(false);
    expect(hubSpy).not.toHaveBeenCalled();
  });

  it.each([
    ["missing", {}],
    ["empty", { DISCORD_PUBLIC_KEY: "" }],
    ["malformed", { DISCORD_PUBLIC_KEY: "z".repeat(64) }],
    ["short", { DISCORD_PUBLIC_KEY: "a".repeat(62) }],
  ])("the Worker with a %s DISCORD_PUBLIC_KEY answers 503 without reading the body or any D1", async (_n, env) => {
    const req = await signedInteraction(app, '{"type":1}', NOW);
    const members = { prepare: vi.fn(), batch: vi.fn() };
    const res = await worker.fetch(req, { ...env, members } as never);
    expect(res.status).toBe(503);
    expect(await res.text()).toBe('{"ok":false,"error":"hub_not_configured"}');
    expect(req.bodyUsed).toBe(false);
    expect(members.prepare).not.toHaveBeenCalled();
    expect(members.batch).not.toHaveBeenCalled();
  });

  it("the Worker verifies with DISCORD_PUBLIC_KEY on its real clock: a signed PING answers, a stale one is 401", async () => {
    // The real clock: sign at the wall clock's seconds (tests may read Date.now; src may not).
    const members = { prepare: vi.fn(), batch: vi.fn() };
    const env = { DISCORD_PUBLIC_KEY: app.publicKeyHex, members } as never;
    const ok = await worker.fetch(await signedInteraction(app, '{"type":1}', Date.now()), env);
    expect(await ok.text()).toBe('{"type":1}');
    const stale = await worker.fetch(await signedInteraction(app, '{"type":1}', Date.now() - 10 * 60_000), env);
    expect(stale.status).toBe(401);
    expect(members.prepare).not.toHaveBeenCalled();
  });

  it("the Worker's fetch verifies before its hub builder (workerHubDeps) runs: only DISCORD_PUBLIC_KEY is read until a /kit verifies", async () => {
    // An env that records every key read: workerHubDeps reads members and the hub keys, so any read other than the
    // public key means the hub builder was invoked.
    const reads: string[] = [];
    const env = new Proxy({}, { get: (_t, k) => { reads.push(String(k)); return k === "DISCORD_PUBLIC_KEY" ? app.publicKeyHex : undefined; } });
    const fetchW = worker.fetch as (r: Request, e: unknown) => Promise<Response>;
    const kitBody = JSON.stringify(kitInteraction({ userId: fakeSnowflake() }, { guildId: fakeSnowflake() }));
    const refused = [
      await signedInteraction(app, kitBody, Date.now(), { omit: ["X-Signature-Ed25519", "X-Signature-Timestamp"] }),
      await signedInteraction(app, kitBody, Date.now(), { signature: "0".repeat(128) }),
      await signedInteraction(await TestApp.create(), kitBody, Date.now()),
      await signedInteraction(app, kitBody, Date.now() - 10 * 60_000),
    ];
    for (const req of refused) {
      const res = await fetchW(req, env);
      expect(res.status).toBe(401);
      expect(await res.text()).toBe(UNAUTHORIZED);
    }
    expect(await (await fetchW(await signedInteraction(app, '{"type":1}', Date.now()), env)).text()).toBe('{"type":1}');
    expect(new Set(reads)).toEqual(new Set(["DISCORD_PUBLIC_KEY"]));
    // Control: a verified /kit does reach the hub builder (which fails closed here: no members binding).
    const kit = await fetchW(await signedInteraction(app, kitBody, Date.now()), env);
    expect(kit.status).toBe(503);
    expect(reads.some((k) => k !== "DISCORD_PUBLIC_KEY")).toBe(true);
  });

  it("GET /health is unaffected with no key, and with an env that throws on any read", async () => {
    expect((await handle(new Request("https://hub.invalid/health"))).status).toBe(200);
    const env = new Proxy({}, { get: () => { throw new Error("env read"); } });
    expect((await (worker.fetch as (r: Request, e: unknown) => Promise<Response>)(new Request("https://hub.invalid/health"), env)).status).toBe(200);
  });
});
