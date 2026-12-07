import { afterEach, describe, expect, it, vi } from "vitest";
import worker, { handle } from "../../src/index.ts";

const url = (path: string) => `https://hub.invalid${path}`;

function expectSecurityHeaders(res: Response) {
  expect(res.headers.get("Content-Type")).toBe("application/json");
  expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
  expect(res.headers.get("Cache-Control")).toBe("no-store");
}

describe("router", () => {
  afterEach(() => vi.restoreAllMocks());

  it("GET /health returns 200 JSON with security headers", async () => {
    const res = await worker.fetch(new Request(url("/health")));
    expect(res.status).toBe(200);
    expectSecurityHeaders(res);
    expect(await res.text()).toBe('{"ok":true,"service":"kitguide-hub"}');
  });

  it.each(["POST", "PUT", "DELETE", "HEAD"])("%s /health returns 405", async (method) => {
    const res = await handle(new Request(url("/health"), { method }));
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("GET");
    expectSecurityHeaders(res);
  });

  it.each(["/", "/nope", "/health/", "/discord"])("unknown path %s returns 404 JSON", async (path) => {
    const res = await handle(new Request(url(path)));
    expect(res.status).toBe(404);
    expectSecurityHeaders(res);
    expect(await res.json()).toEqual({ ok: false, error: "not found" });
  });

  it("GET /discord/interactions returns 405", async () => {
    const res = await handle(new Request(url("/discord/interactions")));
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("POST");
  });

  it("POST /discord/interactions with no DISCORD_PUBLIC_KEY fails closed: 503 hub_not_configured (H-12)", async () => {
    const res = await worker.fetch(
      new Request(url("/discord/interactions"), {
        method: "POST",
        headers: { "X-Signature-Ed25519": "aa", "X-Signature-Timestamp": "1" },
        body: '{"type":1}',
      }),
    );
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ ok: false, error: "hub_not_configured" });
    expectSecurityHeaders(res);
  });

  it("POST /discord/interactions with a key configured still rejects a bad signature (401)", async () => {
    const res = await worker.fetch(
      new Request(url("/discord/interactions"), {
        method: "POST",
        headers: { "X-Signature-Ed25519": "aa", "X-Signature-Timestamp": "1" },
        body: '{"type":1}',
      }),
      { DISCORD_PUBLIC_KEY: "ab".repeat(32) },
    );
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ ok: false, error: "unauthorized" });
    expectSecurityHeaders(res);
  });

  it("ignores env: a Worker call with bindings still only sees the request", async () => {
    const env = new Proxy({}, { get: () => { throw new Error("env read"); } });
    const fetchWithEnv = worker.fetch as (r: Request, e: unknown) => Promise<Response>;
    expect((await fetchWithEnv(new Request(url("/health")), env)).status).toBe(200);
  });

  it("makes no outbound fetch and logs nothing", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const logSpies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    await handle(new Request(url("/health")));
    await handle(new Request(url("/nope")));
    await handle(new Request(url("/discord/interactions"), { method: "POST", body: '{"type":1}' }));
    expect(fetchSpy).not.toHaveBeenCalled();
    for (const spy of logSpies) expect(spy).not.toHaveBeenCalled();
  });
});
