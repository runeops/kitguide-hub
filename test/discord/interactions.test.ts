import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleInteraction } from "../../discord/index.ts";
import { rejectAll, type SignatureVerifier } from "../../discord/verify.ts";
import { handle } from "../../src/index.ts";

// Test-only verifiers. Production code has only the fail-closed default.
const acceptAll: SignatureVerifier = { verify: () => Promise.resolve(true) };
const rejecting: SignatureVerifier = { verify: () => Promise.resolve(false) };
const throwing: SignatureVerifier = { verify: () => { throw new Error("boom"); } };

const SIGNED = { "X-Signature-Ed25519": "aa", "X-Signature-Timestamp": "1" };

function interaction(body: string, headers: Record<string, string> = SIGNED): Request {
  return new Request("https://hub.invalid/discord/interactions", { method: "POST", headers, body });
}

describe("discord interactions stub", () => {
  const fetchMock = vi.fn();
  beforeEach(() => vi.stubGlobal("fetch", fetchMock));
  afterEach(() => {
    // No outbound network, ever, in this stub.
    expect(fetchMock).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it.each([
    ["no signature headers", {}],
    ["signature only", { "X-Signature-Ed25519": "aa" }],
    ["timestamp only", { "X-Signature-Timestamp": "1" }],
  ])("%s returns 401", async (_name, headers) => {
    const res = await handleInteraction(interaction('{"type":1}', headers), acceptAll);
    expect(res.status).toBe(401);
  });

  it("default verifier rejects everything (fail closed)", async () => {
    expect(await rejectAll.verify("aa", "1", '{"type":1}')).toBe(false);
    const res = await handleInteraction(interaction('{"type":1}'));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ ok: false, error: "unauthorized" });
  });

  it.each([
    ["rejecting", rejecting],
    ["throwing", throwing],
  ])("%s verifier returns 401", async (_name, verifier) => {
    expect((await handleInteraction(interaction('{"type":1}'), verifier)).status).toBe(401);
  });

  it("passes signature, timestamp and raw body to the verifier", async () => {
    const verify = vi.fn(() => Promise.resolve(false));
    await handleInteraction(interaction(' {"type":1} '), { verify });
    expect(verify).toHaveBeenCalledWith("aa", "1", ' {"type":1} ');
  });

  it("PING returns {\"type\":1} with an accepting verifier, via the router too", async () => {
    const direct = await handleInteraction(interaction('{"type":1}'), acceptAll);
    expect(direct.status).toBe(200);
    expect(await direct.text()).toBe('{"type":1}');
    const routed = await handle(interaction('{"type":1}'), { verifier: acceptAll });
    expect(await routed.text()).toBe('{"type":1}');
  });

  it.each([2, 3, 4, 5, "1", null])("type %s returns 501 not implemented (H-12)", async (type) => {
    const res = await handleInteraction(interaction(JSON.stringify({ type })), acceptAll);
    expect(res.status).toBe(501);
    expect(await res.json()).toEqual({ ok: false, error: "not implemented (H-12)" });
  });

  it.each(["not json", "null", ""])("unparseable body %j returns 400", async (body) => {
    expect((await handleInteraction(interaction(body), acceptAll)).status).toBe(400);
  });
});
