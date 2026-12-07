// H-12: the Discord request-signature verifier (discord/verify.ts). Ed25519 over utf8(timestamp + raw body) against
// the configured public key, the timestamp (unix seconds) within 5 minutes of the injected clock. The key pairs are
// throwaway, made while the test runs; no real Discord application key appears anywhere.
import { describe, expect, it } from "vitest";
import { discordVerifier, MAX_SKEW_MS, rejectAll } from "../../discord/verify.ts";
import { fixedClock } from "../../src/time.ts";
import { TestApp, unixSeconds } from "../helpers-discord.ts";

const NOW = 1_800_000_000_000;
const clock = fixedClock(NOW);
const TS = unixSeconds(NOW);
const BODY = '{"type":1}';

async function setup() {
  const app = await TestApp.create();
  const v = discordVerifier(app.publicKeyHex, clock);
  if (!v) throw new Error("test: no verifier");
  return { app, v, sig: await app.sign(TS, BODY) };
}

const flipHex = (h: string, i: number) => h.slice(0, i) + (h[i] === "0" ? "1" : "0") + h.slice(i + 1);

describe("discordVerifier: the public key", () => {
  it.each([
    ["missing", undefined],
    ["null", null],
    ["a number", 42],
    ["empty", ""],
    ["63 hex chars", "a".repeat(63)],
    ["65 hex chars", "a".repeat(65)],
    ["non-hex", "g".repeat(64)],
    ["with whitespace", ` ${"a".repeat(64)}`],
    ["with a 0x prefix", `0x${"a".repeat(62)}`],
    ["full-width digits", "０".repeat(64)],
  ])("%s: no verifier (the caller fails closed)", (_n, key) => {
    expect(discordVerifier(key, clock)).toBeNull();
  });

  it("upper-case hex parses to the same key", async () => {
    const { app, sig } = await setup();
    const upper = discordVerifier(app.publicKeyHex.toUpperCase(), clock);
    expect(await upper?.verify(sig, TS, BODY)).toBe(true);
  });
});

describe("discordVerifier: verify", () => {
  it("a valid signature over timestamp + body is true", async () => {
    const { v, sig } = await setup();
    expect(await v.verify(sig, TS, BODY)).toBe(true);
    expect(await v.verify(sig.toUpperCase(), TS, BODY)).toBe(true);
  });

  it("a signature by another key is false", async () => {
    const { v } = await setup();
    const other = await TestApp.create();
    expect(await v.verify(await other.sign(TS, BODY), TS, BODY)).toBe(false);
  });

  it("a flipped body byte, an appended byte or a changed timestamp is false", async () => {
    const { v, sig } = await setup();
    expect(await v.verify(sig, TS, '{"type":2}')).toBe(false);
    expect(await v.verify(sig, TS, `${BODY} `)).toBe(false);
    expect(await v.verify(sig, String(Number(TS) + 1), BODY)).toBe(false);
  });

  it("a flipped signature hex digit is false", async () => {
    const { v, sig } = await setup();
    for (const i of [0, 63, 64, 127]) expect(await v.verify(flipHex(sig, i), TS, BODY)).toBe(false);
  });

  it("the signature covers the concatenation: moving a byte between timestamp and body is false", async () => {
    const { app, v } = await setup();
    const sig = await app.sign(TS, BODY);
    expect(await v.verify(sig, TS.slice(0, -1), `${TS.slice(-1)}${BODY}`)).toBe(false);
  });

  it.each([
    ["empty", ""],
    ["short (126)", "a".repeat(126)],
    ["long (130)", "a".repeat(130)],
    ["non-hex", "z".repeat(128)],
    ["base64", "A".repeat(86) + "=="],
    ["two headers joined", `${"a".repeat(128)}, ${"a".repeat(128)}`],
  ])("a %s signature is false", async (_n, s) => {
    const { v } = await setup();
    expect(await v.verify(s, TS, BODY)).toBe(false);
  });

  it("the timestamp window is 5 minutes either side, inclusive", async () => {
    const { app, v } = await setup();
    expect(MAX_SKEW_MS).toBe(5 * 60 * 1000);
    for (const [off, ok] of [[-300, true], [300, true], [-301, false], [301, false], [-3600, false], [86_400, false]] as const) {
      const ts = String(Number(TS) + off);
      expect(await v.verify(await app.sign(ts, BODY), ts, BODY), `offset ${String(off)} s`).toBe(ok);
    }
  });

  it.each([
    ["empty", ""],
    ["milliseconds", String(NOW)],
    ["negative", `-${TS}`],
    ["leading plus", `+${TS}`],
    ["leading zero", `0${TS}`],
    ["decimal point", `${TS}.0`],
    ["exponent", "1.8e9"],
    ["whitespace", ` ${TS}`],
    ["hex", "0x6b49d200"],
    ["Arabic-Indic digits", "١٨٠٠٠٠٠٠٠٠"],
    ["huge", "9".repeat(40)],
  ])("a %s timestamp is false even when signed", async (_n, ts) => {
    const { app, v } = await setup();
    expect(await v.verify(await app.sign(ts, BODY), ts, BODY)).toBe(false);
  });

  it("reads the injected clock on every call (no wall clock)", async () => {
    const app = await TestApp.create();
    let now = NOW;
    const v = discordVerifier(app.publicKeyHex, { now: () => now });
    const sig = await app.sign(TS, BODY);
    expect(await v?.verify(sig, TS, BODY)).toBe(true);
    now += 301_000;
    expect(await v?.verify(sig, TS, BODY)).toBe(false);
  });

  it("a broken clock fails closed", async () => {
    const app = await TestApp.create();
    const sig = await app.sign(TS, BODY);
    for (const bad of [NaN, Infinity, -1, 0]) {
      const v = discordVerifier(app.publicKeyHex, { now: () => bad });
      expect(await v?.verify(sig, TS, BODY)).toBe(false);
    }
    const throwing = discordVerifier(app.publicKeyHex, { now: () => { throw new Error("clock"); } });
    expect(await throwing?.verify(sig, TS, BODY)).toBe(false);
  });

  it("never throws, whatever it is given", async () => {
    const { v } = await setup();
    const junk: unknown[] = [undefined, null, 1, {}, [], Symbol("x"), "a".repeat(1_000_000)];
    for (const a of junk) for (const b of junk) for (const c of [undefined, null, 1, "", BODY]) {
      await expect(v.verify(a as string, b as string, c as string)).resolves.toBe(false);
    }
  });

  it("a key that is 32 bytes but not a valid point is never true and never throws", async () => {
    const v = discordVerifier("f".repeat(64), clock);
    const app = await TestApp.create();
    await expect(v?.verify(await app.sign(TS, BODY), TS, BODY)).resolves.toBe(false);
  });

  it("rejectAll stays the fail-closed default", async () => {
    expect(await rejectAll.verify("a".repeat(128), TS, BODY)).toBe(false);
  });
});
