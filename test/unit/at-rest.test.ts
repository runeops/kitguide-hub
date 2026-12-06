// src/crypto/at-rest.ts: the AES-256-GCM envelope, AAD binding, keyed hashes and fail-closed key loading.
// Every key here is random and made at run time; nothing key-shaped is a literal in the repo.
import { randomBytes, randomInt } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AtRestError, ConfigError, decryptAtRest, encryptAtRest, importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { fromBase64 } from "../../src/crypto/encoding.ts";
import { newId } from "../helpers-d1.ts";

const b64Key = (): string => randomBytes(32).toString("base64");
/** A synthetic 19-digit Discord-ID-shaped value, made at run time. */
const fakeSnowflake = (): string => String(randomInt(1, 9)) + Array.from({ length: 18 }, () => randomInt(0, 10)).join("");
const b64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

const keysOf = () => importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });
const row = { guildId: newId(), memberId: newId(), column: "discord_id_enc" as const };

describe("encryption at rest", () => {
  it("envelope: version 1 ‖ 4-byte key id ‖ 12-byte IV ‖ ciphertext ‖ 16-byte tag; a fresh IV every write", async () => {
    const keys = await keysOf();
    const id = fakeSnowflake();
    const a = await encryptAtRest(keys, row, id);
    const b = await encryptAtRest(keys, row, id);
    expect(a[0]).toBe(1);
    expect(a.slice(1, 5)).toEqual(keys.dataKeyId);
    expect(a.byteLength).toBe(1 + 4 + 12 + id.length + 16);
    expect(a.slice(5, 17)).not.toEqual(b.slice(5, 17));
    expect(Buffer.from(a).includes(Buffer.from(id))).toBe(false);
    expect(await decryptAtRest(keys, row, a)).toBe(id);
    // Fits the schema's discord_id_enc bounds (28..128 bytes).
    expect(a.byteLength).toBeGreaterThanOrEqual(28);
    expect(a.byteLength).toBeLessThanOrEqual(128);
  });

  it.each<[string, (e: Uint8Array) => [Record<string, string>, Uint8Array], string]>([
    ["another member", (e) => [{ ...row, memberId: newId() }, e], "decrypt_failed"],
    ["another guild", (e) => [{ ...row, guildId: newId() }, e], "decrypt_failed"],
    ["another column", (e) => [{ ...row, column: "role_connection_enc" }, e], "decrypt_failed"],
    ["a flipped ciphertext bit", (e) => [row, e.map((x, i) => (i === 20 ? x ^ 1 : x))], "decrypt_failed"],
    ["a flipped IV bit", (e) => [row, e.map((x, i) => (i === 6 ? x ^ 1 : x))], "decrypt_failed"],
    ["another version byte", (e) => [row, e.map((x, i) => (i === 0 ? 2 : x))], "bad_envelope"],
    ["another key id", (e) => [row, e.map((x, i) => (i === 1 ? x ^ 1 : x))], "key_mismatch"],
    ["a truncated envelope", (e) => [row, e.slice(0, 30)], "bad_envelope"],
  ])("refuses %s", async (_what, change, code) => {
    const keys = await keysOf();
    const [r, e] = change(await encryptAtRest(keys, row, fakeSnowflake()));
    await expect(decryptAtRest(keys, r as typeof row, e)).rejects.toThrow(new AtRestError(code as AtRestError["code"]));
  });

  it("a different data key cannot decrypt", async () => {
    const e = await encryptAtRest(await keysOf(), row, fakeSnowflake());
    await expect(decryptAtRest(await keysOf(), row, e)).rejects.toThrow("key_mismatch");
  });

  it("a different data key that claims the right key id still cannot decrypt", async () => {
    const keys = await keysOf();
    const e = await encryptAtRest(keys, row, fakeSnowflake());
    await expect(decryptAtRest({ ...(await keysOf()), dataKeyId: keys.dataKeyId }, row, e)).rejects.toThrow("decrypt_failed");
  });
});

describe("keyed lookup hashes", () => {
  it("are 32 bytes, keyed, and domain-separated", async () => {
    const keys = await keysOf();
    const id = fakeSnowflake();
    const h = await lookupHash(keys, "discord-id", id);
    expect(h.byteLength).toBe(32);
    expect(await lookupHash(keys, "discord-id", id)).toEqual(h);
    expect(await lookupHash(keys, "invite-code", id)).not.toEqual(h);
    expect(await lookupHash(await keysOf(), "discord-id", id)).not.toEqual(h);
  });
});

describe("key loading fails closed", () => {
  it.each<[string, Record<string, string | undefined>]>([
    ["missing data key", { HUB_LOOKUP_KEY: b64Key() }],
    ["missing lookup key", { HUB_DATA_KEY: b64Key() }],
    ["31-byte key", { HUB_DATA_KEY: b64url(new Uint8Array(31).fill(7)), HUB_LOOKUP_KEY: b64Key() }],
    ["33-byte key", { HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64url(new Uint8Array(33).fill(7)) }],
    ["not base64", { HUB_DATA_KEY: "%%%%", HUB_LOOKUP_KEY: b64Key() }],
  ])("%s", async (_what, secrets) => {
    await expect(importHubKeys(secrets)).rejects.toThrow(ConfigError);
  });

  it("refuses one key for both purposes, and never puts a key in the error", async () => {
    const k = b64Key();
    const e = await importHubKeys({ HUB_DATA_KEY: k, HUB_LOOKUP_KEY: k }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ConfigError);
    expect(String((e as Error).message)).not.toContain(k);
  });

  it("imported keys are non-extractable", async () => {
    const keys = await keysOf();
    expect([keys.data.extractable, keys.lookup.extractable]).toEqual([false, false]);
  });

  it("base64 decoding accepts both alphabets and refuses junk", () => {
    const raw = new Uint8Array([251, 255, 0, 1]);
    expect(fromBase64(Buffer.from(raw).toString("base64"))).toEqual(raw);
    expect(fromBase64(b64url(raw))).toEqual(raw);
    for (const bad of ["a", "ab=c", "a b", 5, null]) expect(fromBase64(bad)).toBeNull();
  });
});
