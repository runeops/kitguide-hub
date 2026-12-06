// H-04e item 2: the per-client limiter key groups IPv6 clients by /64 (src/auth/client-addr.ts, used by
// src/auth/rate-limit.ts clientKey). IPv4 keys are byte-identical to H-04c/H-04d's; IPv4-mapped IPv6 is that IPv4
// address; a missing or malformed address shares the one "unknown" key. Keys are run-time throwaways.
import { describe, expect, it } from "vitest";
import { clientKeyInput, parseIpv6, UNKNOWN_CLIENT } from "../../src/auth/client-addr.ts";
import { clientKey } from "../../src/auth/rate-limit.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { fromBase64, randomBytes, toBase64Url, utf8Bytes } from "../../src/crypto/encoding.ts";

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const secrets = { HUB_DATA_KEY: b64(randomBytes(32)), HUB_LOOKUP_KEY: b64(randomBytes(32)) };
const keyOf = async (addr: string | null) => {
  const keys = await importHubKeys(secrets);
  return clientKey(keys, new Request("https://hub.test/", { headers: addr === null ? {} : { "CF-Connecting-IP": addr } }));
};
const keyText = async (addr: string | null) => toBase64Url(await keyOf(addr));

/** Every form here is an address in 2001:db8:a:b::/64. */
const ONE_64 = [
  "2001:db8:a:b::1",
  "2001:0db8:000a:000b:0000:0000:0000:0001",
  "2001:DB8:A:B::1",
  "2001:Db8:a:B:0:0:0:1",
  "2001:db8:a:b::",
  "2001:db8:a:b:ffff:ffff:ffff:ffff",
  "2001:db8:a:b:1234:5678:9abc:def0",
  "2001:db8:a:b::192.0.2.1",
  "2001:db8:a:b:0:0:198.51.100.7",
  "2001:db8:a:b::1%eth0",
  "2001:db8:a:b::1%1",
  "2001:db8:a:b:8::",
];

/** Not an address: each must give the shared key, never one of its own. */
const MALFORMED = [
  "",
  "not an address",
  "unknown",
  "::::",
  "1:::2",
  "2001:db8::a::1",
  ":2001:db8::1",
  "2001:db8::1:",
  "2001:db8:a:b:c:d:e:f:1",
  "2001:db8:a:b:c:d:e",
  "2001:db8:a:b:c:d:e:f::",
  "2001:db8:a:b:c:d:e:f:1::",
  "12345::1",
  "g::1",
  "[2001:db8::1]",
  "2001:db8::1%",
  "2001:db8::1%eth0%eth1",
  "2001:db8::1/64",
  "1.2.3.4::",
  "::1.2.3.4:5",
  "::1.2.3.256",
  "198.51.100",
  "198.51.100.1.1",
  "198.51.100.256",
  "198.51.100.01",
  "198.51.100.1:443",
  " 198.51.100.1x",
  "0x7f.0.0.1",
  "a".repeat(65),
  `2001:db8:a:b::1%${"z".repeat(40)}`,
];

describe("client key input (pure)", () => {
  it("IPv6: every textual form in one /64 maps to one input; the low 64 bits never reach it", () => {
    for (const a of ONE_64) expect([a, clientKeyInput(a)]).toEqual([a, "v6/2001:0db8:000a:000b"]);
  });

  it("IPv6: neighbouring and distant /64s map to different inputs", () => {
    const inputs = ["2001:db8:a:b::1", "2001:db8:a:c::1", "2001:db8:a:a::1", "2001:db8:b:b::1", "2001:db9:a:b::1", "::1", "fe80::1"].map(clientKeyInput);
    expect(new Set(inputs).size).toBe(inputs.length);
    expect(clientKeyInput("::1")).toBe("v6/0000:0000:0000:0000");
    expect(clientKeyInput("::")).toBe("v6/0000:0000:0000:0000");
  });

  it("IPv4 is the address itself, unchanged from H-04c/H-04d", () => {
    for (const a of ["198.51.100.1", "0.0.0.0", "255.255.255.255", "10.0.0.1", "192.0.2.199"]) expect(clientKeyInput(a)).toBe(a);
  });

  it("IPv4-mapped IPv6 is that IPv4 address (dotted and hex forms, any case)", () => {
    for (const a of ["::ffff:198.51.100.1", "::FFFF:198.51.100.1", "0:0:0:0:0:ffff:198.51.100.1", "::ffff:c633:6401", "::FFFF:C633:6401"]) expect([a, clientKeyInput(a)]).toEqual([a, "198.51.100.1"]);
    // Not mapped: other /96s with an embedded IPv4 stay IPv6 (keyed by their /64).
    expect(clientKeyInput("::198.51.100.1")).toBe("v6/0000:0000:0000:0000");
    expect(clientKeyInput("64:ff9b::198.51.100.1")).toBe("v6/0064:ff9b:0000:0000");
  });

  it("missing or malformed → the one shared input; never throws", () => {
    expect(clientKeyInput(null)).toBe(UNKNOWN_CLIENT);
    for (const a of MALFORMED) expect([a, clientKeyInput(a)]).toEqual([a, UNKNOWN_CLIENT]);
  });

  it("parseIpv6 expands zero compression to eight groups", () => {
    expect(parseIpv6("2001:db8::1")).toEqual([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    expect(parseIpv6("::")).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(parseIpv6("1::")).toEqual([1, 0, 0, 0, 0, 0, 0, 0]);
    expect(parseIpv6("1:2:3:4:5:6:7::")).toEqual([1, 2, 3, 4, 5, 6, 7, 0]);
    expect(parseIpv6("::ffff:1.2.3.4")).toEqual([0, 0, 0, 0, 0, 0xffff, 0x102, 0x304]);
    expect(parseIpv6("1.2.3.4")).toBeNull();
  });
});

describe("clientKey (keyed hash)", () => {
  it("IPv4: byte-identical to the pinned H-04c/H-04d construction, HMAC-SHA-256(HUB_LOOKUP_KEY, 'kitguide-hub/client/v1\\0' ‖ address)", async () => {
    const raw = fromBase64(secrets.HUB_LOOKUP_KEY);
    if (!raw) throw new Error("test key");
    const hmac = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const pinned = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, utf8Bytes("kitguide-hub/client/v1\u0000198.51.100.1")));
    expect(await keyOf("198.51.100.1")).toEqual(pinned);
    expect(await keyOf("198.51.100.1")).toEqual(await lookupHash(await importHubKeys(secrets), "client", "198.51.100.1"));
    expect(await keyText("198.51.100.1")).not.toBe(await keyText("198.51.100.2"));
  });

  it("IPv6: one key per /64 (every form above), another /64 another key", async () => {
    const keys = new Set(await Promise.all(ONE_64.map(keyText)));
    expect(keys.size).toBe(1);
    expect(await keyText("2001:db8:a:c::1")).not.toBe(await keyText("2001:db8:a:b::1"));
    expect(await keyText("2001:db8:a:b::1")).not.toBe(await keyText(UNKNOWN_CLIENT));
  });

  it("IPv4-mapped IPv6 shares the IPv4 key", async () => {
    expect(await keyText("::ffff:198.51.100.1")).toBe(await keyText("198.51.100.1"));
    expect(await keyText("::ffff:c633:6401")).toBe(await keyText("198.51.100.1"));
  });

  it("missing or malformed: all share the key of 'unknown'", async () => {
    const shared = toBase64Url(await lookupHash(await importHubKeys(secrets), "client", "unknown"));
    expect(await keyText(null)).toBe(shared);
    for (const a of MALFORMED) expect([a, await keyText(a)]).toEqual([a, shared]);
  });
});
