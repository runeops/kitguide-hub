// H-04e item 2, through the routes: the per-client limit counts an IPv6 /64 as one client (src/auth/client-addr.ts).
// Many addresses in one /64 share the per-client limit, while an address in the neighbouring /64 still passes; an
// IPv4-mapped IPv6 address is counted with its IPv4 address; malformed addresses share one client. Scaled limits
// (test/helpers-limits.ts, the H-04e1 test-only seam), so a client's window limit is a few requests.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { openHub, post, seedGuild, type Hub } from "../helpers-hub.ts";
import { SCALED } from "../helpers-limits.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub({ limits: SCALED });
});
afterAll(() => hub.dispose());

const LIMIT = SCALED.oauth.perClient;
const login = (guildId: string, from: string) => hub.call(post("/v1/login/start", { guild_id: guildId }, { "CF-Connecting-IP": from }));

describe("per-client limit by IPv6 /64", () => {
  it(`${LIMIT} logins from different addresses in one /64 fill its limit together; the neighbouring /64 still passes`, async () => {
    const g = await seedGuild(hub);
    const one64 = ["2001:db8:5:6::1", "2001:DB8:5:6:ffff::2", "2001:0db8:0005:0006:1234:5678:9abc:def0", "2001:db8:5:6::198.51.100.9", "2001:db8:5:6::7%eth0"];
    for (let i = 0; i < LIMIT; i++) expect((await login(g.guildId, one64[i] ?? "")).status).toBe(200);
    for (const a of one64) {
      const res = await login(g.guildId, a);
      expect([a, res.status, res.headers.get("Retry-After")]).toEqual([a, 429, "900"]);
    }
    expect((await login(g.guildId, "2001:db8:5:7::1")).status).toBe(200);
    expect((await login(g.guildId, "2001:db8:5:5::1")).status).toBe(200);
  });

  it("an IPv4-mapped IPv6 address is counted with its IPv4 address", async () => {
    const g = await seedGuild(hub);
    for (let i = 0; i < LIMIT; i++) expect((await login(g.guildId, i % 2 ? "::ffff:198.51.100.44" : "198.51.100.44")).status).toBe(200);
    expect((await login(g.guildId, "::ffff:c633:642c")).status).toBe(429);
    expect((await login(g.guildId, "198.51.100.44")).status).toBe(429);
    expect((await login(g.guildId, "198.51.100.45")).status).toBe(200);
  });

  it("malformed addresses are one client: they share the limit, never a 500 and never a key each", async () => {
    const g = await seedGuild(hub);
    const bad = ["not an address", "2001:db8::1::2", "[2001:db8::1]", "198.51.100.300", "", "1.2.3.4:80"];
    for (let i = 0; i < LIMIT; i++) expect((await login(g.guildId, bad[i] ?? "")).status).toBe(200);
    for (const a of bad) expect([a, (await login(g.guildId, a)).status]).toEqual([a, 429]);
    expect((await hub.call(post("/v1/login/start", { guild_id: g.guildId }))).status).toBe(429);
    expect((await login(g.guildId, "2001:db8:5:8::1")).status).toBe(200);
  });
});
