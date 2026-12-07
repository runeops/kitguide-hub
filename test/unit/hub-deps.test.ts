// The hub factory in src/index.ts (H-04a): it builds the tenant layer on the injected clock and fails closed
// (ConfigError -> 503 hub_not_configured) when the members binding or a key is missing. Keys are random and
// made at run time; the D1 is a recording fake, so no statement reaches a database. H-12: hubDeps also carries the
// /kit binding, only when both KIT_* secrets are well-formed, and never throws for it.
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ConfigError } from "../../src/crypto/at-rest.ts";
import type { D1Database, D1PreparedStatement, D1Value } from "../../src/db/d1.ts";
import type { Env } from "../../src/env.ts";
import { failClosed } from "../../src/http.ts";
import { hubDeps, workerHubDeps } from "../../src/index.ts";
import { systemClock } from "../../src/runtime.ts";
import { isPlausibleNow } from "../../src/time.ts";
import { newId } from "../helpers-d1.ts";
import { FakeDiscordIdP, fakeSnowflake } from "../fake-discord.ts";

const b64Key = (): string => randomBytes(32).toString("base64");
const T0 = 1_800_000_000_000;

/** A D1 that records every bound statement and returns no rows. */
function recordingD1(): { db: D1Database; bound: D1Value[][] } {
  const bound: D1Value[][] = [];
  const result = { results: [], success: true, meta: {} };
  const db: D1Database = {
    prepare: () => {
      const stmt: D1PreparedStatement = {
        bind: (...values) => (bound.push(values), stmt),
        run: async () => result,
        all: async () => result,
      };
      return stmt;
    },
    batch: async () => {
      throw new Error("not used here");
    },
  };
  return { db, bound };
}

const envWith = (over: Partial<Env> = {}): Env => ({ members: recordingD1().db, HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key(), ...over });

describe("hub factory", () => {
  it("builds the tenant on the injected clock", async () => {
    const { db, bound } = recordingD1();
    let calls = 0;
    const clock = { now: () => (calls++, T0) };
    const hub = await hubDeps(envWith({ members: db }), clock, new FakeDiscordIdP().factory);
    expect(calls).toBe(0);
    // inviteRedeem binds `now` twice (redeemed_at and the expiry check); both come from the injected clock.
    const invite = newId();
    await hub.tenant.query({ guildId: newId() }, "inviteRedeem", { redeemed_by: newId(), invite_id: invite });
    expect(calls).toBe(1);
    expect(bound).toHaveLength(1);
    expect(bound[0]?.filter((v) => v === T0)).toHaveLength(2);
    expect([hub.keys.data.extractable, hub.keys.lookup.extractable]).toEqual([false, false]);
  });

  it("a broken injected clock is refused, so the tenant cannot fall back to another clock", async () => {
    const hub = await hubDeps(envWith(), { now: () => 0 }, new FakeDiscordIdP().factory);
    await expect(hub.tenant.query({ guildId: newId() }, "inviteRedeem", { redeemed_by: newId(), invite_id: newId() })).rejects.toThrow(/clock/);
  });

  it("the Worker's factory uses the real clock", async () => {
    expect(isPlausibleNow(systemClock.now())).toBe(true);
    const hub = await workerHubDeps(envWith());
    expect(hub.tenant).toBeDefined();
  });

  it.each<[string, Env | undefined]>([
    ["no env", undefined],
    ["no members binding", { HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() }],
    ["no data key", { members: recordingD1().db, HUB_LOOKUP_KEY: b64Key() }],
    ["no lookup key", { members: recordingD1().db, HUB_DATA_KEY: b64Key() }],
    ["a 16-byte data key", { members: recordingD1().db, HUB_DATA_KEY: randomBytes(16).toString("base64"), HUB_LOOKUP_KEY: b64Key() }],
  ])("fails closed with %s: ConfigError, then 503 hub_not_configured", async (_what, env) => {
    const e = await hubDeps(env, { now: () => T0 }, new FakeDiscordIdP().factory).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ConfigError);
    const res = failClosed(e);
    expect(res.status).toBe(503);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ ok: false, error: "hub_not_configured" });
  });

  it("never touches the database when it fails closed", async () => {
    const { db, bound } = recordingD1();
    await expect(hubDeps({ members: db, HUB_DATA_KEY: b64Key() }, { now: () => T0 }, new FakeDiscordIdP().factory)).rejects.toThrow(ConfigError);
    expect(bound).toEqual([]);
  });

  it("H-07a: passes the forget_log binding through when present and does not require it", async () => {
    const forgetLog = recordingD1().db;
    expect((await hubDeps(envWith({ forget_log: forgetLog }), { now: () => T0 }, new FakeDiscordIdP().factory)).forgetLog).toBe(forgetLog);
    const without = await hubDeps(envWith(), { now: () => T0 }, new FakeDiscordIdP().factory);
    expect(without.forgetLog).toBeUndefined();
    expect(Object.hasOwn(without, "forgetLog")).toBe(false);
  });

  describe("H-12: the /kit binding (KIT_HUB_GUILD_ID + KIT_DISCORD_GUILD_ID, one pair)", () => {
    const build = (over: Partial<Env>) => hubDeps(envWith(over), { now: () => T0 }, new FakeDiscordIdP().factory);
    const hubGuild = newId();
    const discordGuild = fakeSnowflake();

    it("both well-formed: the binding is passed through, exactly the two ids", async () => {
      const hub = await build({ KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: discordGuild });
      expect(hub.kitBinding).toEqual({ hubGuildId: hubGuild, discordGuildId: discordGuild });
    });

    it.each([
      ["neither set", {}],
      ["only the hub guild", { KIT_HUB_GUILD_ID: hubGuild }],
      ["only the Discord guild", { KIT_DISCORD_GUILD_ID: discordGuild }],
      ["hub guild upper case", { KIT_HUB_GUILD_ID: hubGuild.toUpperCase(), KIT_DISCORD_GUILD_ID: discordGuild }],
      ["hub guild 31 chars", { KIT_HUB_GUILD_ID: hubGuild.slice(1), KIT_DISCORD_GUILD_ID: discordGuild }],
      ["hub guild with a newline", { KIT_HUB_GUILD_ID: `${hubGuild}\n`, KIT_DISCORD_GUILD_ID: discordGuild }],
      ["Discord guild 16 digits", { KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: discordGuild.slice(0, 16) }],
      ["Discord guild 21 digits", { KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: `${discordGuild}123` }],
      ["Discord guild leading zero", { KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: `0${discordGuild.slice(1)}` }],
      ["Discord guild with a space", { KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: ` ${discordGuild}` }],
      ["Discord guild as a number", { KIT_HUB_GUILD_ID: hubGuild, KIT_DISCORD_GUILD_ID: Number(discordGuild) as unknown as string }],
      ["empty strings", { KIT_HUB_GUILD_ID: "", KIT_DISCORD_GUILD_ID: "" }],
    ] as [string, Partial<Env>][])("%s: no binding, and hubDeps does not throw (the other routes stay up)", async (_n, over) => {
      const hub = await build(over);
      expect(hub.kitBinding).toBeUndefined();
      expect(Object.hasOwn(hub, "kitBinding")).toBe(false);
    });
  });

  it("any other error is a bare 500 with no message", async () => {
    const res = failClosed(new Error("details that must not leak"));
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('{"ok":false,"error":"internal_error"}');
  });
});
