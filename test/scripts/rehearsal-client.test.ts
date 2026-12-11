// Operator rehearsal client, part 1 (scripts/rehearsal-client.mjs; docs/runbook.md section 6). Never live: main() runs in
// process against the real handle() on local D1 through an injected fetch; the global fetch throws in every test; the CLI is
// spawned only for usage errors, with a preload that makes its fetch throw too. Keys, ids and codes are made at run time.
import { spawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { CLOCK_WINDOW_MS, deviceIdFor } from "../../src/auth/device-key.ts";
import { newPairingCode } from "../../src/auth/invite.ts";
import { LIMITS } from "../../src/auth/rate-limit.ts";
import { EXIT, main, parseArgs, PHASES } from "../../scripts/rehearsal-client.mjs";
import { newDevice } from "../../scripts/rehearsal/signing.mjs";
import { scanText } from "../../scripts/secret-scan.mjs";
import { fakeSnowflake } from "../fake-discord.ts";
import { newId } from "../helpers-d1.ts";
import { callbackRequest, createInvite, findLeaks, HOST, openHub, seedGuild, startFlow, type Hub } from "../helpers-hub.ts";
import { randomAlnum, ROOT, tempDir } from "../helpers.ts";

const NO_NET = "data:text/javascript,globalThis.fetch=()=>{throw new Error('no network in tests')}";
const [PAIR, ME, TS] = ["/v1/devices/pair", "/v1/devices/me", "Kitguide-Timestamp"];
const ARGS = ["--base-url", HOST, "--phase", "pair"];
const base = (u: string) => ["--base-url", u, "--phase", "pair"];
type Env = Record<string, string | undefined>;
type G = { guildId: string; code: string };
type Fetch = (url: string, init: RequestInit) => Promise<Response>;
type Row = [Fetch, number, object];
type Sent = { url: string; method: string; headers: Record<string, string>; body: string; init: RequestInit };
type Run = { code: number; out: string[]; err: string[] };
type Out = { ok: boolean; phase: string; guilds: Record<string, string>[]; refused?: Record<string, unknown> };
let hub: Hub, globalCalls = 0;
const [sent, outputs, needles]: [Sent[], string[], string[]] = [[], [], []];
beforeAll(async () => void (hub = await openHub()));
afterAll(() => hub.dispose());
beforeEach(() => {
  globalCalls = sent.length = outputs.length = needles.length = 0;
  vi.stubGlobal("fetch", () => { globalCalls++; throw new Error("no network in tests"); });
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect([globalCalls, findLeaks(outputs, needles)]).toEqual([0, []]);
});
const synthetic = (): G => ({ guildId: newId(), code: newPairingCode() });
const env = (a: G, b: G): Env => ({ HUB_REHEARSAL_GUILD_A: a.guildId, HUB_REHEARSAL_PAIRING_CODE_A: a.code, HUB_REHEARSAL_GUILD_B: b.guildId, HUB_REHEARSAL_PAIRING_CODE_B: b.code });
/** A guild and the pairing code its callback shows (enroll through the fake Discord), as the operator reads it off the page. */
async function guildWithCode(): Promise<G> {
  const g = await seedGuild(hub);
  const s = await startFlow(hub, g.guildId, { inviteCode: (await createInvite(hub, g)).code });
  const cb = await hub.call(callbackRequest({ code: hub.idp.consent(fakeSnowflake(), "identify").code, state: s.state }, s.cookie));
  const code = String(((await cb.json()) as Record<string, unknown>)["pairing_code"]);
  return (needles.push(code), { guildId: g.guildId, code });
}
const two = async (): Promise<[G, G]> => [await guildWithCode(), await guildWithCode()];
/** Records a request; every secret it carries (code, key, signature, timestamp, body) becomes a needle. */
function record(url: string, init: RequestInit): Sent {
  const s: Sent = { url, method: String(init.method), headers: { ...(init.headers as Record<string, string>) }, body: typeof init.body === "string" ? init.body : "", init };
  const b = (s.body ? JSON.parse(s.body) : {}) as Record<string, string>;
  needles.push(s.body, s.headers["Kitguide-Signature"] ?? "", s.headers[TS] ?? "", b["public_key"] ?? "", b["pairing_code"] ?? "");
  return (sent.push(s), s);
}
let ip = 0;
/** The injected fetch: forwards to the real handle() from one client address per run (the pair limiter keys on it). */
const toHub = (addr = `198.51.100.${(++ip % 200) + 1}`, edit?: (s: Sent, res: Response) => Response): Fetch => async (url, init) => {
  const s = record(url, init);
  const res = await hub.call(new Request(url, { ...init, headers: { ...s.headers, "CF-Connecting-IP": addr } }));
  return edit ? edit(s, res) : res;
};
const [PAIR_OK, ME_OK] = [{ ok: true, device_id: "@dev", member_id: newId(), status: "pending" }, { ok: true, device: { status: "active" }, member: { status: "active" } }];
/** A stand-in hub: pair answers `pb` ("@dev" becomes the signing device's id) with `ps`, devices/me `mb` with `ms`. `variants`: each key
 * missing, an extra key, ok not true, an array, null, a string. */
const fake = (pb: unknown, ps = 201, mb: unknown = ME_OK, ms = 200): Fetch => async (url, init) => {
  const [s, isPair] = [record(url, init), url.endsWith(PAIR)];
  return new Response(JSON.stringify(isPair ? pb : mb).replaceAll("@dev", s.headers["Kitguide-Device"] ?? ""), { status: isPair ? ps : ms });
};
const variants = (g: Record<string, unknown>) => [...Object.keys(g).map((k) => Object.fromEntries(Object.entries(g).filter(([x]) => x !== k))), { ...g, extra: 1 }, { ...g, ok: 1 }, { ...g, ok: "true" }, [g], null, "x"];
const reply = (status: number, body: unknown): Fetch => async (url, init) => (record(url, init), new Response(typeof body === "string" ? body : JSON.stringify(body), { status }));

async function run(argv: string[], e: Env, fetch: Fetch = async () => Promise.reject(new Error("unused"))): Promise<Run> {
  const [r, from] = [{ code: -1, out: [], err: [] } as Run, sent.length];
  const spies = (["log", "error", "warn", "info", "debug"] as const).map((m) => vi.spyOn(console, m));
  r.code = await main(argv, e, { fetch, now: () => hub.now, out: (l: string) => void r.out.push(l), err: (l: string) => void r.err.push(l) });
  expect(spies.map((s) => (s.mockRestore(), s.mock.calls.length))).toEqual([0, 0, 0, 0, 0]); // main never touches the console
  outputs.push(...r.out, ...r.err);
  const mine = sent.slice(from);
  for (const s of mine) expect([s.url.startsWith(`${HOST}/`), s.url.includes("?"), s.init.redirect, s.init.signal instanceof AbortSignal]).toEqual([true, false, "error", true]);
  const codes = mine.filter((s) => s.url.endsWith(PAIR)).map((s) => (JSON.parse(s.body || "{}") as Record<string, string>)["pairing_code"]);
  expect(new Set(codes).size).toBe(codes.length); // never a second pair for one code
  return r;
}
const json = (r: Run): Out => (expect(r.out).toHaveLength(1), JSON.parse(r.out[0] ?? "") as Out);
const R = (guild: string, step: string, status: number | string, error?: string) => ({ guild, step, status, ...(error ? { error } : {}) });
const refusal = (r: Run, paired: number, refused: object) => expect([r.code, r.err, json(r).ok, json(r).guilds.length, json(r).refused]).toEqual([EXIT.refused, [], false, paired, refused]);
describe("A and B: both guilds paired, then confirmed, through the real handle()", () => {
  it("exit 0, one JSON object of hub ids and status words, the hub's rows match, signed and timed as the hub requires", async () => {
    const [a, b] = await two();
    const [devices, before] = [() => hub.count("SELECT count(*) AS n FROM device"), await hub.count("SELECT count(*) AS n FROM device")];
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const r = await run(ARGS, env(a, b), toHub());
    expect([r.code, r.err, timeout.mock.calls]).toEqual([EXIT.ok, [], [[15000], [15000], [15000], [15000]]]);
    timeout.mockRestore();
    const j = json(r);
    expect([Object.keys(j), j.ok, j.phase]).toEqual([["ok", "phase", "guilds"], true, "pair"]);
    for (const [i, g] of [a, b].entries()) {
      const row = j.guilds[i] ?? {};
      expect(Object.keys(row)).toEqual(["guild", "guild_id", "device_id", "member_id", "pair", "device", "member"]);
      expect(row).toMatchObject({ guild: "AB"[i], guild_id: g.guildId, pair: "created", device: "active", member: "pending" });
      const q = await hub.d1.members.prepare("SELECT member_id, public_key FROM device WHERE guild_id = ? AND device_id = ? AND revoked_at IS NULL").bind(g.guildId, row["device_id"] ?? "").all<{ member_id: string; public_key: ArrayBuffer }>();
      expect(q.results).toHaveLength(1);
      expect([await deviceIdFor(new Uint8Array(q.results[0]?.public_key ?? new ArrayBuffer(0))), q.results[0]?.member_id]).toEqual([row["device_id"], row["member_id"]]);
    }
    expect([j.guilds[0]?.["device_id"] !== j.guilds[1]?.["device_id"], await devices()]).toEqual([true, before + 2]);
    // B: pair A, pair B, then devices/me A, B; each signed by its own key; timestamps 13 digits, in the window, increasing per device.
    expect(sent.map((s) => `${s.method} ${new URL(s.url).pathname} ${s.headers["Kitguide-Guild"]} ${s.headers["Kitguide-Device"]}`)).toEqual(
      [[PAIR, a, 0], [PAIR, b, 1], [ME, a, 0], [ME, b, 1]].map(([p, g, i]) => `${p === PAIR ? "POST" : "GET"} ${p} ${(g as G).guildId} ${j.guilds[i as number]?.["device_id"]}`));
    for (const s of sent) expect([/^[0-9]{13}$/.test(s.headers[TS] ?? ""), Math.abs(Number(s.headers[TS]) - hub.now) <= CLOCK_WINDOW_MS]).toEqual([true, true]);
    for (const k of [0, 1]) expect(Number(sent[k + 2]?.headers[TS])).toBeGreaterThan(Number(sent[k]?.headers[TS]));
    expect(sent.map((s) => (s.body ? Object.keys(JSON.parse(s.body) as object) : s.init.body))).toEqual([["public_key", "pairing_code"], ["public_key", "pairing_code"], undefined, undefined]);
  });
  it("signing: a non-extractable Ed25519 key, only the raw public key exported (43 base64url chars), timestamps max(now, last + 1)", async () => {
    const [gen, exp] = [vi.spyOn(crypto.subtle, "generateKey"), vi.spyOn(crypto.subtle, "exportKey")];
    const d = await newDevice(newId());
    const pair = (await gen.mock.results[0]?.value) as { privateKey: { extractable: boolean } };
    expect([gen.mock.calls[0]?.[1], pair.privateKey.extractable, exp.mock.calls.map((c) => c[0]), /^[A-Za-z0-9_-]{43}$/.test(d.publicKey)]).toEqual([false, false, ["raw"], true]);
    [gen, exp].forEach((m) => m.mockRestore());
    const ts = [];
    for (const now of [hub.now, hub.now, hub.now - 5, hub.now + 9]) ts.push(Number((await d.signed("GET", ME, "", now)).headers["Kitguide-Timestamp"]));
    expect(ts.map((t) => t - hub.now)).toEqual([0, 1, 2, 9]);
  });
});
describe("C: a refusal ends the run at once (exit 1: step, status and the stable code; what was paired so far)", () => {
  it.each<[string, () => Promise<[Env, Fetch]>, number, object]>([
    ["a wrong code", async () => { const [a, b] = await two(); return [env({ ...a, code: newPairingCode() }, b), toHub()]; }, 0, R("A", "pair", 403, "pairing_invalid")],
    ["a code already used", async () => { const [a, b] = await two(); await run(ARGS, env(a, b), toHub()); return [env(a, b), toHub()]; }, 0, R("A", "pair", 403, "pairing_invalid")],
    ["a frozen guild", async () => { const [a, b] = await two(); await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", b.guildId); return [env(a, b), toHub()]; }, 1, R("B", "pair", 403, "guild_frozen")],
    ["an unknown guild", async () => [env(await guildWithCode(), synthetic()), toHub()], 1, R("B", "pair", 404, "guild_not_found")],
    ["another device id", async () => [env(synthetic(), synthetic()), reply(201, { ok: true, device_id: newId(), member_id: newId(), status: "pending" })], 0, R("A", "pair", 201, "device_id_mismatch")],
    ["a revoked device at devices/me (real hub, reply swapped)", async () => [env(...(await two())), toHub(undefined, (s, res) => (s.url.endsWith(ME) ? Response.json({ ok: true, device: { status: "revoked" } }) : res))], 2, R("A", "me", 200, "unexpected_shape")],
  ])("%s", async (_name, setup, paired, refused) => {
    const [e, fetch] = await setup();
    refusal(await run(ARGS, e, fetch), paired, refused);
  });
  // Exact shapes per route, a closed error list; else unexpected_shape, never echoed (not even the operator's code lower-cased).
  const [U, EC] = ["unexpected_shape", newPairingCode()];
  it.each<Row>([
    [fake(PAIR_OK), -1, {}], [fake({ ok: false, error: "pairing_invalid" }, 403), 0, R("A", "pair", 403, "pairing_invalid")],
    ...[...variants(PAIR_OK), { ...PAIR_OK, device_id: 7 }, { ...PAIR_OK, member_id: newId().toUpperCase() }, { ...PAIR_OK, status: "revoked" }, ME_OK].map((b): Row => [fake(b), 0, R("A", "pair", 201, U)]),
    [fake(PAIR_OK, 200), 0, R("A", "pair", 200, U)], [fake({ ok: false, error: "pairing_invalid" }), 0, R("A", "pair", 201, U)],
    ...[...variants(ME_OK), { ...ME_OK, device: { status: "active", x: 1 } }, { ...ME_OK, member: { status: "active", x: 1 } }, { ...ME_OK, device: { status: "revoked" } }, { ...ME_OK, device: ["active"] },
      { ...ME_OK, member: { status: "gone" } }, { ...ME_OK, member: { status: 1 } }, { ...ME_OK, member: null }, PAIR_OK].map((b): Row => [fake(PAIR_OK, 201, b), 2, R("A", "me", 200, U)]),
    [fake(PAIR_OK, 201, ME_OK, 201), 2, R("A", "me", 201, U)],
    ...[{ ok: false, error: "not_a_hub_code" }, { ok: true, error: "pairing_invalid" }, { ok: false, error: "pairing_invalid", x: 1 }, { error: "pairing_invalid" }, { ok: false, error: ["pairing_invalid"] }, { ok: false, error: EC.toLowerCase() }].map((b): Row => [fake(b, 403), 0, R("A", "pair", 403, U)]),
  ])("reply shape %#", async (fetch, paired, refused) => {
    needles.push(EC, EC.toLowerCase());
    const r = await run(ARGS, env({ ...synthetic(), code: EC }, synthetic()), fetch);
    if (paired < 0) expect([r.code, json(r).guilds.map((g) => g["member"])]).toEqual([EXIT.ok, ["active", "active"]]);
    else refusal(r, paired, refused);
  });
  it("a rate limit: after the client's failed pairs in one window, the next is 429 rate_limited; nothing retries", async () => {
    const [a, b] = await two();
    const wrong = env({ ...a, code: newPairingCode() }, b);
    for (let i = 0; i < LIMITS.pair.perClient; i++) refusal(await run(ARGS, wrong, toHub("198.51.100.250")), 0, R("A", "pair", 403, "pairing_invalid"));
    refusal(await run(ARGS, wrong, toHub("198.51.100.250")), 0, R("A", "pair", 429, "rate_limited"));
    expect(sent).toHaveLength(LIMITS.pair.perClient + 1);
  });
  it("a refused pair leaves its code unspent (the runbook's rule): once the guild is unfrozen the same codes pair", async () => {
    const [a, b] = await two();
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", a.guildId);
    refusal(await run(ARGS, env(a, b), toHub()), 0, R("A", "pair", 403, "guild_frozen"));
    await hub.raw("UPDATE guild SET status = 'active' WHERE guild_id = ?", a.guildId);
    expect((await run(ARGS, env(a, b), toHub())).code).toBe(EXIT.ok);
  });
});
describe("D and F: network, odd replies and sentinels: nothing from a reply is ever echoed", () => {
  const MARK = `Mk${randomAlnum(20)}`;
  const broken = () => new Response(new ReadableStream({ pull: (c) => c.error(new Error(MARK)) }), { status: 201 });
  it.each<[string, () => Promise<Response>]>([
    ["a thrown fetch", () => Promise.reject(new TypeError(`fetch failed ${MARK}`))],
    ["a timeout", () => Promise.reject(new DOMException(MARK, "TimeoutError"))],
    ["a refused redirect", () => Promise.reject(new TypeError(`redirect mode is set to error ${MARK}`))],
    ["a body that fails mid-read", async () => broken()],
  ])("%s: exit 2, only the word network", async (_n, fail) => {
    needles.push(MARK);
    const r = await run(ARGS, env(synthetic(), synthetic()), async (url, init) => (record(url, init), fail()));
    expect([r.code, json(r), r.err, sent.length]).toEqual([EXIT.network, { ok: false, phase: "pair", guilds: [], refused: R("A", "pair", "network") }, [], 1]);
  });
  it("F: a 3xx, an oversized reply and replies whose every field is a sentinel: exit 1, fixed shape, allowed keys only", async () => {
    const S = () => (needles.push(`Zq${randomAlnum(14)}`), needles.at(-1) ?? "");
    const [a, b] = [synthetic(), synthetic()];
    needles.push(a.guildId, b.guildId, a.code, b.code);
    for (const [status, body] of [[302, ""], [201, { ok: true, device_id: S(), pad: "x".repeat(4096) }], [201, { ok: S(), device_id: S(), member_id: S(), status: S(), error: S(), [S()]: S() }], [403, { ok: false, error: S() }], [500, S()]] as const) {
      const r = await run(ARGS, env(a, b), reply(status, body));
      expect([Object.keys(json(r)), json(r).refused]).toEqual([["ok", "phase", "guilds", "refused"], R("A", "pair", status, "unexpected_shape")]);
    }
  });
});
describe("E: usage and environment refused first (exit 64, no request, no value echoed)", () => {
  const C = newPairingCode();
  it.each<string[]>([
    [], ["--phase", "pair"], ["--base-url", HOST], ["--base-url", HOST, "--phase"], ["--base-url", HOST, "--phase", "share"], [`--base-url=${HOST}`, "--phase", "pair"],
    base("http://hub.invalid"), base("ftp://hub.invalid"), base(`https://${randomAlnum(8)}@hub.invalid`), base(`https://u:${randomAlnum(8)}@hub.invalid`), base("https://hub.invalid/v1"),
    base("https://hub.invalid/?"), base("https://hub.invalid?x=1"), base("https://hub.invalid#"), base("https://hub.invalid/#f"), base(C), base("https://:443"),
    [...ARGS, "--phase", "pair"], [...ARGS, "--verbose"], [...ARGS, `--code=${C}`], [...ARGS, "--code", C], [...ARGS, "--pairing-code", C], [...ARGS, C], [...ARGS, newId()],
    ...["https://hub.invalid/", "https://hub.invalid/.", "https://hub.invalid/%2e", "https:hub.invalid", "https:/hub.invalid", "https:///hub.invalid", "HTTPS://hub.invalid", "https://HUB.invalid",
      "https://%68ub.invalid", "https://2130706433", "https://127.0.0.1", "https://[::1]", "https://localhost", "https://hub", "https://hub.invalid.", "https://hub.invalid:443", "https://hub.invalid:08443",
      "https://hub.invalid:0", "https://hub.invalid:", "https://hub.invalid:99999", "https://-hub.invalid", "https://hub-.invalid", "https://h_b.invalid", "https://hub..invalid", "https://hüb.invalid",
      "https://hub.invalid\\x", " https://hub.invalid", "https://hub.invalid ", "https://hub.invalid\n", "https://hub.invalid\t", `https://${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.invalid`].map(base),
    [...ARGS, randomAlnum(40)], [...ARGS, `${randomAlnum(8)}.${randomAlnum(8)}.${randomAlnum(8)}`], ["--token", randomAlnum(12), ...ARGS],
  ])("argv %#", async (...argv) => {
    needles.push(...argv.filter((a) => !a.startsWith("--") && a !== HOST && a !== "pair"));
    const r = await run(argv, env(synthetic(), synthetic()));
    expect([r.code, r.out, sent.length, r.err.join("").includes("usage:")]).toEqual([EXIT.usage, [], 0, true]);
  });
  it.each(["https://hub.invalid", "https://hub.invalid:8443", "https://a.b-c.hub.invalid", "https://xn--bcher-kva.invalid"])("accepted origin %s is used exactly as given", (u) => expect(parseArgs(base(u))).toEqual({ origin: u, phase: "pair" }));
  const [g1, g2] = [synthetic(), synthetic()];
  it.each<[string, Env]>([
    ["HUB_REHEARSAL_GUILD_A", { HUB_REHEARSAL_GUILD_A: undefined }], ["HUB_REHEARSAL_GUILD_B", { HUB_REHEARSAL_GUILD_B: g2.guildId.toUpperCase() }],
    ["HUB_REHEARSAL_GUILD_A", { HUB_REHEARSAL_GUILD_A: g1.guildId.slice(1) }], ["HUB_REHEARSAL_PAIRING_CODE_A", { HUB_REHEARSAL_PAIRING_CODE_A: "" }],
    ["HUB_REHEARSAL_PAIRING_CODE_B", { HUB_REHEARSAL_PAIRING_CODE_B: undefined }], ["HUB_REHEARSAL_PAIRING_CODE_B", { HUB_REHEARSAL_PAIRING_CODE_B: `${g2.code}!` }],
    ["HUB_REHEARSAL_PAIRING_CODE_A", { HUB_REHEARSAL_PAIRING_CODE_A: randomAlnum(33) }], ["differ", { HUB_REHEARSAL_GUILD_B: g1.guildId }],
    ["CODE_A and HUB_REHEARSAL_PAIRING_CODE_B must differ", { HUB_REHEARSAL_PAIRING_CODE_B: g1.code.toLowerCase().replace(/-/g, " ") }],
  ])("env: %s", async (name, over) => {
    needles.push(g1.guildId, g2.guildId, g1.code, g2.code, ...Object.values(over).filter((v) => v !== undefined));
    const r = await run(ARGS, { ...env(g1, g2), ...over });
    expect([r.code, r.out, sent.length, r.err.join("").includes(name)]).toEqual([EXIT.usage, [], 0, true]);
  });
  // R-S1: a code is valid only if the pair route's own normalisePairingCode accepts it (after its 32-character cap); else exit 64, no fetch.
  it.each<[string, string]>([
    ["one character", "X"], ["11 characters", g1.code.replace(/-/g, "").slice(1)], ["13 characters", `${g1.code}7`], ["a letter outside Crockford", `I${g1.code.slice(1)}`],
    ["U outside Crockford", `${g1.code.slice(0, -1)}U`], ["valid once normalised, but over 32 characters", `${g1.code}${"-".repeat(19)}`],
  ])("a malformed pairing code (%s) is exit 64 and calls no fetch", async (_, code) => {
    let calls = 0;
    needles.push(g1.code, g2.code, code);
    const r = await run(ARGS, { ...env(g1, g2), HUB_REHEARSAL_PAIRING_CODE_A: code }, async () => (calls++, Promise.reject(new Error("unused"))));
    expect([r.code, r.out, calls, r.err.join("").includes("HUB_REHEARSAL_PAIRING_CODE_A")]).toEqual([EXIT.usage, [], 0, true]);
  });
  it("a code as typed (lower case, spaces) is accepted, as the pair route normalises it", async () => {
    const [a, b] = await two();
    const r = await run(ARGS, env({ ...a, code: a.code.toLowerCase().replace(/-/g, " ") }, b), toHub());
    expect([r.code, json(r).ok]).toEqual([EXIT.ok, true]);
  });
});
describe("G to J: memory only, never live, one phase, docs pinned by order and presence", () => {
  const read = (f: string) => readFileSync(join(ROOT, f), "utf8");
  it("G: neither source writes, opens, spawns or opens a socket, dumps the environment or imports more than the pinned modules", () => {
    const text = ["scripts/rehearsal-client.mjs", "scripts/rehearsal/signing.mjs"].map(read).join("\n");
    expect(text.match(/\b(writeFile|appendFile|createWriteStream|open|mkdir|mkdtemp|rename|copyFile|cp|unlink|rm|rmdir|symlink|truncate|spawn|exec|execFile|fork|homedir)(Sync)?\s*\(/g)).toBeNull();
    expect(text.match(/node:(fs|child_process|http|https|net|tls|dgram|os)\b|(stringify|keys|values|entries)\((process\.)?env\)|\.\.\.(process\.)?env\b|import\(/g)).toBeNull();
    expect(text.match(/from "[^"]+"/g)).toEqual(['from "node:url"', 'from "./rehearsal/signing.mjs"', 'from "../src/auth/invite.ts"', 'from "../src/db/tenant.ts"', 'from "../../src/auth/device-key.ts"']);
  });
  it("H and G: the spawned CLI (usage errors only, a no-network preload, no hub variables) exits 64 and leaves its working directory empty", async () => {
    const [cwd, code] = [tempDir(), newPairingCode()];
    needles.push(code);
    for (const args of [[], base("http://hub.invalid"), [...ARGS, "--code", code], ARGS]) {
      const child = spawn(process.execPath, ["--import", NO_NET, join(ROOT, "scripts/rehearsal-client.mjs"), ...args], { cwd, env: { PATH: process.env["PATH"] ?? "" } });
      const [out, err]: [Buffer[], Buffer[]] = [[], []];
      for (const [stream, into] of [[child.stdout, out], [child.stderr, err]] as const) stream.on("data", (b: Buffer) => into.push(b));
      const exit = await new Promise((resolve) => child.on("close", resolve));
      outputs.push(Buffer.concat(err).toString("utf8"));
      expect([exit, Buffer.concat(out).toString("utf8"), outputs.at(-1)?.includes("usage:")]).toEqual([EXIT.usage, "", true]);
    }
    expect(readdirSync(cwd)).toEqual([]);
  });
  it("I: PHASES is a table with exactly the one phase pair", () => expect(Object.keys(PHASES)).toEqual(["pair"]));
  it("J: the runbook subsection ends section 6, after Register /kit, names the script, variables and exits, and runs no wrangler", () => {
    const doc = read("docs/runbook.md");
    const six = doc.slice(doc.indexOf("## 6. First deploy, frozen"), doc.indexOf("## 7."));
    const at = six.indexOf("### Rehearsal client (operator)");
    const sub = six.slice(at);
    expect([at > six.indexOf("### Register `/kit` (operator)"), six.split("### Rehearsal client (operator)").length, sub.includes("wrangler"), scanText(sub, "docs/runbook.md")]).toEqual([true, 2, false, []]);
    for (const s of ["scripts/rehearsal-client.mjs", "--base-url https://<hub-host>", "--phase pair", "HUB_REHEARSAL_GUILD_A", "HUB_REHEARSAL_GUILD_B", "HUB_REHEARSAL_PAIRING_CODE_A",
      "HUB_REHEARSAL_PAIRING_CODE_B", "read -rs", "10 minutes", "memory", "unverified", "H-11", "rule 18", "`0`", "`1`", "`2`", "`64`"]) expect([s, sub.includes(s)]).toEqual([s, true]);
  });
  it("J: one MODULE line for this slice, after the hub-v-format-verify line and before the restore-replay entry, which stays last", () => {
    const lines = read("docs/MODULE.md").trimEnd().split("\n");
    const mine = lines.flatMap((l, i) => (l.startsWith("- 2026-12-11 (hub-h-rehearsal-pair): ") ? [i] : []));
    const prev = lines.findIndex((l) => l.includes("(hub-v-format-verify)"));
    const last = lines.findIndex((l) => /^- 2026-12-09 \(hub-h-restore-replay-entry\): /.test(l));
    expect([mine.length, prev < (mine[0] ?? -1), (mine[0] ?? 1e9) < last, last === lines.length - 1, lines[mine[0] ?? 0]?.includes("No rule changed.")]).toEqual([1, true, true, true, true]);
  });
});
