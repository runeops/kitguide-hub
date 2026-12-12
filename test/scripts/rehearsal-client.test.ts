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
import fixture from "../../formats/guildhub/v1/fixtures/valid/share.json" with { type: "json" };
import { CATALOG } from "../../src/validate/catalog.ts";
import { canonicalString, verifyEd25519 } from "../../src/auth/device-key.ts";
import { REFUSALS } from "../../scripts/rehearsal/forget.mjs";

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
    [], ["--phase", "pair"], ["--base-url", HOST], ["--base-url", HOST, "--phase"], ["--base-url", HOST, "--phase", "nope"], [`--base-url=${HOST}`, "--phase", "pair"],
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
    const text = ["scripts/rehearsal-client.mjs", "scripts/rehearsal/signing.mjs", "scripts/rehearsal/forget.mjs", "scripts/rehearsal/share.mjs"].map(read).join("\n");
    expect(text.match(/\b(writeFile|appendFile|createWriteStream|open|mkdir|mkdtemp|rename|copyFile|cp|unlink|rm|rmdir|symlink|truncate|spawn|exec|execFile|fork|homedir)(Sync)?\s*\(/g)).toBeNull();
    expect(text.match(/node:(fs|child_process|http|https|net|tls|dgram|os)\b|(stringify|keys|values|entries)\((process\.)?env\)|\.\.\.(process\.)?env\b|import\(/g)).toBeNull();
    expect(text.match(/from "[^"]+"/g)).toEqual(['from "node:url"', 'from "./rehearsal/signing.mjs"', 'from "./rehearsal/forget.mjs"', 'from "./rehearsal/share.mjs"', 'from "../src/auth/invite.ts"', 'from "../src/db/tenant.ts"', 'from "../../src/auth/device-key.ts"', 'from "../../formats/guildhub/v1/fixtures/valid/share.json"', 'from "../../src/validate/catalog.ts"', 'from "../../src/validate/envelope.ts"']);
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
  it("I: PHASES is a table with exactly the phases pair, share, tenancy and forget", () => expect(Object.keys(PHASES)).toEqual(["pair", "share", "tenancy", "forget"]));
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

// ---- S5: phase share (scripts/rehearsal/share.mjs): pair, then per guild grant, upload the synthetic fixture, GET /v1/me, the matrix ----
const SHARE = ["--base-url", HOST, "--phase", "share"];
const [GRANT, UPLOAD, MINE, MATRIX, KIND, U] = ["/v1/consent/grant", "/v1/upload", "/v1/me", "/v1/guild/addons", "addons.inventory", "unexpected_shape"];
const STEPS: Record<string, [string, number]> = { [GRANT]: ["grant", 0], [UPLOAD]: ["upload", 1], [MINE]: ["mine", 2], [MATRIX]: ["matrix", 3] };
const [CV, SV, T] = [CATALOG.catalog_version, CATALOG.sections.find((s) => s.consent_group === KIND)?.section_version ?? 0, Date.UTC(2027, 0, 1)];
const stamp = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ENTRIES = fixture.sections[0]?.entries ?? [];
const [KEYS, WORDS] = [["guild", "guild_id", "device_id", "member_id", "pair", "device", "member", "consent", "upload", "mine", "matrix"], { consent: "granted", upload: "stored", mine: "ok", matrix: "self_listed" }];
/** A guild whose invite-enrolled member the test approves in D1 (as an owner who logged in is active), with its pairing code; `again` logs that member in again for a fresh code. */
async function activeWithCode() {
  const [g, user] = [await seedGuild(hub), fakeSnowflake()];
  const login = async (inviteCode?: string) => {
    const s = await startFlow(hub, g.guildId, inviteCode === undefined ? {} : { inviteCode });
    const cb = await hub.call(callbackRequest({ code: hub.idp.consent(user, "identify").code, state: s.state }, s.cookie));
    const code = String(((await cb.json()) as Record<string, unknown>)["pairing_code"]);
    return (needles.push(code), code);
  };
  const code = await login((await createInvite(hub, g)).code);
  await hub.raw("UPDATE member SET status = 'active' WHERE guild_id = ?", g.guildId);
  return { ...g, code, again: () => login() };
}
const active2 = async () => [await activeWithCode(), await activeWithCode()] as const;
const CELL = { kind: KIND, consent_group: KIND, catalog_version: CV, section_version: SV, audience: "guild", source: "addon_files", confidence: "verified", observed_at: stamp(T), age_ms: 5000, received_at: T, refreshed_at: T, stale_band: "fresh", expires_at: T + 1, data: { entries: ENTRIES } };
const CONSENT = { consent_group: KIND, audience: "guild", catalog_version: CV, section_version: SV, granted_at: T };
const [UP, SH] = [{ kind: KIND, result: "stored", expires_at: T }, { member_id: newId(), is_self: true, sections: [CELL] }];
const OK: Record<string, Record<string, unknown>> = {
  [GRANT]: { ok: true, ...CONSENT }, [UPLOAD]: { ok: true, received_at: T, sections: [UP] }, [MATRIX]: { ok: true, served_at: T, viewer: { role: "member" }, sharers: [SH] },
  [MINE]: { ok: true, served_at: T, member: { status: "active", role: "member" }, discord_linked: false, sections: [CELL], consents: [CONSENT], contact: [] },
};
/** A stand-in hub for share: pair and devices/me as S4's fake, every new route its OK reply unless `over` names its path. */
const shareFake = (over: Record<string, [number, unknown]> = {}): Fetch => async (url, init) => {
  const [s, p] = [record(url, init), new URL(url).pathname];
  const [status, body] = over[p] ?? (p === PAIR ? [201, PAIR_OK] : [200, p === ME ? ME_OK : OK[p]]);
  return new Response(typeof body === "string" ? body : JSON.stringify(body).replaceAll("@dev", s.headers["Kitguide-Device"] ?? ""), { status });
};
/** A nested level's variants: each key dropped, one extra key. */
const inner = (o: Record<string, unknown>) => [...Object.keys(o).map((k) => Object.fromEntries(Object.entries(o).filter(([x]) => x !== k))), { ...o, extra: 1 }];
const rowsOf = (r: Run) => json(r).guilds.map((g) => Object.keys(g).length);
/** Every leaf of `o` swapped, one at a time, for a value of another type (a number for a string, a string for a number, 1 for a boolean, 0 for null). */
const leaves = (o: unknown): unknown[] => (o !== null && typeof o === "object" ? Object.entries(o).flatMap(([k, v]) => leaves(v).map((w) => (Array.isArray(o) ? Object.assign([...o], { [k]: w }) : { ...o, [k]: w })))
  : [typeof o === "number" ? String(o) : typeof o === "string" ? 7 : typeof o === "boolean" ? 1 : 0]);
const CT = { kind: "linked_role", opted_in_at: T, stopped_at: null };
describe("S5 A to C: --phase share through the real handle()", () => {
  it("A and B: exit 0, the rows gain the four words, the hub's rows agree; requests in order, each signed by its own guild's device, bodies exact", async () => {
    const [a, b] = await active2();
    const r = await run(SHARE, env(a, b), toHub());
    const j = json(r);
    expect([r.code, r.err, j.ok, j.phase]).toEqual([EXIT.ok, [], true, "share"]);
    for (const [i, g] of [a, b].entries()) {
      const row = j.guilds[i] ?? {};
      expect([Object.keys(row), row]).toEqual([KEYS, expect.objectContaining({ guild: "AB"[i], guild_id: g.guildId, pair: "created", device: "active", member: "active", ...WORDS })]);
      const m = [g.guildId, row["member_id"] ?? ""];
      expect([await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND member_id = ? AND consent_group = ? AND catalog_version = ? AND section_version = ? AND revoked_at IS NULL", ...m, KIND, CV, SV),
        await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ? AND member_id = ? AND kind = ?", ...m, KIND), await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g.guildId)]).toEqual([1, 1, 1]);
      const seen = (await (await hub.signed(g.owner.device, g.guildId, "GET", MATRIX)).json()) as { sharers: { member_id: string; is_self: boolean }[] };
      expect(seen.sharers.map((s) => [s.member_id, s.is_self])).toEqual([[row["member_id"], false]]); // the owner sees the one sharer, not as self
    }
    const dev = (i: number) => j.guilds[i]?.["device_id"];
    const order: [string, number][] = [[PAIR, 0], [PAIR, 1], [ME, 0], [ME, 1], ...[0, 1].flatMap((i) => [GRANT, UPLOAD, MINE, MATRIX].map((p): [string, number] => [p, i]))];
    expect(sent.map((s) => `${s.method} ${new URL(s.url).pathname} ${s.headers["Kitguide-Guild"]} ${s.headers["Kitguide-Device"]}`)).toEqual(
      order.map(([p, i]) => `${[ME, MINE, MATRIX].includes(p) ? "GET" : "POST"} ${p} ${[a, b][i]?.guildId} ${dev(i)}`));
    for (const i of [0, 1]) {
      const ts = sent.filter((s) => s.headers["Kitguide-Device"] === dev(i)).map((s) => s.headers[TS] ?? "");
      expect([ts.length, ts.every((t) => /^[0-9]{13}$/.test(t)), ts.every((t, k) => k === 0 || Number(t) > Number(ts[k - 1]))]).toEqual([6, true, true]);
    }
    const body = JSON.stringify({ ...fixture, generated_at: stamp(hub.now - 1000), sections: fixture.sections.map((s) => ({ ...s, observed_at: stamp(hub.now - 5000) })) });
    const grant = JSON.stringify({ consent_group: KIND, catalog_version: CV, section_version: SV });
    expect(sent.slice(4).map((s) => s.init.body)).toEqual([grant, body, undefined, undefined, grant, body, undefined, undefined]);
    expect([/"generated_at":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"/.test(body), body.includes(fixture.generated_at)]).toEqual([true, false]);
  });
  it("C: the fixture's own stamps would be refused future_stamp at this clock; the reset lets the upload through; the fixture is unchanged", async () => {
    const [file, t0] = [readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8"), hub.now];
    hub.now = Date.parse(fixture.generated_at) - 86_400_000;
    try {
      const [a, b] = await active2();
      expect((await hub.signed(a.owner.device, a.guildId, "POST", GRANT, { consent_group: KIND, catalog_version: CV, section_version: SV })).status).toBe(200);
      const raw = await hub.signed(a.owner.device, a.guildId, "POST", UPLOAD, fixture);
      expect([raw.status, await raw.json()]).toEqual([422, { ok: false, error: "future_stamp" }]);
      const r = await run(SHARE, env(a, b), toHub());
      expect([r.code, json(r).guilds.map((g) => g["upload"])]).toEqual([EXIT.ok, ["stored", "stored"]]);
    } finally { hub.now = t0; }
    expect([fixture, readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")]).toEqual([JSON.parse(file), file]);
  });
  it("C: the grant body and the grant check follow the catalog's versions, never a literal", async () => {
    vi.resetModules();
    vi.doMock("../../src/validate/catalog.ts", () => ({ CATALOG: { ...CATALOG, catalog_version: CV + 6, sections: CATALOG.sections.map((s) => ({ ...s, section_version: s.section_version + 4 })) } }));
    const m = await import("../../scripts/rehearsal/share.mjs");
    vi.doUnmock("../../src/validate/catalog.ts");
    const exact = (v: Record<string, unknown>, k: string) => Object.keys(v).sort().join() === k;
    expect([m.grantBody(), m.shapes(exact, /^/)["grant"]?.({ ...OK[GRANT], catalog_version: CV + 6, section_version: SV + 4 }), m.shapes(exact, /^/)["grant"]?.(OK[GRANT])]).toEqual([{ consent_group: KIND, catalog_version: CV + 6, section_version: SV + 4 }, true, false]);
  });
});
describe("S5 D: a refusal stops the share run at once (exit 1: step, status, stable code; what completed; no retry)", () => {
  it.each<[string, () => Promise<[Env, Fetch]>, number, number[], object]>([
    ["a pending (invite-enrolled, unapproved) member, at the grant", async () => [env(...(await two())), toHub()], 5, [7, 7], R("A", "grant", 403, "member_pending")],
    ["uploads frozen on the hub", async () => ((hub.uploadFreeze = "on"), [env(...(await active2())), toHub()]), 6, [8, 7], R("A", "upload", 503, "upload_frozen")],
    ["an upload without a grant (the grant answered by a stand-in)", async () => { const f = toHub(); return [env(...(await active2())), async (u, i) => (u.endsWith(GRANT) ? (record(u, i), Response.json(OK[GRANT])) : f(u, i))]; }, 6, [8, 7], R("A", "upload", 403, "consent_required")],
    ["a second run by the same members within 15 minutes", async () => {
      const [a, b] = await active2();
      expect((await run(SHARE, env(a, b), toHub())).code).toBe(EXIT.ok);
      return [env({ ...a, code: await a.again() }, { ...b, code: await b.again() }), toHub()];
    }, 6, [8, 7], R("A", "upload", 429, "upload_throttled")],
    ["guild B frozen after A shared", async () => {
      const [[a, b], f] = [await active2(), toHub()];
      let n = 0;
      return [env(a, b), async (u, i) => (++n === 9 && (await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", b.guildId)), f(u, i))];
    }, 9, [11, 7], R("B", "grant", 403, "guild_frozen")],
  ])("%s", async (_name, setup, requests, rows, refused) => {
    const [e, fetch] = await setup();
    const from = sent.length;
    const r = await run(SHARE, e, fetch);
    hub.uploadFreeze = "off";
    refusal(r, 2, refused);
    expect([sent.length - from, rowsOf(r)]).toEqual([requests, rows]);
  });
});
describe("S5 D (R-H2): each step's word is recorded as soon as it returns", () => {
  it.each([0, 1].flatMap((gi) => [GRANT, UPLOAD, MINE, MATRIX].map((p) => [gi, p] as const)))("refused at guild %i's %s: earlier steps reported, none after", async (gi, p) => {
    const [g, f, [step, k]] = [[synthetic(), synthetic()] as const, shareFake(), STEPS[p] ?? ["", -1]];
    const hit = (u: string, i: RequestInit) => new URL(u).pathname === p && (i.headers as Record<string, string>)["Kitguide-Guild"] === g[gi]?.guildId;
    const r = await run(SHARE, env(...g), async (u, i) => (hit(u, i) ? (record(u, i), Response.json({ ok: false, error: "bad_request" }, { status: 400 })) : f(u, i)));
    const done = Object.fromEntries(Object.entries(WORDS).slice(0, k));
    refusal(r, 2, R("AB"[gi] ?? "", step, 400, "bad_request"));
    expect([sent.length, json(r).guilds.map((x) => Object.fromEntries(Object.entries(x).slice(7)))]).toEqual([4 + gi * 4 + k + 1, gi === 0 ? [done, {}] : [WORDS, done]]);
  });
});
describe("S5 E and F: exact reply shapes and the nine new codes; anything else is unexpected_shape, never echoed", () => {
  const SENT: string[] = [];
  const Z = () => (SENT.push(`Zq${randomAlnum(14)}`), SENT.at(-1) ?? "");
  const at = (p: string, o: object) => ({ ...OK[p], ...o });
  const cells = [...inner(CELL), ...inner(CELL.data).map((data) => ({ ...CELL, data })), ...["kind", "source", "confidence"].map((k) => ({ ...CELL, [k]: Z() })), { ...CELL, age_ms: 1.5 }, { ...CELL, age_ms: "5" },
    { ...CELL, data: { entries: [...ENTRIES].reverse() } }, { ...CELL, data: { entries: ENTRIES.slice(1) } }, { ...CELL, data: { entries: Z() } }, { ...CELL, data: null }, null, [CELL],
    ...[{ audience: "hub" }, { stale_band: "old" }, { observed_at: "2027-01-01T00:00:00+00:00" }, { catalog_version: CV + 1 }, { section_version: SV + 1 }, { consent_group: Z() }, { age_ms: -1 }, { expires_at: 2 ** 53 }, { received_at: 0 }, { refreshed_at: Date.UTC(2025, 11, 31) }, { observed_at: "2027-02-30T00:00:00Z" }].map((o) => ({ ...CELL, ...o })),
    ...ENTRIES.flatMap((e, i) => [...inner(e), { ...e, managed: null }, { ...e, unknown_reason: "x" }, { ...e, version: "1 2" }, { ...e, version: "v".repeat(33) },
      { ...e, version: e.version === null ? "1.0" : null }, { ...e, forever_compatible: e.forever_compatible === null ? true : null }].map((x) => ({ ...CELL, data: { entries: ENTRIES.map((y, k) => (k === i ? x : y)) } })))];
  const lists = (p: string, k: string, el: unknown, els: unknown[]) => [[], [el, el], "x", null, ...els.map((e) => [e])].map((v) => at(p, { [k]: v }));
  type Case = [string, number, unknown, string?];
  const shapesFor = (p: string, other: string, nested: object[]) => [...variants(OK[p] ?? {}), ...leaves(OK[p]), ...nested, OK[other]].map((b): Case => [p, 200, b]).concat([[p, 201, OK[p]]]);
  it.each<Case>([
    ...shapesFor(GRANT, UPLOAD, [at(GRANT, { consent_group: Z() }), at(GRANT, { catalog_version: CV + 1 }), at(GRANT, { section_version: SV + 1 }), ...[{ audience: "self" }, { granted_at: -1 }, { granted_at: 1.5 }, { granted_at: 2 ** 53 }].map((o) => at(GRANT, o))]),
    ...shapesFor(UPLOAD, GRANT, [...lists(UPLOAD, "sections", UP, [...inner(UP), { ...UP, result: Z() }, { ...UP, result: ["stored"] }, { ...UP, kind: Z() }, { ...UP, expires_at: 1.5 }]), at(UPLOAD, { received_at: -1 })]),
    ...shapesFor(MINE, MATRIX, [...inner(OK[MINE]?.["member"] as Record<string, unknown>).map((member) => at(MINE, { member })), at(MINE, { member: { status: "pending", role: "member" } }), at(MINE, { member: null }),
      at(MINE, { member: { status: "active", role: "admin" } }), at(MINE, { served_at: -1 }), ...[...inner(CT), ...leaves(CT), { ...CT, kind: "email" }, { ...CT, stopped_at: -1 }, null].map((c) => at(MINE, { contact: [c] })), at(MINE, { contact: {} }),
      ...lists(MINE, "consents", CONSENT, [...inner(CONSENT), { ...CONSENT, consent_group: Z() }, { ...CONSENT, audience: "hub" }, { ...CONSENT, catalog_version: CV + 1 }, { ...CONSENT, granted_at: -1 }]), ...lists(MINE, "sections", CELL, cells)]),
    ...shapesFor(MATRIX, MINE, [...inner({ role: "member" }).map((viewer) => at(MATRIX, { viewer })), at(MATRIX, { viewer: null }), at(MATRIX, { viewer: { role: "admin" } }), at(MATRIX, { served_at: 1.5 }),
      ...lists(MATRIX, "sharers", SH, [...inner(SH), { ...SH, is_self: false }, { ...SH, is_self: "true" }, { ...SH, member_id: SH.member_id.toUpperCase() }, { ...SH, member_id: SH.member_id.slice(1) },
        ...[[], [CELL, CELL], ...cells.map((c) => [c])].map((sections) => ({ ...SH, sections }))])]),
    ...([[GRANT, 403, "member_pending"], [GRANT, 422, "unknown_consent_group"], [GRANT, 409, "consent_version_mismatch"], [UPLOAD, 403, "consent_required"], [UPLOAD, 429, "upload_throttled"],
      [UPLOAD, 503, "upload_frozen"], [UPLOAD, 422, "implausible_stamp"], [UPLOAD, 422, "future_stamp"], [MATRIX, 500, "matrix_too_large"], [MINE, 403, "member_pending"]] as const).map(([p, s, e]): Case => [p, s, { ok: false, error: e }, e]),
    [UPLOAD, 422, { ok: false, error: "invalid_share", reasons: [Z()] }], [GRANT, 403, { ok: false, error: Z() }], [UPLOAD, 503, { ok: true, error: "upload_frozen" }],
    [MINE, 403, { ok: false, error: "member_pending", x: 1 }], [MATRIX, 500, { ok: false, error: Z().toLowerCase() }], [MATRIX, 500, { ok: false, error: "MATRIX_TOO_LARGE" }],
  ])("%s %d reply %#", async (p, status, body, error = U) => {
    needles.push(...SENT, ...SENT.map((s) => s.toLowerCase()));
    const [step, k] = STEPS[p] ?? ["", -1];
    const r = await run(SHARE, env(synthetic(), synthetic()), shareFake({ [p]: [status, body] }));
    refusal(r, 2, R("A", step, status, error));
    expect(sent.length).toBe(5 + k); // the run stops at the first refusal: no retry, no later step
  });
  it("F: sentinels in every reply leaf the client does not pin, and in the codes: exit 0, only ids and the fixed words reach the output", async () => {
    const S = () => (needles.push(`Zq${randomAlnum(14)}`), needles.at(-1) ?? "");
    const N = () => (needles.push(String(T + 1 + Math.floor(Math.random() * 1e9))), Number(needles.at(-1)));
    const [a, b, O] = [synthetic(), synthetic(), () => (needles.push(stamp(N())), needles.at(-1) ?? "")];
    needles.push(a.code, b.code, ...ENTRIES.flatMap((e) => Object.values(e)).filter((v): v is string => typeof v === "string"));
    const cell = { ...CELL, observed_at: O(), age_ms: N(), received_at: N(), refreshed_at: N(), expires_at: N(), stale_band: "aging", data: { entries: ENTRIES.map((e) => (typeof e.version === "string" ? { ...e, version: S() } : e)) } };
    const r = await run(SHARE, env(a, b), shareFake({
      [GRANT]: [200, { ...OK[GRANT], granted_at: N() }], [UPLOAD]: [200, { ok: true, received_at: N(), sections: [{ kind: KIND, result: "kept_newer", expires_at: N() }] }],
      [MINE]: [200, { ok: true, served_at: N(), member: { status: "active", role: "officer" }, discord_linked: true, sections: [cell], consents: [{ ...CONSENT, granted_at: N() }], contact: [{ kind: "board", opted_in_at: N(), stopped_at: N() }] }],
      [MATRIX]: [200, { ok: true, served_at: N(), viewer: { role: "owner" }, sharers: [{ member_id: (needles.push(newId()), needles.at(-1)), is_self: true, sections: [cell] }] }],
    }));
    expect([r.code, r.err, Object.keys(json(r)), json(r).guilds.map((g) => [Object.keys(g), g["consent"], g["upload"], g["mine"], g["matrix"]])]).toEqual(
      [EXIT.ok, [], ["ok", "phase", "guilds"], [0, 1].map(() => [KEYS, "granted", "kept_newer", "ok", "self_listed"])]);
  });
});
describe("S5 I and J: the share phase is accepted; docs pinned by order and presence", () => {
  const read = (f: string) => readFileSync(join(ROOT, f), "utf8");
  it("I: parseArgs accepts --phase share and nothing else changes", () => expect([parseArgs(SHARE), parseArgs(ARGS)]).toEqual([{ origin: HOST, phase: "share" }, { origin: HOST, phase: "pair" }]));
  it("J: the runbook's share paragraph ends the Rehearsal client subsection and names the phase, fresh codes, active members, unfrozen uploads, the slot and the words", () => {
    const doc = read("docs/runbook.md");
    const sub = doc.slice(doc.indexOf("### Rehearsal client (operator)"), doc.indexOf("## 7."));
    const para = sub.slice(sub.indexOf("`--phase share`"));
    expect([sub.trimEnd().lastIndexOf("\n\n") < sub.indexOf("`--phase share`"), para.includes("wrangler"), scanText(para, "docs/runbook.md")]).toEqual([true, false, []]);
    for (const s of ["`--phase share`", "fresh", "spent", "active", "unfrozen", "15 minutes", "`upload_throttled`", "`granted`", "`stored`", "`kept_newer`", "`ok`", "`self_listed`", "unverified", "H-11"]) expect([s, para.includes(s)]).toEqual([s, true]);
  });
  it("J: one MODULE line for share, after the hub-h-rehearsal-pair line and before the restore-replay entry, which stays last", () => {
    const lines = read("docs/MODULE.md").trimEnd().split("\n");
    const mine = lines.flatMap((l, i) => (l.startsWith("- 2026-12-11 (hub-h-rehearsal-share): ") ? [i] : []));
    const prev = lines.findIndex((l) => l.startsWith("- 2026-12-11 (hub-h-rehearsal-pair): "));
    const last = lines.findIndex((l) => /^- 2026-12-09 \(hub-h-restore-replay-entry\): /.test(l));
    expect([mine.length, prev >= 0 && prev < (mine[0] ?? -1), (mine[0] ?? 1e9) < last, last === lines.length - 1, ...["operator", "memory", "H-11", "No rule changed."].map((s) => lines[mine[0] ?? 0]?.includes(s))])
      .toEqual([1, true, true, true, true, true, true, true]);
  });
});

// ---- S6: phases tenancy and forget (scripts/rehearsal/forget.mjs): cross-tenant and replay refusals, B's forget, A unchanged ----
const [TEN, FGT, FORGET] = [["--base-url", HOST, "--phase", "tenancy"], ["--base-url", HOST, "--phase", "forget"], "/v1/me/forget"];
type Step = [step: string, guild: string, method: string, path: string, header: string, status: number];
type Ev = Out & { at: string; checks: { check: string; guild: string; result: string }[] };
const REF: Record<string, string> = REFUSALS;
const other = (x: string) => (x === "A" ? "B" : "A");
/** The 29 requests of a forget run in order (a tenancy run is the first 22): step, guild, method, path, the guild its header names, status. */
const PLAN: Step[] = [
  ["pair", "A", "POST", PAIR, "A", 201], ["pair", "B", "POST", PAIR, "B", 201], ["me", "A", "GET", ME, "A", 200], ["me", "B", "GET", ME, "B", 200],
  ...["A", "B"].flatMap((x): Step[] => [["grant", x, "POST", GRANT, x, 200], ["upload", x, "POST", UPLOAD, x, 200], ["mine", x, "GET", MINE, x, 200], ["matrix", x, "GET", MATRIX, x, 200]]),
  ...["A", "B"].flatMap((x): Step[] => [["cross_me", x, "GET", MINE, other(x), 401], ["cross_matrix", x, "GET", MATRIX, other(x), 401], ["grant", x, "POST", GRANT, x, 200], ["replay", x, "POST", GRANT, x, 401], ["matrix", x, "GET", MATRIX, x, 200]]),
  ["forget", "B", "POST", FORGET, "B", 200], ["gone_me", "B", "GET", MINE, "B", 401], ["gone_matrix", "B", "GET", MATRIX, "B", 401], ["gone_device", "B", "GET", ME, "B", 401], ["gone_forget", "B", "POST", FORGET, "B", 401],
  ["mine", "A", "GET", MINE, "A", 200], ["matrix", "A", "GET", MATRIX, "A", 200],
];
/** The first n steps passed, then (if given) one refused step. */
const checks = (n: number, fail?: Step) => [...PLAN.slice(0, n).map(([check, guild]) => ({ check, guild, result: "pass" })), ...(fail ? [{ check: fail[0], guild: fail[1], result: "fail" }] : [])];
const RECEIPT = { ok: true, kind: "self_forget", receipt_id: newId(), at: T };
const MAT = { ...OK[MATRIX], sharers: [{ ...SH, member_id: PAIR_OK.member_id }] };
/** Each path's success reply on the stand-in (the matrix lists the pair row's member). */
const WIN: Record<string, [number, unknown]> = { [PAIR]: [201, PAIR_OK], [ME]: [200, ME_OK], [MATRIX]: [200, MAT], [FORGET]: [200, RECEIPT], [GRANT]: [200, OK[GRANT]], [UPLOAD]: [200, OK[UPLOAD]], [MINE]: [200, OK[MINE]] };
/** A scripted stand-in hub: request n gets `over[n]`, else its PLAN step's exact reply (a refusal step 401 and its code); "@dev" becomes the signer's device id. */
const planFake = (over: Record<number, [number, unknown]> = {}): Fetch => {
  let n = 0;
  return async (url, init) => {
    const [s, [step, , , path]] = [record(url, init), PLAN[n] ?? ["", "", "", "", "", 0]];
    const [status, body] = over[n++] ?? (step in REF ? [401, { ok: false, error: REF[step] }] : (WIN[path] ?? [500, ""]));
    return new Response(JSON.stringify(body).replaceAll("@dev", s.headers["Kitguide-Device"] ?? ""), { status });
  };
};
describe("S6 A to C: --phase tenancy and --phase forget through the real handle()", () => {
  const rows = (g: string, m = "") => Promise.all(["member", "device", "consent", "section"].map((t) => hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ? AND member_id = ?`, g, m)));
  it("A: tenancy exits 0 with one object: S5's rows, at from the clock and the 22 checks; each member still has one member, device, consent and section row", async () => {
    const [a, b] = await active2();
    const r = await run(TEN, env(a, b), toHub());
    const j = json(r) as Ev;
    expect([r.code, r.err, Object.keys(j), j.phase, j.at, j.checks, j.guilds.map((g) => Object.keys(g))]).toEqual([EXIT.ok, [], ["ok", "phase", "guilds", "at", "checks"], "tenancy", new Date(hub.now).toISOString(), checks(22), [KEYS, KEYS]]);
    for (const [i, g] of [a, b].entries()) expect(await rows(g.guildId, j.guilds[i]?.["member_id"])).toEqual([1, 1, 1, 1]);
  });
  it("B and C: forget exits 0 with 29 checks; B's rows are gone, A's stay; forget_log requested then completed; requests as planned, the replay byte-identical", async () => {
    const [a, b] = await active2();
    const r = await run(FGT, env(a, b), toHub());
    const j = json(r) as Ev;
    const [dev, gid] = [(x: string) => j.guilds["AB".indexOf(x)]?.["device_id"], (x: string) => (x === "A" ? a : b).guildId];
    expect([r.code, r.err, Object.keys(j), j.checks]).toEqual([EXIT.ok, [], ["ok", "phase", "guilds", "at", "checks"], checks(29)]);
    expect([await rows(b.guildId, j.guilds[1]?.["member_id"]), await rows(a.guildId, j.guilds[0]?.["member_id"])]).toEqual([[0, 0, 0, 0], [1, 1, 1, 1]]);
    const log = (await hub.d1.forgetLog.prepare("SELECT receipt_id, action FROM forget_event ORDER BY event_id DESC LIMIT 2").all<{ receipt_id: string; action: string }>()).results;
    needles.push(...log.map((e) => e.receipt_id)); // the receipt id never reaches any output
    expect(log.map((e) => e.action)).toEqual(["completed", "requested"]);
    expect(sent.map((s) => `${s.method} ${new URL(s.url).pathname} ${s.headers["Kitguide-Guild"]} ${s.headers["Kitguide-Device"]}`)).toEqual(PLAN.map(([, x, m, p, y]) => `${m} ${p} ${gid(y)} ${dev(x)}`));
    expect([sent[22]?.body, sent[26]?.body, ...[15, 20].map((k) => [sent[k]?.headers, sent[k]?.body])]).toEqual(["{}", "{}", ...[14, 19].map((k) => [sent[k]?.headers, sent[k]?.body])]);
    for (const x of "AB") {
      const ts = sent.filter((s, k) => ![15, 20].includes(k) && s.headers["Kitguide-Device"] === dev(x)).map((s) => Number(s.headers[TS]));
      expect([ts.length, ts.every((t, k) => k === 0 || t > (ts[k - 1] ?? t))]).toEqual([x === "A" ? 12 : 15, true]);
    }
  });
  it("C: signed() over another guild names it in the header and the signed string, by this device's own key; the default stays the device's guild", async () => {
    const [g1, g2, empty] = [newId(), newId(), Buffer.from(await crypto.subtle.digest("SHA-256", new Uint8Array())).toString("hex")];
    const d = await newDevice(g1);
    const ok = (s: { headers: Record<string, string> }, guildId: string) => verifyEd25519(Buffer.from(d.publicKey, "base64url"), Buffer.from(s.headers["Kitguide-Signature"] ?? "", "base64"),
      canonicalString({ method: "GET", path: MINE, timestamp: s.headers[TS] ?? "", guildId, deviceId: d.deviceId, bodySha256Hex: empty }));
    const [x, y] = [await d.signed("GET", MINE, "", hub.now, g2), await d.signed("GET", MINE, "", hub.now)];
    expect([x.headers["Kitguide-Guild"], x.headers["Kitguide-Device"], await ok(x, g2), await ok(x, g1), y.headers["Kitguide-Guild"], await ok(y, g1)]).toEqual([g2, d.deviceId, true, false, g1, true]);
  });
});
describe("S6 D to F: every tenancy and forget step refused (scripted stand-in hub), the receipt and the own-member check", () => {
  const g = [synthetic(), synthetic()] as const;
  it("the stand-in as scripted passes all 29 steps in the client's order", async () => {
    const r = await run(FGT, env(...g), planFake());
    expect([r.code, (json(r) as Ev).checks, sent.map((s) => `${s.method} ${new URL(s.url).pathname}`)]).toEqual([EXIT.ok, checks(29), PLAN.map((p) => `${p[2]} ${p[3]}`)]);
  });
  type Row6 = [number, number, unknown, string];
  it.each<Row6>([
    ...PLAN.flatMap((p, i): Row6[] => (i < 12 ? [] : [[i, 200, { ok: true }, U], [i, 401, { ok: false, error: "auth_stale" }, p[5] === 200 ? "auth_stale" : U], [i, 401, { ok: false, error: "auth_invalid", x: 1 }, U],
      ...(p[5] === 401 ? [[i, 200, WIN[p[3]]?.[1], U] as Row6] : [])])),
    ...[...variants(RECEIPT), { ...RECEIPT, member_id: PAIR_OK.member_id }, { ...RECEIPT, kind: "member_remove" }, { ...RECEIPT, receipt_id: RECEIPT.receipt_id.toUpperCase() }, { ...RECEIPT, receipt_id: RECEIPT.receipt_id.slice(1) },
      ...[1.5, -1, "1", 2 ** 53].map((at) => ({ ...RECEIPT, at })), OK[GRANT], OK[MINE], MAT, ME_OK].map((b): Row6 => [22, 200, b, U]),
    ...["@dev", PAIR_OK.member_id, g[1].guildId].map((receipt_id): Row6 => [22, 200, { ...RECEIPT, receipt_id }, "receipt_names_member"]),
    ...[16, 21, 28].map((i): Row6 => [i, 200, { ...MAT, sharers: [{ ...SH, member_id: newId() }] }, "foreign_member"]),
  ])("request %i answered %i (%#): exit 1, nothing after it, both rows, the earlier passes and one fail", async (i, status, body, error) => {
    const p = PLAN[i] as Step;
    const r = await run(FGT, env(...g), planFake({ [i]: [status, body] }));
    refusal(r, 2, R(p[1], p[0], status, error));
    expect([sent.length, Object.keys(json(r)), (json(r) as Ev).checks]).toEqual([i + 1, ["ok", "phase", "guilds", "at", "checks", "refused"], checks(i, p)]);
  });
  it("F: a sentinel receipt id and time and the codes never reach the output; ids only in the guild rows; checks hold step words and labels only", async () => {
    const [a, b, rid] = [synthetic(), synthetic(), newId()];
    needles.push(a.code, b.code, rid, String(T + 7));
    const r = await run(FGT, env(a, b), planFake({ 22: [200, { ...RECEIPT, receipt_id: rid, at: T + 7 }] }));
    const j = json(r) as Ev;
    const rest = JSON.stringify({ ...j, guilds: [] });
    expect([r.code, r.err, j.checks, [a.guildId, b.guildId, PAIR_OK.member_id].filter((v) => rest.includes(v)), j.guilds.map((x) => Object.keys(x))]).toEqual([EXIT.ok, [], checks(29), [], [KEYS, KEYS]]);
  });
});
describe("S6 I and J: four phases; docs pinned by order and presence", () => {
  const read = (f: string) => readFileSync(join(ROOT, f), "utf8");
  it("I: parseArgs accepts --phase tenancy and --phase forget; another phase is exit 64 and the usage names all four", async () => {
    const r = await run(["--base-url", HOST, "--phase", "report"], env(synthetic(), synthetic()));
    expect([parseArgs(TEN), parseArgs(FGT), r.code, r.err.join("").includes("--phase pair|share|tenancy|forget")]).toEqual([{ origin: HOST, phase: "tenancy" }, { origin: HOST, phase: "forget" }, EXIT.usage, true]);
  });
  it("J: the Rehearsal client subsection's last paragraph also names tenancy and forget, the refusals, the receipt, the new keys and the manual restore-replay step", () => {
    const doc = read("docs/runbook.md");
    const sub = doc.slice(doc.indexOf("### Rehearsal client (operator)"), doc.indexOf("## 7."));
    const para = sub.slice(sub.trimEnd().lastIndexOf("\n\n"));
    expect([para.includes("wrangler"), scanText(para, "docs/runbook.md")]).toEqual([false, []]);
    for (const s of ["`--phase share`", "`--phase tenancy`", "`--phase forget`", "fresh", "active", "`auth_invalid`", "`auth_replayed`", "receipt", "destructive", "member B", "`at`", "`checks`",
      "scripts/restore-replay.mjs", "manual", "unverified", "H-11"]) expect([s, para.includes(s)]).toEqual([s, true]);
  });
  it("J: one MODULE line for this slice, after the hub-h-rehearsal-share line and before the restore-replay entry, which stays last", () => {
    const lines = read("docs/MODULE.md").trimEnd().split("\n");
    const mine = lines.flatMap((l, i) => (l.startsWith("- 2026-12-11 (hub-h-rehearsal-tenancy-forget): ") ? [i] : []));
    const prev = lines.findIndex((l) => l.startsWith("- 2026-12-11 (hub-h-rehearsal-share): "));
    const last = lines.findIndex((l) => /^- 2026-12-09 \(hub-h-restore-replay-entry\): /.test(l));
    expect([mine.length, prev >= 0 && prev < (mine[0] ?? -1), (mine[0] ?? 1e9) < last, last === lines.length - 1, ...["operator", "memory", "destructive", "H-11", "No rule changed."].map((s) => lines[mine[0] ?? 0]?.includes(s))])
      .toEqual([1, true, true, true, true, true, true, true, true]);
  });
});
