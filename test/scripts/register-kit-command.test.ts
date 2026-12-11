// Operator /kit registration (scripts/register-kit-command.mjs; docs/runbook.md section 6). Never against real Discord:
// every request-shaped case calls main() in process with a fake fetch; the global fetch throws in every test; the CLI is
// spawned only for dry runs and usage errors, with a preload that makes the child's fetch throw too, and the spawn
// helper refuses --send. The token and every id are made at run time; no output may contain them or Discord's body.
import { spawn } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EXIT, main } from "../../scripts/register-kit-command.mjs";
import { scanText } from "../../scripts/secret-scan.mjs";
import { randomAlnum, ROOT, tempDir } from "../helpers.ts";

const SCRIPT = join(ROOT, "scripts/register-kit-command.mjs");
const PREFIX = "https://discord.com/api/v10/applications/";
const UA = "DiscordBot (https://github.com/runeops/kitguide-hub, 1)";
const CMD_PATH = join(ROOT, "discord/kit/command.json");
const CMD = JSON.parse(readFileSync(CMD_PATH, "utf8")) as Record<string, unknown>;
const BODY = JSON.stringify([CMD]);
const DRY = { ok: true, mode: "dry-run", method: "PUT", host: "discord.com", scope: "guild", commands: ["kit"], body_sha256: createHash("sha256").update(BODY).digest("hex") };
const GATE = ["web/consent/index.html", "docs/privacy-note.md"];
/** No network in a spawned child either: its global fetch throws before the script loads. */
const NO_NET = "data:text/javascript,globalThis.fetch=()=>{throw new Error('no network in tests')}";

const snowflake = () => `${randomInt(1, 10)}${Array.from({ length: 17 }, () => randomInt(10)).join("")}`;
const [APP, GUILD, RESP_ID, MARK] = [snowflake(), snowflake(), snowflake(), randomAlnum(24)];
/** Bot-token shaped (three dot-separated parts), built at run time. */
const TOKEN = [randomAlnum(24), randomAlnum(6), randomAlnum(38)].join(".");
const G = ["--discord-guild", GUILD];
const MODES = [[], ["--send"]];

type Env = Record<string, string | undefined>;
type Fetch = (url: string, init: RequestInit) => Promise<Response>;
type Call = { url: string; init: RequestInit };
type Run = { code: number; out: string[]; err: string[] };
const calls: Call[] = [];
const outputs: string[] = [];
/** Values that must appear in no output (besides the token, the ids and the response marker). */
const needles: string[] = [];

const reply = (status: number, body: unknown = [{ id: RESP_ID, name: "kit", description: MARK }]): Fetch => async (url, init) => {
  calls.push({ url, init });
  return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
};
const env = (over: Env = {}): Env => ({ DISCORD_APPLICATION_ID: APP, DISCORD_BOT_TOKEN: TOKEN, ...over });

async function run(argv: string[], o: { env?: Env; fetch?: Fetch; root?: string } = {}): Promise<Run> {
  const r: Run = { code: -1, out: [], err: [] };
  r.code = await main(argv, o.env ?? env(), { fetch: o.fetch ?? reply(200), root: o.root ?? ROOT, out: (l) => void r.out.push(l), err: (l) => void r.err.push(l) });
  outputs.push(...r.out, ...r.err);
  return r;
}
/** stdout is exactly one JSON object. */
function json(r: Run): unknown {
  expect(r.out).toHaveLength(1);
  return JSON.parse(r.out[0] ?? "");
}
/** Refused before any request: the code, nothing on stdout, no fetch call. */
async function refused(argv: string[], code: number, o: Parameters<typeof run>[1] = {}): Promise<string> {
  const r = await run(argv, o);
  expect([r.code, r.out, calls.length]).toEqual([code, [], 0]);
  return r.err.join("\n");
}

/** The CLI, dry runs and usage errors only (never --send), with no timeout of its own (scripts/run-vitest.mjs bounds the run). */
function runCli(args: string[], e: Env = env()): Promise<{ code: number | null; out: string; err: string }> {
  if (args.some((a) => /send/i.test(a))) throw new Error("runCli never sends");
  const child = spawn(process.execPath, ["--import", NO_NET, SCRIPT, ...args], { env: { PATH: process.env["PATH"] ?? "", ...e } });
  const [out, err]: [Buffer[], Buffer[]] = [[], []];
  child.stdout.on("data", (b: Buffer) => out.push(b));
  child.stderr.on("data", (b: Buffer) => err.push(b));
  return new Promise((resolve, reject) => void child.on("error", reject).on("close", (code) => {
    const r = { code, out: Buffer.concat(out).toString("utf8"), err: Buffer.concat(err).toString("utf8") };
    outputs.push(r.out, r.err);
    resolve(r);
  }));
}

/** A temp root holding the gate files and command.json, each edited by `edit` (null: left out). */
function copyRoot(edit: (rel: string, text: string) => string | null = (_r, t) => t): string {
  const dir = tempDir();
  for (const rel of [...GATE, "discord/kit/command.json"]) {
    const text = edit(rel, readFileSync(join(ROOT, rel), "utf8"));
    if (text === null) continue;
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return dir;
}

beforeEach(() => {
  vi.stubGlobal("fetch", () => {
    throw new Error("no network in tests");
  });
  calls.length = 0;
  outputs.length = 0;
  needles.length = 0;
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  expect([TOKEN, APP, GUILD, RESP_ID, MARK, ...needles].filter((n) => n.length >= 6 && outputs.some((t) => t.includes(n)))).toEqual([]);
  for (const { url, init } of calls) {
    expect(url.startsWith(PREFIX)).toBe(true);
    const headers = Object.entries(init.headers as Record<string, string>).filter(([k]) => k !== "Authorization");
    expect(JSON.stringify({ ...init, headers, url }).includes(TOKEN)).toBe(false);
  }
});

describe("A and B: the dry run and the one request", () => {
  it("A: the default is a dry run: exit 0, no fetch call, one JSON object with the body hash, nothing else", async () => {
    const r = await run(G);
    expect([r.code, json(r), r.err, calls.length]).toEqual([EXIT.ok, DRY, [], 0]);
  });

  it("B: --send makes exactly one guild-scoped bulk-overwrite PUT and prints only the status and kit; command.json is untouched", async () => {
    const before = readFileSync(CMD_PATH);
    const r = await run([...G, "--send"]);
    expect([r.code, json(r), r.err]).toEqual([EXIT.ok, { ok: true, mode: "sent", status: 200, commands: ["kit"] }, []]);
    expect(calls).toHaveLength(1);
    const { url, init } = calls[0] ?? { url: "", init: {} };
    expect(url).toBe(`${PREFIX}${APP}/guilds/${GUILD}/commands`);
    expect([init.method, init.redirect, init.body]).toEqual(["PUT", "error", BODY]);
    expect(init.headers).toEqual({ Authorization: `Bot ${TOKEN}`, "Content-Type": "application/json", "User-Agent": UA });
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(JSON.parse(String(init.body))).toEqual([CMD]);
    expect(readFileSync(CMD_PATH)).toEqual(before);
  });

  it("B: a second send is the same request (idempotent overwrite); any 2xx listing kit counts", async () => {
    await run([...G, "--send"]);
    const r = await run(["--send", ...G], { fetch: reply(201) });
    expect([r.code, json(r)]).toEqual([EXIT.ok, { ok: true, mode: "sent", status: 201, commands: ["kit"] }]);
    const same = (c?: Call) => ({ url: c?.url, init: { ...c?.init, signal: null } });
    expect(same(calls[1])).toEqual(same(calls[0]));
  });
});

describe("C: refusals from Discord and the network", () => {
  it.each([401, 403, 429, 500])("Discord answers %i: exit 2, only the numeric status, never the body", async (status) => {
    for (const body of [{ message: MARK, code: 0 }, MARK]) {
      const r = await run([...G, "--send"], { fetch: reply(status, body) });
      expect([r.code, json(r), r.err]).toEqual([EXIT.discord, { ok: false, status }, []]);
    }
  });

  it("a thrown fetch (network, timeout, refused redirect) exits 2 with only the word network", async () => {
    const r = await run([...G, "--send"], { fetch: async (url, init) => (calls.push({ url, init }), Promise.reject(new TypeError(`fetch failed ${MARK} ${TOKEN}`))) });
    expect([r.code, json(r), r.err, calls.length]).toEqual([EXIT.discord, { ok: false, status: "network" }, [], 1]);
  });

  it.each<[string, unknown]>([["an empty list", []], ["another command", [{ id: RESP_ID, name: MARK }]], ["an object", { name: "kit" }], ["text", `kit ${MARK}`], ["null", null], ["a null entry", [null]]])(
    "a 200 with %s (no kit command) exits 2", async (_what, body) => {
      const r = await run([...G, "--send"], { fetch: reply(200, body) });
      expect([r.code, json(r)]).toEqual([EXIT.discord, { ok: false, status: 200 }]);
    });
});

describe("D: environment and the guild flag", () => {
  const long = randomAlnum(257);
  it.each<[string, Env]>([
    ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: undefined }], ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: APP.slice(0, 16) }],
    ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: `${APP}123` }], ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: `${APP.slice(0, 17)}x` }],
    ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: ` ${APP}` }], ["DISCORD_APPLICATION_ID", { DISCORD_APPLICATION_ID: `0${APP.slice(1)}` }],
    ["DISCORD_BOT_TOKEN", { DISCORD_BOT_TOKEN: undefined }], ["DISCORD_BOT_TOKEN", { DISCORD_BOT_TOKEN: "" }], ["DISCORD_BOT_TOKEN", { DISCORD_BOT_TOKEN: long }],
    ...[" ", "\t", "\n", "\x7f", "\x00", "é"].map((c): [string, Env] => ["DISCORD_BOT_TOKEN", { DISCORD_BOT_TOKEN: `${TOKEN.slice(0, 20)}${c}${TOKEN.slice(20)}` }]),
  ])("a missing or malformed %s exits 1 in both modes before any call, naming the variable, not the value", async (name, over) => {
    needles.push(...Object.values(over).filter((v): v is string => !!v), ...Object.values(over).map((v) => (v ?? "").trim()));
    for (const mode of MODES) expect(await refused([...G, ...mode], EXIT.refused, { env: env(over) })).toContain(name);
  });

  it("the boundaries pass: 17- and 20-digit application ids, a 256-character token", async () => {
    for (const over of [{ DISCORD_APPLICATION_ID: APP.slice(0, 17) }, { DISCORD_APPLICATION_ID: `${APP}12` }, { DISCORD_BOT_TOKEN: randomAlnum(256) }]) {
      needles.push(...Object.values(over));
      expect((await run(G, { env: env(over) })).code).toBe(EXIT.ok);
    }
  });

  it.each([[[]], [["--send"]], [["--discord-guild"]], [["--discord-guild", "--send"]], [["--discord-guild", "1234"]], [["--discord-guild", `${GUILD}123`]],
    [["--discord-guild", `0${GUILD.slice(1)}`]], [["--discord-guild", `${GUILD.slice(0, 17)}x`]], [[`--discord-guild=${GUILD}`]], [[...G, ...G]], [[...G, "--send", "--send"]], [[...G, "extra"]],
  ])("a missing, malformed, repeated or extra argument exits 64: %j", async (argv) => {
    expect(await refused(argv, EXIT.usage)).toMatch(/^register-kit-command: /);
  });
});

describe("E and F: no secret on argv, no host knob", () => {
  it.each([[["--token", TOKEN]], [[`--token=${TOKEN}`]], [["--Bot-Token", TOKEN]], [["--bot-token", TOKEN]], [["--AUTHORIZATION", `Bot ${TOKEN}`]], [["--secret", MARK]],
    [["--key", MARK]], [[`--password=${MARK}`]], [["--discord-bot-token", TOKEN]], [[`--api-key=${MARK}`]], [["--client-secret", MARK]], [["-token", TOKEN]],
    [[TOKEN]], [[randomAlnum(40)]], [["a.b.c"]], [[`${MARK}.x.y`]]])("E: %#: a secret-like argument exits 64 in both modes, naming no value", async (extra) => {
    needles.push(...extra);
    for (const mode of MODES) expect(await refused([...G, ...mode, ...extra], EXIT.usage)).toContain("environment only");
  });

  it.each([[["--base-url", "https://example.invalid"]], [["--base-url=https://example.invalid"]], [["--host", "example.invalid"]], [["--HOST=example.invalid"]], [["--api-version", "9"]],
    [["--url", "https://example.invalid/api"]], [["--proxy", "http://example.invalid:8080"]], [["--verbose"]], [["--dry-run"]], [["-s"]]])("F: %j exits 64 and sends nothing", async (extra) => {
    for (const mode of MODES) expect(await refused([...G, ...mode, ...extra], EXIT.usage)).not.toContain("example.invalid");
  });
});

describe("G and H: the gate and the pinned definition, in a temp copy", () => {
  it.each(GATE)("G: %s without /kit, or missing, refuses (1) in both modes before any request", async (file) => {
    for (const root of [copyRoot((rel, t) => (rel === file ? t.replaceAll("/kit", "the command") : t)), copyRoot((rel, t) => (rel === file ? null : t))]) {
      for (const mode of MODES) expect(await refused([...G, ...mode], EXIT.refused, { root })).toContain(file);
    }
  });

  it("G: with both present the copy proceeds in both modes", async () => {
    const root = copyRoot();
    expect([(await run(G, { root })).code, (await run([...G, "--send"], { root })).code, calls.length]).toEqual([EXIT.ok, EXIT.ok, 1]);
  });

  const noDescription = Object.fromEntries(Object.entries(CMD).filter(([k]) => k !== "description"));
  it.each<[string, unknown]>([
    ["an id", { ...CMD, id: "1" }], ["options", { ...CMD, options: [] }], ["no description", noDescription], ["an empty description", { ...CMD, description: "" }],
    ["a 101-character description", { ...CMD, description: "x".repeat(101) }], ["another name", { ...CMD, name: "kits" }], ["another type", { ...CMD, type: 2 }],
    ["a string type", { ...CMD, type: "1" }], ["other contexts", { ...CMD, contexts: [0, 1] }], ["other integration types", { ...CMD, integration_types: [1] }],
    ["an extra key", { ...CMD, default_member_permissions: "0" }], ["an array", [CMD]], ["null", null], ["invalid JSON", "{ not json"], ["no file", undefined],
  ])("H: a command.json with %s refuses (1) in both modes before any request", async (_what, cmd) => {
    const root = copyRoot((rel, t) => (rel.endsWith("command.json") ? (cmd === undefined ? null : typeof cmd === "string" ? cmd : JSON.stringify(cmd)) : t));
    for (const mode of MODES) expect(await refused([...G, ...mode], EXIT.refused, { root })).toContain("discord/kit/command.json");
  });

  it("H: a 100-character description passes, and the body is the parsed file (whitespace and CRLF do not change it)", async () => {
    const cmd = { ...CMD, description: "x".repeat(100) };
    const root = copyRoot((rel, t) => (rel.endsWith("command.json") ? JSON.stringify(cmd, null, 4).replaceAll("\n", "\r\n") : t));
    expect((await run([...G, "--send"], { root })).code).toBe(EXIT.ok);
    expect(calls[0]?.init.body).toBe(JSON.stringify([cmd]));
  });
});

describe("I: import safety and the CLI", () => {
  it("importing the module makes no call, prints nothing and sets no exit code", async () => {
    const f = vi.fn(() => {
      throw new Error("no network in tests");
    });
    vi.stubGlobal("fetch", f);
    const spies = [vi.spyOn(console, "log"), vi.spyOn(console, "error")];
    const code = process.exitCode;
    vi.resetModules();
    const mod = await import("../../scripts/register-kit-command.mjs");
    expect([typeof mod.main, f.mock.calls.length, ...spies.map((s) => s.mock.calls.length), process.exitCode]).toEqual(["function", 0, 0, 0, code]);
  });

  it("the spawn helper refuses --send in any form", () => {
    for (const s of ["--send", "--SEND", "--send=1"]) expect(() => runCli([...G, s])).toThrow("runCli never sends");
  });

  it("a spawned dry run over the real repo files exits 0 and prints the JSON of case A", async () => {
    const r = await runCli(G);
    expect([r.code, r.out.trimEnd().split("\n").map((l) => JSON.parse(l) as unknown), r.err]).toEqual([0, [DRY], ""]);
  });

  it("spawned usage errors exit 64 and print no value", async () => {
    for (const args of [[...G, `--token=${TOKEN}`], [...G, "--base-url", "https://example.invalid"], []]) {
      const r = await runCli(args);
      expect([r.code, r.out]).toEqual([EXIT.usage, ""]);
      expect(r.err).not.toContain("example.invalid");
    }
  });
});

describe("J: docs, and not a route or a Worker secret", () => {
  const read = (f: string) => readFileSync(join(ROOT, f), "utf8");

  it("the runbook subsection under section 6, after the bootstrap one, covers the script and runs no wrangler", () => {
    const doc = read("docs/runbook.md");
    const six = doc.slice(doc.indexOf("## 6. First deploy, frozen"), doc.indexOf("## 7."));
    const at = six.indexOf("### Register `/kit` (operator)");
    const sub = six.slice(at);
    expect(at).toBeGreaterThan(six.indexOf("### First guild and owner (the operator)"));
    for (const s of ["scripts/register-kit-command.mjs", "--discord-guild <guild-id>", "dry run", "--send", "DISCORD_APPLICATION_ID", "DISCORD_BOT_TOKEN", "shell history",
      "unverified", "H-11", "overwrite", "only `/kit` exists", "rule 18", "`0`", "`1`", "`2`", "`64`"]) expect([s, sub.includes(s)]).toEqual([s, true]);
    expect([sub.includes("wrangler"), scanText(sub, "docs/runbook.md")]).toEqual([false, []]);
  });

  it("docs/discord-kit.md names the script and no longer says nothing registers /kit; the gate paragraph stays", () => {
    const doc = read("docs/discord-kit.md");
    expect(doc).not.toContain("Nothing in this repo registers it");
    for (const s of ["scripts/register-kit-command.mjs", "unverified", "H-11", "Gate (Lead ruling 2026-12-06, Q4)"]) expect([s, doc.includes(s)]).toEqual([s, true]);
  });

  it("the MODULE Changes line sits above the pinned restore-replay entry, after the bootstrap line", () => {
    const lines = read("docs/MODULE.md").trimEnd().split("\n");
    expect(lines.at(-1)).toMatch(/^- 2026-12-09 \(hub-h-restore-replay-entry\): /);
    const mine = lines.flatMap((l, i) => (/^- 2026-12-\d\d \(hub-h-kit-register-script\): .*`scripts\/register-kit-command\.mjs`/.test(l) ? [i] : []));
    const boot = lines.findIndex((l) => l.includes("(hub-h-bootstrap-persisted)"));
    expect([mine.length, boot < (mine[0] ?? -1), (mine[0] ?? 1e9) < lines.length - 1]).toEqual([1, true, true]);
  });

  it("not a route and not a Worker secret: src never names the script, the script imports nothing from src, the token is in neither env.ts nor secrets.md", () => {
    const src = readdirSync(join(ROOT, "src"), { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    expect(src.filter((f) => read(join("src", f)).includes("register-kit-command"))).toEqual([]);
    expect(read("scripts/register-kit-command.mjs")).not.toMatch(/\.\.\/src\//);
    for (const f of ["src/env.ts", "docs/secrets.md"]) expect([f, read(f).includes("DISCORD_BOT_TOKEN")]).toEqual([f, false]);
  });
});
