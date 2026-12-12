#!/usr/bin/env node
// Operator rehearsal client (docs/runbook.md section 6; usage in USAGE). Not a route: only the operator runs it, against a
// rehearsal hub (MODULE rule 18); tests inject the fetch. PHASES: one entry and one function per phase. `pair`: a fresh
// in-memory key per guild, both paired first (codes live 10 minutes), then GET /v1/devices/me each; no retry, no file.
import { fileURLToPath } from "node:url";
import { newDevice } from "./rehearsal/signing.mjs";
import { shapes as refusals } from "./rehearsal/forget.mjs";
import { grantBody, shapes, shareBody } from "./rehearsal/share.mjs";
import { normalisePairingCode } from "../src/auth/invite.ts";
import { ID_RE } from "../src/db/tenant.ts";
const [TIMEOUT_MS, READ_CAP, MEMBER] = [15000, 4096, /^(pending|active|suspended)$/];
const ORIGIN = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::[1-9][0-9]{0,4})?$/;
const ERRORS = new Set("bad_request auth_missing auth_stale auth_invalid auth_replayed guild_not_found guild_frozen guild_closed member_pending unknown_consent_group consent_version_mismatch consent_required upload_throttled upload_frozen implausible_stamp future_stamp matrix_too_large rate_limited pairing_invalid member_suspended device_key_reused body_too_large internal_error hub_not_configured".split(" "));
const SECRETISH = /^-[\w-]*(code|token|key|secret|password|passwd|authori[sz]ation)[\w-]*(=|$)/i;
const VARS = ["HUB_REHEARSAL_GUILD_A", "HUB_REHEARSAL_GUILD_B", "HUB_REHEARSAL_PAIRING_CODE_A", "HUB_REHEARSAL_PAIRING_CODE_B"];
const USAGE = `usage: node scripts/rehearsal-client.mjs --base-url https://<hub-host> --phase pair|share|tenancy|forget
env: ${VARS.join(", ")} (never arguments); rehearsal guilds only
exit: 0 paired and confirmed, 1 the hub refused or answered an unexpected shape, 2 network, 64 usage or environment`;
export const EXIT = Object.freeze({ ok: 0, refused: 1, network: 2, usage: 64 });

/** A refusal: a guild label, a step, an HTTP status (or "network") and a stable code; never a value. */
class Refused extends Error {
  /** @param {string} guild @param {string} step @param {number | string} status @param {string} [error] */
  constructor(guild, step, status, error) { super("refused"); this.info = { guild, step, status, error }; }
}
/** Pure, never echoes a value. A secret-like argument (a flag named like a code, token, key, secret or password; 40 or more
 * characters or two dots, except the --base-url value) is refused first. @param {string[]} argv @returns {{ origin: string, phase: string } | { error: string }} */
export function parseArgs(argv) {
  const bad = argv.findIndex((a, i) => SECRETISH.test(a) || (argv[i - 1] !== "--base-url" && (a.length >= 40 || /\..*\./.test(a))));
  if (bad >= 0) return { error: `argument ${bad + 1} refused: guild ids and pairing codes come from the environment only` };
  const got = new Map();
  for (let i = 0; i < argv.length; i += 2) {
    if (!["--base-url", "--phase"].includes(argv[i] ?? "") || got.has(argv[i]) || argv[i + 1] === undefined) return { error: `unknown, repeated or incomplete argument ${i + 1}` };
    got.set(argv[i], argv[i + 1]);
  }
  const [raw, phase] = [got.get("--base-url") ?? "", got.get("--phase") ?? ""];
  // Closed grammar (a lower-case DNS name, an optional port) and the raw string is its own parsed origin: no path, "/.", "/%2e", :443.
  if (raw.length > 255 || !ORIGIN.test(raw) || URL.parse(raw)?.origin !== raw) return { error: "--base-url must be exactly https://host or https://host:port (lower case, no trailing /)" };
  return Object.hasOwn(PHASES, phase) ? { origin: raw, phase } : { error: `--phase must be one of: ${Object.keys(PHASES).join(", ")}` };
}
/** Pure: the two guilds, or { error } naming variables only. Ids by the hub's ID_RE; a code as the pair route checks it (at most 32
 * characters, then normalisePairingCode). @param {Record<string, string | undefined>} env @returns {{ guilds: Guild[] } | { error: string }} */
export function parseEnv(env) {
  const ok = (/** @type {string} */ v, /** @type {number} */ i) => (i < 2 ? ID_RE.test(v) : v.length <= 32 && normalisePairingCode(v) !== null);
  const bad = VARS.filter((v, i) => !ok(env[v] ?? "", i));
  if (bad.length > 0) return { error: `missing or malformed: ${bad.join(", ")} (guild ids: 32 lower-case hex; codes: the 12 characters shown)` };
  if (env["HUB_REHEARSAL_GUILD_A"] === env["HUB_REHEARSAL_GUILD_B"]) return { error: "HUB_REHEARSAL_GUILD_A and HUB_REHEARSAL_GUILD_B must differ" };
  if (normalisePairingCode(env["HUB_REHEARSAL_PAIRING_CODE_A"] ?? "") === normalisePairingCode(env["HUB_REHEARSAL_PAIRING_CODE_B"] ?? "")) return { error: "HUB_REHEARSAL_PAIRING_CODE_A and HUB_REHEARSAL_PAIRING_CODE_B must differ" };
  return { guilds: ["A", "B"].map((label) => ({ label, guildId: env[`HUB_REHEARSAL_GUILD_${label}`] ?? "", code: env[`HUB_REHEARSAL_PAIRING_CODE_${label}`] ?? "" })) };
}
/** The body as text, or null past READ_CAP bytes. @param {Response} res */
async function readCapped(res) {
  const [reader, parts] = [res.body?.getReader(), /** @type {Uint8Array[]} */ ([])];
  for (let n = 0, r = await reader?.read(); r && !r.done; r = await reader?.read()) {
    if ((n += r.value.byteLength) > READ_CAP) return (await reader?.cancel().catch(() => null), null);
    parts.push(r.value);
  }
  return Buffer.concat(parts).toString("utf8");
}
/** @param {string | null} t @returns {any} */
const parseJson = (t) => { try { return JSON.parse(t ?? ""); } catch { return null; } };
const is = (/** @type {unknown} */ v, /** @type {RegExp} */ re) => typeof v === "string" && re.test(v);
/** A plain object whose own keys are exactly `keys` (sorted, comma-joined). @param {any} v @param {string} keys @returns {boolean} */
const exact = (v, keys) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join() === keys;
/** Each route's exact success reply (src/routes/pair.ts, src/routes/devices-me.ts). Any other status must be exactly
 * { ok: false, error } with a listed code; anything else is unexpected_shape, never echoed. @type {Record<string, (j: any) => boolean>} */
const SHAPES = {
  pair: (j) => exact(j, "device_id,member_id,ok,status") && j.ok === true && is(j.device_id, ID_RE) && is(j.member_id, ID_RE) && is(j.status, MEMBER),
  me: (j) => exact(j, "device,member,ok") && j.ok === true && exact(j.device, "status") && j.device.status === "active" && exact(j.member, "status") && is(j.member.status, MEMBER),
  ...shapes(exact, ID_RE),
  ...refusals(exact, ID_RE),
};
/**
 * @typedef {{ label: string, guildId: string, code: string }} Guild
 * @typedef {Awaited<ReturnType<typeof newDevice>>} Device
 * @typedef {{ guilds: Guild[], report: Record<string, string>[], now: () => number, send: (g: Guild, step: string, dev: Device, method: string, path: string, expect: number, body?: object, pre?: Signed) => Promise<any> }} Ctx
 * @typedef {Awaited<ReturnType<Device["signed"]>>} Signed
 */
/** @param {Ctx} ctx */
async function pair(ctx) {
  const devices = [];
  for (const g of ctx.guilds) {
    const dev = await newDevice(g.guildId);
    const r = await ctx.send(g, "pair", dev, "POST", "/v1/devices/pair", 201, { public_key: dev.publicKey, pairing_code: g.code });
    if (r.device_id !== dev.deviceId) throw new Refused(g.label, "pair", 201, "device_id_mismatch");
    ctx.report.push({ guild: g.label, guild_id: g.guildId, device_id: dev.deviceId, member_id: r.member_id, pair: "created" });
    devices.push(dev);
  }
  for (const [i, g] of ctx.guilds.entries()) {
    const r = await ctx.send(g, "me", /** @type {Device} */ (devices[i]), "GET", "/v1/devices/me", 200);
    Object.assign(ctx.report[i] ?? {}, { device: "active", member: r.member.status });
  }
  return devices;
}
/** `share` (scripts/rehearsal/share.mjs): pair, then for A and then B with its own device: grant, upload, GET /v1/me, the matrix. @param {Ctx} ctx */
async function share(ctx) {
  const devices = await pair(ctx);
  for (const [i, g] of ctx.guilds.entries()) {
    const [dev, row] = [/** @type {Device} */ (devices[i]), ctx.report[i] ?? {}]; // each word is recorded as soon as its step returns
    row["consent"] = (await ctx.send(g, "grant", dev, "POST", "/v1/consent/grant", 200, grantBody()), "granted");
    row["upload"] = (await ctx.send(g, "upload", dev, "POST", "/v1/upload", 200, shareBody(ctx.now()))).sections[0].result;
    row["mine"] = (await ctx.send(g, "mine", dev, "GET", "/v1/me", 200), "ok");
    row["matrix"] = (await ctx.send(g, "matrix", dev, "GET", "/v1/guild/addons", 200), "self_listed");
  }
  return devices;
}
/** The guild matrix lists exactly one sharer (S5's shape); it must be this guild's own pair-row member. @param {Ctx} ctx @param {number} i @param {Device} dev */
async function own(ctx, i, dev) {
  const g = /** @type {Guild} */ (ctx.guilds[i]);
  const r = await ctx.send(g, "matrix", dev, "GET", "/v1/guild/addons", 200);
  if (r.sharers[0].member_id !== ctx.report[i]?.["member_id"]) throw new Refused(g.label, "matrix", 200, "foreign_member");
}
/** `tenancy` (scripts/rehearsal/forget.mjs): share, then for A and then B (X), with X's device: GET /v1/me and the matrix signed over
 * the other guild's id must be refused; a re-grant signed once is accepted and the same bytes sent again refused; X's matrix lists X only. @param {Ctx} ctx */
async function tenancy(ctx) {
  const devices = await share(ctx);
  for (const [i, g] of ctx.guilds.entries()) {
    const [dev, y] = [/** @type {Device} */ (devices[i]), { ...g, guildId: ctx.guilds[1 - i]?.guildId ?? "" }]; // y: X's label and device, Y's guild id
    await ctx.send(y, "cross_me", dev, "GET", "/v1/me", 401);
    await ctx.send(y, "cross_matrix", dev, "GET", "/v1/guild/addons", 401);
    const pre = await dev.signed("POST", "/v1/consent/grant", JSON.stringify(grantBody()), ctx.now(), g.guildId);
    await ctx.send(g, "grant", dev, "POST", "/v1/consent/grant", 200, grantBody(), pre);
    await ctx.send(g, "replay", dev, "POST", "/v1/consent/grant", 401, grantBody(), pre);
    await own(ctx, i, dev);
  }
  return devices;
}
/** `forget`: tenancy, then member B (never A) forgets themselves (destructive; rehearsal only): the receipt names no id of B, every B
 * route is then refused (the hub confirms nothing), and A's own data and matrix are unchanged. @param {Ctx} ctx */
async function forget(ctx) {
  const [a, b] = /** @type {[Device, Device]} */ (await tenancy(ctx));
  const g = /** @type {Guild} */ (ctx.guilds[1]);
  const r = await ctx.send(g, "forget", b, "POST", "/v1/me/forget", 200, {});
  if ([g.guildId, b.deviceId, ctx.report[1]?.["member_id"]].includes(r.receipt_id)) throw new Refused(g.label, "forget", 200, "receipt_names_member");
  for (const [step, method, path] of /** @type {const} */ ([["gone_me", "GET", "/v1/me"], ["gone_matrix", "GET", "/v1/guild/addons"], ["gone_device", "GET", "/v1/devices/me"], ["gone_forget", "POST", "/v1/me/forget"]])) {
    await ctx.send(g, step, b, method, path, 401, method === "POST" ? {} : undefined);
  }
  await ctx.send(/** @type {Guild} */ (ctx.guilds[0]), "mine", a, "GET", "/v1/me", 200);
  await own(ctx, 0, a);
}
/** @type {Readonly<Record<string, (ctx: Ctx) => Promise<unknown>>>} */
export const PHASES = Object.freeze({ pair, share, tenancy, forget });
const EVIDENCE = ["tenancy", "forget"];
/**
 * @param {string[]} argv @param {Record<string, string | undefined>} env @returns {Promise<number>} the exit code
 * @param {{ fetch: (url: string, init: RequestInit) => Promise<Response>, now: () => number, out: (line: string) => void, err: (line: string) => void }} io
 */
export async function main(argv, env, io) {
  const args = parseArgs(argv);
  const vars = "error" in args ? args : parseEnv(env);
  if ("error" in args || "error" in vars) return (io.err(`rehearsal-client: ${"error" in vars ? vars.error : ""}\n${USAGE}`), EXIT.usage);
  const checks = /** @type {{ check: string, guild: string, result: string }[]} */ ([]); // the H-11 evidence: step words and labels only
  /** Signs over g's guild id, or sends `pre` (already signed) as it is; a step's pass is recorded as soon as it returns. @type {Ctx["send"]} */
  const send = async (g, step, dev, method, path, expect, body, pre) => {
    const signed = pre ?? (await dev.signed(method, path, body === undefined ? "" : JSON.stringify(body), io.now(), g.guildId));
    const init = body === undefined ? { headers: signed.headers } : { headers: { ...signed.headers, "Content-Type": "application/json" }, body: signed.body };
    let res, text;
    try {
      res = await io.fetch(`${args.origin}${path}`, { method, ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
      text = await readCapped(res);
    } catch { throw new Refused(g.label, step, "network"); }
    const j = parseJson(text);
    if (res.status === expect && SHAPES[step]?.(j)) return (checks.push({ check: step, guild: g.label, result: "pass" }), j);
    throw new Refused(g.label, step, res.status, res.status !== expect && exact(j, "error,ok") && j.ok === false && ERRORS.has(j.error) ? j.error : "unexpected_shape");
  };
  const ctx = /** @type {Ctx} */ ({ guilds: vars.guilds, report: [], now: io.now, send });
  const refused = await PHASES[args.phase]?.(ctx).then(() => null, (e) => (e instanceof Refused ? e.info : { guild: "", step: args.phase, status: "client", error: "internal" }));
  // The refused step is the last check, as `fail` (a client-side check refusing a step that just returned replaces its pass).
  const last = checks.at(-1);
  if (refused) checks.splice(checks.length - Number(last?.check === refused.step && last.guild === refused.guild), 1, { check: refused.step, guild: refused.guild, result: "fail" });
  const evidence = EVIDENCE.includes(args.phase) ? { at: new Date(io.now()).toISOString(), checks } : {};
  io.out(JSON.stringify({ ok: !refused, phase: args.phase, guilds: ctx.report, ...evidence, ...(refused ? { refused } : {}) }));
  return !refused ? EXIT.ok : refused.status === "network" ? EXIT.network : EXIT.refused;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2), process.env, { fetch: globalThis.fetch, now: Date.now, out: (l) => console.log(l), err: (l) => console.error(l) });
}
