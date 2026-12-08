// /kit (H-12; D-025, MODULE rule 9): a caller-only, ephemeral, catalog-only status of the caller's OWN shared data in
// the one hub guild this deployment is bound to. Contract: docs/discord-kit.md; tests: test/discord/kit.test.ts.
//
// Reached only after discord/index.ts verified the request's Ed25519 signature and timestamp. Order:
//   1. Shape: guild_id and member.user.id must be snowflakes (17 to 20 digits). A DM (no guild_id) or anything else
//      is the not-available reply, before the hub dependencies are built.
//   2. The hub dependencies; the binding (hubDeps' kitBinding, both ids re-validated here) must be present and its
//      Discord guild must equal guild_id. Otherwise not-available, before any D1 read.
//   3. One clock read (fixedClock) for the whole call. lookupHash(keys, "discord-login", user id), the H-04d callback's
//      login hash, then memberFindByLogin (guild-scoped) in the bound hub guild: exactly one row, active, a known role.
//   4. guildGet: active or frozen (reads survive a freeze, as GET /v1/me); closed or missing is not-available.
//   5. sectionListMember (member-scoped: expires_at > now AND the consent guard), each row through serveSection.
// Every refusal answers NOT_AVAILABLE, the same bytes whatever the reason (no existence oracle). The reply prints only
// served catalog fields (kind, source, confidence, observed_at, age, stale band; for core.confirmation also core_revision
// and result, on its own core line, F1 / D-022) or a pending reason: never entries, addon names or versions, ids,
// hashes or keys. The raw Discord id is only hashed, never stored, logged or returned.
// Statements: guildGet, memberFindByLogin, sectionListMember, SELECTs only; nothing is written. Nothing here logs.
import { SNOWFLAKE_RE } from "../../src/auth/discord.ts";
import { lookupHash } from "../../src/crypto/at-rest.ts";
import { ID_RE } from "../../src/db/tenant.ts";
import { json } from "../../src/http.ts";
import type { HubDeps, KitBinding } from "../../src/routes/deps.ts";
import { byKey, FULL_VIEW, ROLES, serveSection } from "../../src/routes/me.ts";
import { fixedClock } from "../../src/time.ts";

/** The one command name this slice answers (discord/kit/command.json). */
export const KIT_COMMAND = "kit";

/** Discord's EPHEMERAL message flag: only the caller sees the reply. */
export const EPHEMERAL = 64;

/** The one reply for every refusal (not linked, forgotten, removed, pending, suspended, closed, wrong guild, DM, unbound). */
export const NOT_AVAILABLE = "Kitguide has nothing to show you here. Kitguide only reads; it never installs or changes anything.";

const HEADER = "Your Kitguide sharing (only you can see this):";
const NOTHING_LIVE = "pending (nothing shared live: not shared, sharing turned off, or expired)";
const UNKNOWN_REASONS: ReadonlySet<unknown> = new Set(["not_in_catalog", "unreadable"]);
const STALE_BANDS: ReadonlySet<unknown> = new Set(["fresh", "aging", "stale"]);
/** The member's own core revision confirmation (D-022): never a generic kind line, only the one core line. */
const CORE_KIND = "core.confirmation";
const CORE_RESULTS: ReadonlySet<unknown> = new Set(["observed", "pending"]);
/** A served enum value (source, confidence) printed only in catalog-key shape. */
const TOKEN_RE = /^[a-z][a-z0-9_]{0,31}$/;
/** A served observed_at printed only as an ISO-8601-shaped stamp. */
const STAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$/;

/** Pure: the binding from the two secrets' raw values, or undefined unless both are well-formed. */
export function parseKitBinding(hubGuildId: unknown, discordGuildId: unknown): KitBinding | undefined {
  if (typeof hubGuildId !== "string" || !ID_RE.test(hubGuildId)) return undefined;
  if (typeof discordGuildId !== "string" || !SNOWFLAKE_RE.test(discordGuildId)) return undefined;
  return { hubGuildId, discordGuildId };
}

/** An ephemeral, content-only interaction reply (type 4, flags 64, no mentions parsed). */
function ephemeral(content: string): Response {
  return json({ type: 4, data: { content, flags: EPHEMERAL, allowed_mentions: { parse: [] } } });
}

const notAvailable = (): Response => ephemeral(NOT_AVAILABLE);

const obj = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

/** Pure: a duration as its largest whole unit (s up to a minute, m up to an hour, h up to 48 h, then d). */
export function formatAge(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${String(s)}s`;
  if (s < 3600) return `${String(Math.floor(s / 60))}m`;
  if (s < 48 * 3600) return `${String(Math.floor(s / 3600))}h`;
  return `${String(Math.floor(s / 86_400))}d`;
}

/** Pure: a served section's "(source …, band)" detail, or undefined when its stored copy is unknown or malformed. */
function detail(served: Readonly<Record<string, unknown>>): string | undefined {
  const source = served["source"];
  const confidence = served["confidence"];
  const observed = served["observed_at"];
  const age = served["age_ms"];
  const band = served["stale_band"];
  const ok = typeof source === "string" && TOKEN_RE.test(source) && typeof confidence === "string" && TOKEN_RE.test(confidence)
    && typeof observed === "string" && STAMP_RE.test(observed) && typeof age === "number" && Number.isSafeInteger(age) && age >= 0 && STALE_BANDS.has(band);
  return ok ? `(source ${source}, confidence ${confidence}, observed ${observed}, age ${formatAge(age)}, ${String(band)})` : undefined;
}

const unknownLine = (label: string, reason: unknown): string => `${label}: pending (unknown: ${UNKNOWN_REASONS.has(reason) ? String(reason) : "unreadable"})`;

/** Pure: one served section (serveSection's output) as one line; `label` is the catalog kind or a neutral name. */
function line(label: string, served: Readonly<Record<string, unknown>>): string {
  if (served["unknown_reason"] !== undefined) return unknownLine(label, served["unknown_reason"]);
  const d = detail(served);
  return d === undefined ? unknownLine(label, "unreadable") : `${label}: observed ${d}`;
}

const CORE_NODE = FULL_VIEW.sections.get(CORE_KIND)?.node;

/** Pure: whether a served core.confirmation value fits its catalog leaf (type, enum, minimum, maximum); serveSection checks only the type. */
function fitsCore(field: string, v: unknown): boolean {
  const leaf = CORE_NODE?.props.get(field);
  if (leaf?.node !== "leaf") return false;
  if (leaf.type === "integer" ? !Number.isSafeInteger(v) : typeof v !== leaf.type) return false;
  if (leaf.enumValues && !leaf.enumValues.has(v as string)) return false;
  return (leaf.minimum === undefined || (v as number) >= leaf.minimum) && (leaf.maximum === undefined || (v as number) <= leaf.maximum);
}

/**
 * Pure: the D-022 core line for one served core.confirmation section. "Core N observed" only when the stored result
 * is exactly "observed"; a pending result says pending; a missing or malformed revision or result is unknown.
 */
function coreLine(served: Readonly<Record<string, unknown>>): string {
  if (served["unknown_reason"] !== undefined) return unknownLine("core", served["unknown_reason"]);
  const data = obj(served["data"]);
  const revision = data?.["core_revision"];
  const result = data?.["result"];
  const d = detail(served);
  const fits = fitsCore("source", served["source"]) && fitsCore("confidence", served["confidence"]) && fitsCore("core_revision", revision) && fitsCore("result", result);
  if (!fits || !CORE_RESULTS.has(result) || d === undefined) return unknownLine("core", "unreadable");
  return `core: Core ${String(revision)} ${String(result)} ${d}`;
}

/** Pure: the reply content for the caller's served sections at one clock reading. Every catalog kind gets one line; core.confirmation gets the core line, last. */
export function renderKit(served: readonly Readonly<Record<string, unknown>>[]): string {
  const lines = [HEADER];
  for (const kind of [...FULL_VIEW.sections.keys()].filter((k) => k !== CORE_KIND).sort()) {
    const mine = served.filter((s) => s["kind"] === kind);
    if (mine.length === 0) lines.push(`${kind}: ${NOTHING_LIVE}`);
    for (const s of mine) lines.push(line(kind, s));
  }
  const core = served.filter((s) => s["kind"] === CORE_KIND);
  if (core.length === 0) lines.push(`core: ${NOTHING_LIVE}`);
  for (const s of core) lines.push(coreLine(s));
  // A stored kind outside the hub's catalog: never echoed, only counted as an unknown line.
  for (const s of served) if (typeof s["kind"] !== "string" || !FULL_VIEW.sections.has(s["kind"])) lines.push(line("another section", { ...s, unknown_reason: "not_in_catalog" }));
  return lines.join("\n");
}

/**
 * /kit for a verified APPLICATION_COMMAND `interaction` named "kit". `hub` builds the hub dependencies; it is called
 * only once the interaction's shape is valid. Throws only what the hub factory or D1 throws (failClosed upstream).
 */
export async function runKit(interaction: Readonly<Record<string, unknown>>, hub: () => Promise<HubDeps>): Promise<Response> {
  const guildId = interaction["guild_id"];
  const userId = obj(obj(interaction["member"])?.["user"])?.["id"];
  if (typeof guildId !== "string" || !SNOWFLAKE_RE.test(guildId)) return notAvailable();
  if (typeof userId !== "string" || !SNOWFLAKE_RE.test(userId)) return notAvailable();

  const deps = await hub();
  const binding = parseKitBinding(deps.kitBinding?.hubGuildId, deps.kitBinding?.discordGuildId);
  if (!binding || binding.discordGuildId !== guildId) return notAvailable();

  // The one clock read of this call: the expiry comparison, every age and every stale band use it.
  const now = deps.clock.now();
  const tenant = deps.tenant.withClock(fixedClock(now));
  const guild = { guildId: binding.hubGuildId };
  const login = await lookupHash(deps.keys, "discord-login", userId);
  const found = (await tenant.query(guild, "memberFindByLogin", { discord_login_hmac: login })).rows;
  const member = found.length === 1 ? found[0] : undefined;
  const memberId = member?.["member_id"];
  if (!member || typeof memberId !== "string" || !ID_RE.test(memberId) || member["status"] !== "active" || !ROLES.has(member["role"])) return notAvailable();
  const status = (await tenant.query(guild, "guildGet", {})).rows[0]?.["status"];
  if (status !== "active" && status !== "frozen") return notAvailable();
  const served = (await tenant.query({ guildId: binding.hubGuildId, memberId }, "sectionListMember", {})).rows.map((r) => serveSection(r, now)).sort(byKey("kind"));
  return ephemeral(renderKit(served));
}
