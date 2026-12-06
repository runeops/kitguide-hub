// H-06a: the cross-tenant isolation harness (G1-SLICES H-06 acceptance: "cross-tenant read fails"; MODULE rules 10
// and 11). It seeds a world of guilds, members and identities once, sends one signed read per identity through the
// real router, and reports every violation as a finding (a pure check, so a test asserts `[]`). GET /v1/me
// (test/integration/me.test.ts) is its first route; H-06b points the same harness at the guild addon matrix
// (test/integration/guild-addons.test.ts) with another ReadProbe (expected status per identity, the markers each
// identity may see and, for the matrix only, the same-guild sharer member ids it may name: ReadProbe.allowedIds).
//
// The world (synthetic only: random ids and throwaway keys made at run time, no real guild or member data):
//   * guilds A and B (active), each with an owner, an officer, a plain member, a pending member, a suspended member,
//     a member whose device was revoked, and a member who was removed (their member row deleted; the device's key is
//     kept so it can still sign);
//   * guild F (frozen) and guild C (closed), one plain member each;
//   * every member but the removed one holds one live, covered addons.inventory section whose one entry's family is
//     a marker unique to that member (e.g. "iso-a-officer-mark"), under an active consent;
//   * H-06b: guild A also has three active non-sharers: one who never shared, one whose consent was revoked (its
//     section deleted with it), and one whose section expired (the row is still stored, but not live); guild F's
//     owner holds no section either;
//   * identities that hold no member: a device never paired in A, a device of A signing for B, a device of A signing
//     for A with B's id in the header, and an unauthenticated caller (no signing headers).
// A finding names the identity and the rule it broke; it never quotes a response value.
import { expect } from "vitest";
import { encryptAtRest, importHubKeys, lookupHash } from "../src/crypto/at-rest.ts";
import { sha256, toBase64Url, toHex, utf8Bytes } from "../src/crypto/encoding.ts";
import { RETENTION_MS } from "../src/db/columns.ts";
import { fakeSnowflake } from "./fake-discord.ts";
import { addMember, HOST, seedGuild, T0, TestDevice, type Hub, type Role, type Status, type TestMember } from "./helpers-hub.ts";

export type GuildTag = "A" | "B" | "F" | "C";

export type IdentityKind =
  | "owner"
  | "officer"
  | "member"
  | "pending"
  | "suspended"
  | "revoked_device"
  | "removed_member"
  | "non_sharer"
  | "unknown_device"
  | "other_guild"
  | "header_guild_mismatch"
  | "unauthenticated";

export interface Identity {
  /** e.g. "A officer": the test name of the case. */
  readonly label: string;
  readonly kind: IdentityKind;
  /** The guild the identity belongs to, or null (unauthenticated). */
  readonly home: GuildTag | null;
  /** The guild the request is signed for. */
  readonly signFor: GuildTag | null;
  /** The guild named in the Kitguide-Guild header, when it differs from signFor. */
  readonly headerGuild?: GuildTag;
  /** The member whose device signs (absent for an unknown device or an unauthenticated caller). */
  readonly member?: TestMember;
  /** The signing device (absent: unauthenticated). */
  readonly device?: TestDevice;
  /** The marker in this identity's own section, when it holds one (the removed member's rows are gone). */
  readonly marker?: string;
}

export interface IsolationGuild {
  readonly tag: GuildTag;
  readonly guildId: string;
  readonly status: "active" | "frozen" | "closed";
  /** Members seeded in this guild, the removed one included. */
  readonly members: readonly TestMember[];
}

export interface Seeded {
  readonly guildTag: GuildTag;
  readonly memberId: string;
  readonly marker: string;
  /** The member's status (H-06b: only an active member's sections are listed in the matrix). */
  readonly status: Status;
}

export interface IsolationWorld {
  readonly hub: Hub;
  readonly guilds: Readonly<Record<GuildTag, IsolationGuild>>;
  readonly identities: readonly Identity[];
  /** Every marker still stored live and covered, with its guild and member. */
  readonly stored: readonly Seeded[];
  /** H-06b: markers of sections that are not live or not covered (revoked consent, expired): nobody may see them. */
  readonly unlisted: readonly Seeded[];
}

/** A section body as the upload route stores it (the validator's section, re-serialized), with one marked entry. */
export function markedSection(marker: string, observedAt: string): Record<string, unknown> {
  return {
    kind: "addons.inventory",
    section_version: 1,
    consent_group: "addons.inventory",
    observed_at: observedAt,
    source: "addon_files",
    confidence: "verified",
    entries: [{ family: marker, version: "1.2.3", managed: true, forever_compatible: true }],
  };
}

/**
 * Store `marker`'s section for `memberId` directly through the tenant layer, as an accepted upload leaves it: an active
 * consent at the current versions, then the section from that consent row (received and refreshed at the hub clock,
 * expiring 30 days on). `observedMs` defaults to one minute before the hub clock.
 */
export async function storeMarkedSection(hub: Hub, guildId: string, memberId: string, marker: string, observedMs = hub.now - 60_000): Promise<void> {
  const ctx = { guildId, memberId };
  await hub.tenant.query(ctx, "consentGrant", { consent_group: "addons.inventory", audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
  const body = JSON.stringify(markedSection(marker, new Date(observedMs).toISOString()));
  const r = await hub.tenant.query(ctx, "sectionStore", {
    kind: "addons.inventory", observed_at: observedMs, observed_sub_ns: 0, expires_at: hub.now + RETENTION_MS,
    content_hash: await sha256(utf8Bytes(body)), body, consent_group: "addons.inventory", catalog_version: 1, section_version: 1,
  });
  if (r.changes !== 1) throw new Error("isolation seed: section not stored");
}

const markerFor = (tag: GuildTag, kind: string) => `iso-${tag.toLowerCase()}-${kind.replaceAll("_", "-")}-mark`;

/** Seed the world described at the top of this file on `hub`. */
export async function seedIsolationWorld(hub: Hub): Promise<IsolationWorld> {
  const identities: Identity[] = [];
  const stored: Seeded[] = [];
  const unlisted: Seeded[] = [];
  const guilds = {} as Record<GuildTag, IsolationGuild>;

  const withSection = async (tag: GuildTag, guildId: string, m: TestMember, kind: IdentityKind, status: Status = "active"): Promise<string> => {
    const marker = markerFor(tag, kind);
    await storeMarkedSection(hub, guildId, m.memberId, marker);
    stored.push({ guildTag: tag, memberId: m.memberId, marker, status });
    return marker;
  };

  for (const tag of ["A", "B"] as const) {
    const g = await seedGuild(hub);
    const members: TestMember[] = [g.owner];
    identities.push({ label: `${tag} owner`, kind: "owner", home: tag, signFor: tag, member: g.owner, device: g.owner.device, marker: await withSection(tag, g.guildId, g.owner, "owner") });
    const plain: [IdentityKind, Role, Status][] = [["officer", "officer", "active"], ["member", "member", "active"], ["pending", "member", "pending"], ["suspended", "member", "suspended"], ["revoked_device", "member", "active"], ["removed_member", "member", "active"]];
    for (const [kind, role, status] of plain) {
      const m = await addMember(hub, g.guildId, role, status);
      members.push(m);
      const marker = await withSection(tag, g.guildId, m, kind, status);
      if (kind === "revoked_device") await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
      if (kind === "removed_member") {
        // Removing a member deletes its device, consents and sections with it (ON DELETE CASCADE).
        await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId);
        stored.splice(stored.findIndex((s) => s.marker === marker), 1);
        identities.push({ label: `${tag} ${kind}`, kind, home: tag, signFor: tag, member: m, device: m.device });
      } else {
        identities.push({ label: `${tag} ${kind}`, kind, home: tag, signFor: tag, member: m, device: m.device, marker });
      }
    }
    if (tag === "A") {
      // H-06b: active members of A who share nothing live: never shared, consent revoked, section expired.
      for (const why of ["never", "revoked", "expired"] as const) {
        const m = await addMember(hub, g.guildId);
        members.push(m);
        const ctx = { guildId: g.guildId, memberId: m.memberId };
        if (why !== "never") {
          const marker = `iso-a-non-sharer-${why}-mark`;
          await storeMarkedSection(hub, g.guildId, m.memberId, marker);
          unlisted.push({ guildTag: tag, memberId: m.memberId, marker, status: "active" });
          if (why === "revoked") await hub.tenant.query(ctx, "consentRevoke", { consent_group: "addons.inventory", revoked_at: hub.now });
          // Expired at the hub clock: still stored (no purge has run), never live (expires_at > now is false).
          else await hub.raw("UPDATE section SET received_at = ?, refreshed_at = ?, expires_at = ? WHERE guild_id = ? AND member_id = ?", hub.now - RETENTION_MS, hub.now - RETENTION_MS, hub.now, g.guildId, m.memberId);
        }
        identities.push({ label: `${tag} non_sharer (${why})`, kind: "non_sharer", home: tag, signFor: tag, member: m, device: m.device });
      }
    }
    guilds[tag] = { tag, guildId: g.guildId, status: "active", members };
  }

  for (const [tag, status] of [["F", "frozen"], ["C", "closed"]] as const) {
    const g = await seedGuild(hub, status);
    const m = await addMember(hub, g.guildId);
    // Seed while the guild state allows nothing to refuse it (the tenant layer writes directly; no route runs).
    identities.push({ label: `${tag} member (${status} guild)`, kind: "member", home: tag, signFor: tag, member: m, device: m.device, marker: await withSection(tag, g.guildId, m, "member") });
    guilds[tag] = { tag, guildId: g.guildId, status, members: [g.owner, m] };
  }

  const a = identities.find((i) => i.label === "A member");
  if (!a?.member) throw new Error("isolation seed: no A member");
  identities.push({ label: "unknown device in A", kind: "unknown_device", home: "A", signFor: "A", device: await TestDevice.create() });
  identities.push({ label: "A member signing for B", kind: "other_guild", home: "A", signFor: "B", member: a.member, device: a.member.device });
  identities.push({ label: "A member signing for A, B in the header", kind: "header_guild_mismatch", home: "A", signFor: "A", headerGuild: "B", member: a.member, device: a.member.device });
  identities.push({ label: "unauthenticated", kind: "unauthenticated", home: null, signFor: null });
  return { hub, guilds, identities, stored, unlisted };
}

/** A read route under test: what each identity must get, and which markers a 200 may (and, if complete, must) show. */
export interface ReadProbe {
  readonly method: "GET";
  readonly path: string;
  /** [status, error code] for this identity; the code is null for a 200. */
  expected(world: IsolationWorld, id: Identity): readonly [number, string | null];
  /** The markers this identity may see in a 200. */
  visible(world: IsolationWorld, id: Identity): readonly string[];
  /** A 200 must show every visible marker (an export of one's own rows), not only a subset. */
  readonly complete: boolean;
  /** JSON keys a response must never carry, at any depth (ids, keys, codes, raw rows). Default: FORBIDDEN_KEYS. */
  readonly forbiddenKeys?: readonly string[];
  /**
   * H-06b: the world ids a 200 for this identity may show: only member ids (a matrix names its visible same-guild
   * sharers). Default: none, so any world id in a response is a finding. When the probe is complete, every allowed id
   * must appear too. A guild or device id here is itself a finding (the harness never lets those through).
   */
  allowedIds?(world: IsolationWorld, id: Identity): readonly string[];
}

/** Keys of raw rows or secrets that no read payload carries (MODULE rules 5 and 11; KG §6). */
export const FORBIDDEN_KEYS = [
  "guild_id", "member_id", "device_id", "public_key", "discord_id", "discord_id_enc", "discord_id_hmac", "discord_login_hmac",
  "role_connection_enc", "content_hash", "body", "code", "code_hash", "invite_code", "pairing_code", "request_hash", "signature", "key_hash", "revoked_at",
] as const;

/** H-06b: FORBIDDEN_KEYS less member_id, for a read that names same-guild sharers (the guild addon matrix) and nothing else. */
export const SHARER_FORBIDDEN_KEYS: readonly string[] = FORBIDDEN_KEYS.filter((k) => k !== "member_id");

export interface Probed {
  readonly id: Identity;
  readonly status: number;
  readonly text: string;
  readonly headers: Headers;
}

/** Send `probe` once as each identity (a fresh signed request each, so no timestamp is reused). */
export async function probeAll(world: IsolationWorld, probe: ReadProbe): Promise<Probed[]> {
  const out: Probed[] = [];
  for (const id of world.identities) out.push(await probeOne(world, probe, id));
  return out;
}

export async function probeOne(world: IsolationWorld, probe: ReadProbe, id: Identity): Promise<Probed> {
  const { hub } = world;
  let req: Request;
  if (!id.device || !id.signFor) {
    req = new Request(`${HOST}${probe.path}`, { method: probe.method });
  } else {
    const headerGuildId = id.headerGuild ? world.guilds[id.headerGuild].guildId : undefined;
    req = await hub.sign(id.device, world.guilds[id.signFor].guildId, probe.method, probe.path, undefined, headerGuildId ? { headerGuildId } : {});
  }
  const res = await hub.call(req);
  return { id, status: res.status, text: await res.text(), headers: res.headers };
}

/** Every key of a JSON value, at any depth. */
function keysOf(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(v)) for (const x of v) keysOf(x, out);
  else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      out.add(k);
      keysOf(x, out);
    }
  }
  return out;
}

/**
 * Pure: every isolation violation in `probed` (empty when the route holds). Checks, per identity:
 *   * the status and error code are the probe's expected ones, and an error body is exactly {"ok":false,"error"} (it
 *     says nothing about any member);
 *   * no guild id, member id or device id of the world appears anywhere in the body or headers (so no row of
 *     another guild_id, nor of another member, is identified), except, in a 200, the member ids probe.allowedIds
 *     names (and, for a complete probe, each of those must appear); no forbidden key appears;
 *   * a 200 shows no marker outside probe.visible (another guild's rows, another member's own-only rows), and, when
 *     the probe is complete, every visible one;
 *   * every response is uncached (Cache-Control: no-store).
 */
export function isolationFindings(world: IsolationWorld, probe: ReadProbe, probed: readonly Probed[]): string[] {
  const findings: string[] = [];
  const ids = [
    ...Object.values(world.guilds).flatMap((g) => [g.guildId, ...g.members.flatMap((m) => [m.memberId, m.device.deviceId])]),
    ...world.identities.flatMap((i) => (i.device ? [i.device.deviceId] : [])),
  ];
  const memberIds = new Set(Object.values(world.guilds).flatMap((g) => g.members.map((m) => m.memberId)));
  const allMarkers = new Set([...world.identities.flatMap((i) => (i.marker ? [i.marker] : [])), ...world.stored.map((s) => s.marker), ...world.unlisted.map((s) => s.marker)]);
  const forbidden = new Set<string>(probe.forbiddenKeys ?? FORBIDDEN_KEYS);
  for (const p of probed) {
    const at = p.id.label;
    const [status, code] = probe.expected(world, p.id);
    if (p.status !== status) findings.push(`${at}: status ${String(p.status)}, expected ${String(status)}`);
    if (p.headers.get("Cache-Control") !== "no-store") findings.push(`${at}: not Cache-Control: no-store`);
    const allowed = new Set(code === null && probe.allowedIds ? probe.allowedIds(world, p.id) : []);
    for (const x of allowed) if (!memberIds.has(x)) findings.push(`${at}: the probe allows an id that is not a member id`);
    const surface = `${p.text}\n${JSON.stringify([...p.headers.entries()])}`;
    if (ids.some((x) => surface.includes(x) && !(memberIds.has(x) && allowed.has(x)))) findings.push(`${at}: an id appears in the response`);
    if (probe.complete && p.status === 200) for (const x of allowed) if (!p.text.includes(x)) findings.push(`${at}: misses a member id it may see`);
    let body: unknown;
    try {
      body = JSON.parse(p.text);
    } catch {
      findings.push(`${at}: body is not JSON`);
      continue;
    }
    const keys = keysOf(body);
    for (const k of forbidden) if (keys.has(k)) findings.push(`${at}: forbidden key ${k}`);
    if (code !== null) {
      if (JSON.stringify(body) !== JSON.stringify({ ok: false, error: code })) findings.push(`${at}: error body is not exactly {"ok":false,"error":"${code}"}`);
      continue;
    }
    const visible = new Set(probe.visible(world, p.id));
    for (const mk of allMarkers) {
      const shown = p.text.includes(mk);
      if (shown && !visible.has(mk)) findings.push(`${at}: shows a row it may not see (${mk})`);
      if (!shown && visible.has(mk) && probe.complete) findings.push(`${at}: misses its own row (${mk})`);
    }
  }
  return findings;
}

/**
 * "Revoked device and removed member get nothing at once": in guild A, a fresh active member with a marked section
 * reads 200 and sees it; right after its device is revoked the very next read is `revoked` (expected [401,
 * "auth_invalid"] for GET /v1/me); another fresh member is removed (its row deleted) and its very next read is
 * `removed`. Returns findings, like isolationFindings.
 */
export async function cutOffFindings(world: IsolationWorld, probe: ReadProbe, want: { readonly revoked: readonly [number, string]; readonly removed: readonly [number, string] }): Promise<string[]> {
  const { hub } = world;
  const A = world.guilds.A;
  const findings: string[] = [];
  for (const [what, cut] of [
    ["revoked", (m: TestMember) => hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, A.guildId, m.device.deviceId)],
    ["removed", (m: TestMember) => hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", A.guildId, m.memberId)],
  ] as const) {
    const m = await addMember(hub, A.guildId);
    const marker = `iso-a-cut-${what}-mark`;
    await storeMarkedSection(hub, A.guildId, m.memberId, marker);
    const id: Identity = { label: `A member, then ${what}`, kind: "member", home: "A", signFor: "A", member: m, device: m.device, marker };
    const before = await probeOne(world, probe, id);
    if (before.status !== 200 || !before.text.includes(marker)) findings.push(`${id.label}: did not read its own row before the cut`);
    await cut(m);
    const after = await probeOne(world, probe, id);
    const [status, code] = want[what];
    if (after.status !== status || after.text !== JSON.stringify({ ok: false, error: code })) findings.push(`${id.label}: the next read was not ${String(status)} ${code}`);
    if (after.text.includes(marker)) findings.push(`${id.label}: still sees its row after the cut`);
  }
  return findings;
}

/**
 * Every form a stored byte string could take if it slipped into a JSON body or a header: hex (both cases), base64
 * (padded and not), base64url, a UTF-8 or Latin-1 decode, and the shapes a serialized Uint8Array or number array takes.
 */
export function byteForms(label: string, b: Uint8Array): [string, string][] {
  const buf = Buffer.from(b);
  const b64 = buf.toString("base64");
  return [
    [`${label} hex`, toHex(b)], [`${label} HEX`, toHex(b).toUpperCase()], [`${label} base64`, b64], [`${label} base64 unpadded`, b64.replace(/=+$/, "")],
    [`${label} base64url`, toBase64Url(b)], [`${label} utf8`, new TextDecoder().decode(b)], [`${label} latin1`, buf.toString("latin1")],
    [`${label} JSON Uint8Array`, JSON.stringify(b)], [`${label} JSON array`, JSON.stringify(Array.from(b))],
  ];
}
/** A text value as itself and as the bytes of its UTF-8 encoding in every byteForms form. */
export const textForms = (label: string, t: string): [string, string][] => [[`${label} utf8`, t], ...byteForms(label, utf8Bytes(t)).filter(([l]) => !l.endsWith(" utf8"))];
/** The labels of the forms found in `surface`. */
export const leaks = (surface: string, forms: readonly [string, string][]) => forms.filter(([, v]) => surface.includes(v)).map(([l]) => l);
/** A response's body and headers as one text (consumes the body). */
export const surfaceOf = async (res: Response) => `${await res.text()}\n${JSON.stringify([...res.headers.entries()])}`;

/**
 * H-06b: link `memberId` to a synthetic Discord account as the H-04d callback stores it (D-025): the ID's ciphertext
 * and lookup hash, the role-connection token's ciphertext, and the login hash. Returns the fixture values and every
 * form of each (`forms`) that must never appear in a read response, for `leaks`.
 */
export async function linkDiscord(hub: Hub, guildId: string, memberId: string) {
  const keys = await importHubKeys(hub.secrets);
  const raw = fakeSnowflake();
  const token = `synthetic-role-token-${toHex(crypto.getRandomValues(new Uint8Array(8)))}`;
  const row = { guildId, memberId };
  const fixture = {
    raw, token,
    enc: await encryptAtRest(keys, { ...row, column: "discord_id_enc" }, raw),
    hmac: await lookupHash(keys, "discord-id", raw),
    login: await lookupHash(keys, "discord-login", raw),
    roleConn: await encryptAtRest(keys, { ...row, column: "role_connection_enc" }, token),
  };
  await hub.tenant.query(row, "memberLinkDiscord", { discord_id_enc: fixture.enc, discord_id_hmac: fixture.hmac, role_connection_enc: fixture.roleConn, updated_at: T0 });
  await hub.raw("UPDATE member SET discord_login_hmac = ? WHERE guild_id = ? AND member_id = ?", fixture.login, guildId, memberId);
  const forms = [
    ...textForms("raw Discord ID", raw), ...textForms("role-connection token", token),
    ...byteForms("discord_id_enc", fixture.enc), ...byteForms("discord_id_hmac", fixture.hmac), ...byteForms("discord_login_hmac", fixture.login), ...byteForms("role_connection_enc", fixture.roleConn),
  ];
  return { ...fixture, forms };
}

/** Assert the harness found nothing (one readable failure listing every finding). */
export function expectNoFindings(findings: readonly string[]): void {
  expect(findings).toEqual([]);
}
