// H-03 acceptance on local D1: tenant tables carry guild_id NOT NULL with a leading index; every column is
// allowlisted, typed and bounded; Discord IDs and tokens are ciphertext only; retention is enforced.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIENCES, COLUMNS, HUB_CONFIG_TABLES, RETENTION_MS, TEXT_CLASSES, type ColumnSpec } from "../../src/db/columns.ts";
import type { D1PreparedStatement } from "../../src/db/d1.ts";
import { CATALOG_KEY_RE } from "../../src/db/tenant.ts";
import { bytes, localD1s, newId, schemaOf, sqlError, type LocalD1s, type Schema } from "../helpers-d1.ts";
import { allowlistFindings, discordFindings, strictFindings, tenantFindings } from "../helpers-schema.ts";
import { ROOT } from "../helpers.ts";

const MEMBERS = COLUMNS.members as Record<string, Record<string, ColumnSpec>>;
const FORGET = COLUMNS.forget_log as Record<string, Record<string, ColumnSpec>>;
const T0 = 1_800_000_000_000;

let d1: LocalD1s;
let members: Schema;
let forgetLog: Schema;
const guildId = newId();
const memberId = newId();
const deviceId = newId();
let policyVersion = 100;

beforeAll(async () => {
  d1 = await localD1s();
  members = await schemaOf(d1.members);
  forgetLog = await schemaOf(d1.forgetLog);
  await d1.members.prepare("INSERT INTO guild (guild_id, status, created_at) VALUES (?, 'active', ?)").bind(guildId, T0).run();
  await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?)").bind(guildId, memberId, T0, T0).run();
  await d1.members.prepare("INSERT INTO device (guild_id, member_id, device_id, key_alg, public_key, created_at) VALUES (?, ?, ?, 'ed25519', ?, ?)").bind(guildId, memberId, deviceId, bytes(32), T0).run();
});
afterAll(() => d1?.dispose());

/** A valid row for `table`, built from the allowlist, under the seeded guild and member. */
function validRow(table: string): Record<string, string | number | null | Uint8Array> {
  const row: Record<string, string | number | null | Uint8Array> = {};
  for (const [col, spec] of Object.entries(MEMBERS[table] ?? {})) {
    if (spec.class === "rowid") continue;
    if (spec.nullable) { row[col] = null; continue; }
    if (col === "guild_id") row[col] = table === "guild" ? newId() : guildId;
    else if (col === "member_id") row[col] = table === "member" ? newId() : memberId;
    else if (spec.class === "id") row[col] = newId();
    else if (spec.class === "enum" || spec.class === "code_enum") row[col] = spec.values?.[0] ?? "";
    else if (spec.class === "char_key") row[col] = "kelvan-doru";
    // Primary-key catalog keys get a fresh value so probes never collide with earlier rows.
    else if (spec.class === "catalog_key") row[col] = (table === "section" && col === "kind") || (table === "consent" && col === "consent_group") ? `k${newId()}` : "addons.inventory";
    else if (spec.class === "section_json") row[col] = JSON.stringify({ kind: "addons.inventory", entries: [] });
    else if (spec.class === "time_ms") row[col] = col === "expires_at" ? T0 + 1000 : T0;
    else if (spec.class === "version" || spec.class === "limit" || spec.class === "count") row[col] = 1;
    else if (spec.class === "sub_ms_ns" || spec.class === "hash_position") row[col] = 0;
    else row[col] = bytes(32);
  }
  // H-04b: a nonce row names a real device (foreign key + guard) and lives at least 10 minutes; a policy row's
  // key must be new (0003 already holds version 1 of each policy).
  if (table === "request_nonce") Object.assign(row, { device_id: deviceId, request_ts: T0 + policyVersion, expires_at: T0 + 600_000 });
  if (table === "guard_policy") row["version"] = ++policyVersion;
  return row;
}

const insertSql = (table: string, row: Record<string, unknown>) =>
  `INSERT INTO ${table} (${Object.keys(row).join(", ")}) VALUES (${Object.keys(row).map(() => "?").join(", ")})`;
const insert = (table: string, row: Record<string, string | number | null | Uint8Array>) => sqlError(d1.members, insertSql(table, row), ...Object.values(row));

describe("member D1 schema", () => {
  it("has the H-03 tables, H-04b's, H-04c's, H-04d's, H-04e's, H-05b1's and H-07c's (the forget manifest is checked separately)", () => {
    expect(members.tables.map((t) => t.name).sort()).toEqual(Object.keys(MEMBERS).sort());
  });

  it("every tenant table has guild_id NOT NULL and an index leading with it", () => {
    const config: readonly string[] = HUB_CONFIG_TABLES;
    expect(tenantFindings(members.tables.filter((t) => !config.includes(t.name)))).toEqual([]);
  });

  it("the only exempt table is the hub config table guard_policy: no guild, member, device or Discord column", () => {
    expect(HUB_CONFIG_TABLES).toEqual(["guard_policy"]);
    // MODULE rule 10 names the exemption (Kitguide Lead ruling 2026-12-03).
    const rule10 = /^10\. .*$/m.exec(readFileSync(join(ROOT, "docs/MODULE.md"), "utf8"))?.[0] ?? "";
    expect(rule10).toContain("Sole exemption: hub config tables listed in `HUB_CONFIG_TABLES` (today only `guard_policy`), which must never hold guild, member or device data; a test pins that list");
    const policy = members.tables.find((t) => t.name === "guard_policy");
    expect(policy?.columns.map((c) => `${c.name}:${c.type}`)).toEqual(["policy:TEXT", "version:INTEGER", "state:TEXT"]);
    expect(tenantFindings(policy ? [policy] : [])).toContain("guard_policy: no guild_id column");
  });

  it("every table is STRICT", () => {
    expect(strictFindings([...members.tables, ...forgetLog.tables])).toEqual([]);
  });

  it("every column is in src/db/columns.ts with its type, nullability and an inline CHECK", () => {
    expect(allowlistFindings(members.tables, MEMBERS)).toEqual([]);
    expect(allowlistFindings(forgetLog.tables, FORGET)).toEqual([]);
  });

  it("Discord ID and token columns exist only as BLOB *_enc / *_hmac", () => {
    expect(discordFindings([...members.tables, ...forgetLog.tables], { ...MEMBERS, ...FORGET })).toEqual([]);
    const member = members.tables.find((t) => t.name === "member");
    const blobs = member?.columns.filter((c) => c.type === "BLOB").map((c) => c.name);
    expect(blobs).toEqual(["discord_id_enc", "discord_id_hmac", "role_connection_enc", "discord_login_hmac"]);
  });

  it("the only TEXT column that is not an id, enum or catalog key is section.body (catalogued, bounded JSON)", () => {
    const free = Object.entries(MEMBERS).flatMap(([t, cols]) =>
      Object.entries(cols).filter(([, s]) => s.class === "section_json").map(([c]) => `${t}.${c}`));
    expect(free).toEqual(["section.body"]);
  });

  // H-04e: pair_claim's BEFORE INSERT guard (member migration 0006) refuses any row without a live pairing code, and
  // pair_claim is never updated. Its column CHECKs are probed with the guard switched off by ADR 0001's replacement
  // procedure (an empty v2 row enabled, then v1 disabled; restored after), on this throwaway D1 only. The guard
  // itself is tested in test/integration/pair.test.ts. H-05b1: upload_claim's BEFORE INSERT guard (member migration
  // 0007) refuses a row without an active consent and otherwise never stores it (RAISE(IGNORE)); probed the same way.
  // The guard is tested in test/integration/upload-transaction.test.ts.
  const GUARDED: Readonly<Record<string, string>> = { pair_claim: "pair_claim_guard", upload_claim: "upload_claim_guard" };
  const guardOff = async <T>(table: string, fn: () => Promise<T>): Promise<T> => {
    const policy = GUARDED[table];
    if (policy === undefined) return fn();
    await d1.members.prepare("INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES (?, 2, 'enabled')").bind(policy).run();
    await d1.members.prepare("UPDATE guard_policy SET state = 'enabled' WHERE policy = ? AND version = 2").bind(policy).run();
    await d1.members.prepare("UPDATE guard_policy SET state = 'disabled' WHERE policy = ? AND version = 1").bind(policy).run();
    try {
      return await fn();
    } finally {
      await d1.members.prepare("UPDATE guard_policy SET state = 'enabled' WHERE policy = ? AND version = 1").bind(policy).run();
      await d1.members.prepare("UPDATE guard_policy SET state = 'disabled' WHERE policy = ? AND version = 2").bind(policy).run();
    }
  };

  it("a valid row inserts into every table (the probes below start from it)", async () => {
    expect(await insert("pair_claim", validRow("pair_claim"))).toMatch(/kg_pair_code/);
    expect(await insert("upload_claim", validRow("upload_claim"))).toMatch(/kg_upload_consent/);
    for (const t of Object.keys(MEMBERS)) expect([t, await guardOff(t, () => insert(t, validRow(t)))]).toEqual([t, null]);
  });

  // Free text, a WoW path, an account folder name, a BattleTag-shaped value, an email, a long number, an
  // over-long value and uppercase: every TEXT column must refuse all of them.
  const BAD_TEXT = ["hello world", "C:/Program Files/World of Warcraft/_retail_/WTF/Account/X", "ACCOUNTNAME", "Name#1234", "a@b.example", "123456789012345678", "a".repeat(140), "Guild"];
  const textColumns = Object.entries(MEMBERS).flatMap(([t, cols]) =>
    Object.entries(cols).filter(([, s]) => ["id", "enum", "code_enum", "catalog_key"].includes(s.class)).map(([c]) => [t, c] as const));

  // H-04d: pairing's BEFORE INSERT guard (member migration 0005) runs before the column CHECKs and would refuse a bad
  // row first, so its CHECKs are probed on the UPDATE path instead (no trigger there): a valid row, then the bad value.
  const BEFORE_INSERT_GUARDED: readonly string[] = ["pairing"];
  const probe = async (table: string, col: string, bad: string) => {
    if (!BEFORE_INSERT_GUARDED.includes(table)) return guardOff(table, () => insert(table, { ...validRow(table), [col]: bad }));
    const row = { ...validRow(table), member_id: newId() };
    await d1.members.prepare("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) VALUES (?, ?, 'member', 'active', ?, ?)").bind(guildId, row.member_id, T0, T0).run();
    expect(await insert(table, row)).toBeNull();
    return sqlError(d1.members, `UPDATE ${table} SET ${col} = ? WHERE guild_id = ? AND member_id = ?`, bad, guildId, row.member_id);
  };

  it.each(textColumns)("%s.%s refuses free text, paths, account names and other non-catalog values", async (table, col) => {
    for (const bad of BAD_TEXT) {
      const err = await probe(table, col, bad);
      expect([bad, err]).toEqual([bad, expect.stringMatching(/CHECK constraint failed/)]);
    }
  });

  // hub-hardening-migrations (ADR 0001, "The NUL blind spot"): length() and GLOB stop at a NUL byte. Every TEXT column, derived from
  // the allowlist, takes a NUL first, middle, last, appended and appended with junk. A table outside NUL_BLIND_TABLES (the closed set of
  // member 0001-0010 and forget_log 0001-0002, whose landed CHECKs are never edited) refuses all five, on INSERT and UPDATE; the blind
  // set accepts exactly its class's pinned variants, so a fix fails the pin and shrinks it. The tenant layer: test/unit/nul-bind.test.ts.
  const nulVariants = (v: string): [string, string][] => [["first", "\0" + v.slice(1)], ["middle", v.slice(0, v.length >> 1) + "\0" + v.slice((v.length >> 1) + 1)], ["last", v.slice(0, -1) + "\0"], ["appended", v + "\0"], ["appended with junk", v + "\0C:/Users/x"]];
  const NUL_BLIND_TABLES = ["attempt", "attempt_counter", "audit", "consent", "contact_consent", "device", "forget_event", "guard_policy", "guild", "invite", "member", "oauth_state", "pair_claim", "pairing", "replay_cursor", "request_nonce", "section", "tombstone", "upload_claim"];
  const TAIL = ["appended", "appended with junk"];
  const NUL_BLIND_VARIANTS: Partial<Record<ColumnSpec["class"], string[]>> = { id: TAIL, code_enum: ["middle", "last", ...TAIL], catalog_key: ["middle", "last", ...TAIL], section_json: TAIL };
  const accepted = (table: string, spec: ColumnSpec) => (NUL_BLIND_TABLES.includes(table) ? NUL_BLIND_VARIANTS[spec.class] ?? [] : []);
  const REFUSED = /CHECK constraint failed|kg_nul_/;
  const nulColumns = Object.entries(MEMBERS).flatMap(([t, cols]) => Object.entries(cols).filter(([, s]) => TEXT_CLASSES.includes(s.class)).map(([c]) => [t, c] as const));

  it("the NUL-blind table set is closed: the tables of migrations 0001-0010 and forget_log 0001-0002; every other table is character_claim", () => {
    expect([NUL_BLIND_TABLES.length, NUL_BLIND_TABLES.filter((t) => !(t in MEMBERS) && !(t in FORGET))]).toEqual([19, []]);
    expect([...Object.keys(MEMBERS), ...Object.keys(FORGET)].filter((t) => !NUL_BLIND_TABLES.includes(t)).sort()).toEqual(["character_claim"]);
  });

  // A pinned variant must really insert (review 1): each probe row hangs off fresh parents (guild, member, device, invite) keyed by the probed
  // value where the column is such a key, and the probed table's guard triggers are off by ADR 0001's procedure (a spare version 65535
  // enabled first, restored after), so only the CHECKs and foreign keys answer. A kg_nul_ trigger (the fix) is never switched off.
  const guardsOff = async <T>(table: string, fn: () => Promise<T>): Promise<T> => {
    const sqls = (await d1.members.prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? AND sql NOT LIKE '%kg_nul_%'").bind(table).all<{ sql: string }>()).results;
    const pairs = [...new Set(sqls.flatMap((t) => [...t.sql.matchAll(/guard_policy WHERE policy = '(\w+)' AND version = (\d+)/g)].map((m) => `${m[1]}:${m[2]}`)))].map((k) => k.split(":") as [string, string]);
    const set = (p: string, v: string | number, st: string) => d1.members.prepare("UPDATE guard_policy SET state = ? WHERE policy = ? AND version = ?").bind(st, p, v).run();
    const on = (await d1.members.prepare("SELECT policy, version FROM guard_policy WHERE state = 'enabled'").all<{ policy: string; version: number }>()).results;
    const live = pairs.filter(([p, v]) => on.some((r) => r.policy === p && String(r.version) === v));
    for (const [p, v] of live) { await d1.members.prepare("INSERT OR IGNORE INTO guard_policy (policy, version, state) VALUES (?, 65535, 'enabled')").bind(p).run(); await set(p, 65535, "enabled"); await set(p, v, "disabled"); }
    try { return await fn(); } finally { for (const [p, v] of live) { await set(p, v, "enabled"); await set(p, 65535, "disabled"); } }
  };
  const nulRow = async (table: string, col: string, bad: string) => {
    const keys: Record<string, string> = { guild_id: newId(), member_id: newId(), device_id: newId(), invite_id: newId() };
    if (col in keys) keys[col] = bad;
    const own = (t: string) => Object.fromEntries(Object.entries(keys).filter(([c]) => c in (MEMBERS[t] ?? {})));
    for (const parent of ["guild", "member", "device", "invite"].filter((t) => t !== table)) await insert(parent, { ...validRow(parent), ...own(parent) });
    return { ...validRow(table), ...own(table), ...(table === "invite" && col === "redeemed_by" ? { redeemed_at: T0 } : {}), [col]: bad }; // a row CHECK ties redeemed_by to redeemed_at
  };

  it.each(nulColumns)("%s.%s refuses a NUL byte, but for the pinned blind variants of migrations 0001-0010", async (table, col) => {
    const blind = accepted(table, MEMBERS[table]?.[col] as ColumnSpec);
    const valid = String(validRow(table)[col] ?? newId()); // a nullable column (an id) is NULL in validRow
    for (const [at, bad] of nulVariants(valid)) {
      const err = await guardsOff(table, async () => insert(table, await nulRow(table, col, bad)));
      expect([at, err]).toEqual([at, blind.includes(at) ? null : expect.stringMatching(REFUSED)]);
    }
    if (blind.length) return; // a blind column would take the UPDATE and change the rows the later tests use
    await guardOff(table, () => insert(table, validRow(table))); // a row to UPDATE (a key clash only means one is there already)
    for (const [at, bad] of nulVariants(valid)) expect([at, await guardOff(table, () => sqlError(d1.members, `UPDATE ${table} SET ${col} = ?`, bad))]).toEqual([at, expect.stringMatching(REFUSED)]);
  });

  // forget_event is insert-only (forget_event_no_update), so only the INSERT path exists.
  it.each(Object.entries(FORGET.forget_event ?? {}).filter(([, s]) => TEXT_CLASSES.includes(s.class)).map(([c]) => c))("forget_event.%s refuses a NUL byte, but for the pinned blind variants of forget_log 0001-0002", async (col) => {
    const row: Record<string, string | number | null | Uint8Array> = { receipt_id: newId(), guild_key_hash: bytes(32), member_key_hash: bytes(32), action: "requested", at: T0, consent_group: "addons.inventory" };
    const blind = accepted("forget_event", FORGET.forget_event?.[col] as ColumnSpec);
    for (const [at, bad] of nulVariants(String(row[col]))) {
      const r = { ...row, [col]: bad };
      expect([at, await sqlError(d1.forgetLog, insertSql("forget_event", r), ...Object.values(r))]).toEqual([at, blind.includes(at) ? null : expect.stringMatching(REFUSED)]);
    }
  });

  it("section.body must be a JSON object of at most 262144 bytes", async () => {
    for (const body of ["C:/Users/x/WTF/SavedVariables/Addon.lua", JSON.stringify("free text"), "[1,2]", JSON.stringify({ a: "é".repeat(131_072) })]) {
      expect(await insert("section", { ...validRow("section"), body })).toMatch(/CHECK constraint failed/);
    }
    expect(await insert("section", { ...validRow("section"), body: JSON.stringify({ a: "x".repeat(262_100) }) })).toBeNull();
  });

  it("STRICT tables refuse a string in a BLOB column (a raw Discord id cannot land in *_enc)", async () => {
    const err = await sqlError(d1.members, "UPDATE member SET discord_id_enc = ?, discord_id_hmac = ? WHERE guild_id = ? AND member_id = ?", "123456789012345678", bytes(32), guildId, memberId);
    expect(err).toMatch(/cannot store TEXT value in BLOB column/);
  });

  it("Discord ciphertext and lookup hash are set together; a role connection needs a Discord ID", async () => {
    const set = "UPDATE member SET discord_id_enc = ?, discord_id_hmac = ?, role_connection_enc = ? WHERE guild_id = ? AND member_id = ?";
    expect(await sqlError(d1.members, set, bytes(48), null, null, guildId, memberId)).toMatch(/CHECK constraint failed/);
    expect(await sqlError(d1.members, set, null, null, bytes(64), guildId, memberId)).toMatch(/CHECK constraint failed/);
    expect(await sqlError(d1.members, set, bytes(48), bytes(32), bytes(64), guildId, memberId)).toBeNull();
  });

  it("retention: expires_at is after the last upload/heartbeat and at most 30 days after it", async () => {
    const at = (received: number, refreshed: number, expires: number) => ({ ...validRow("section"), kind: `k${newId().slice(0, 8)}`, received_at: received, refreshed_at: refreshed, expires_at: expires });
    expect(await insert("section", at(T0, T0, T0 + RETENTION_MS))).toBeNull();
    expect(await insert("section", at(T0, T0 + 5000, T0 + 5000 + RETENTION_MS))).toBeNull(); // heartbeat moved it on
    expect(await insert("section", at(T0, T0, T0 + RETENTION_MS + 1))).toMatch(/CHECK constraint failed/);
    expect(await insert("section", at(T0, T0, T0))).toMatch(/CHECK constraint failed/);
    expect(await insert("section", at(T0, T0 - 1, T0 + 1000))).toMatch(/CHECK constraint failed/); // refreshed before received
  });

  it("every catalog section kind and consent group fits the SQL catalog_key check", async () => {
    const catalog = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/catalog.json"), "utf8")) as {
      sections: { kind: string; consent_group: string }[];
      vocab: { audience: Record<string, string> };
    };
    for (const s of catalog.sections) {
      expect(s.kind).toMatch(CATALOG_KEY_RE);
      expect(await insert("consent", { ...validRow("consent"), consent_group: s.consent_group })).toBeNull();
      expect(await insert("section", { ...validRow("section"), kind: s.kind, consent_group: s.consent_group })).toBeNull();
    }
    for (const a of AUDIENCES) expect(Object.keys(catalog.vocab.audience)).toContain(a);
  });

  it("member rows are latest-only per kind (D-024): a second row for the same kind conflicts", async () => {
    const row = { ...validRow("section"), kind: "latest.only" };
    expect(await insert("section", row)).toBeNull();
    expect(await insert("section", row)).toMatch(/UNIQUE constraint failed/);
  });

  // hub-v-officer-decide (member migration 0012, Lead ruling 2026-12-19 Option A): a decide audit row needs the UPDATE right before it
  // to have applied (changes() = 1, the claim now in the decided state at the row's time) and a live subject; other actions pass.
  it("audit_character_decide_guard_v1: kg_decide_gone for a non-member subject, kg_decide_lost unless the UPDATE just before applied", async () => {
    const t = (await d1.members.prepare("SELECT tbl_name, sql FROM sqlite_master WHERE type = 'trigger' AND name = 'audit_character_decide_guard_v1'").all<{ tbl_name: string; sql: string }>()).results[0];
    expect([t?.tbl_name, t?.sql]).toEqual(["audit", expect.stringContaining("WHEN NEW.action IN ('character_approve', 'character_reject') AND EXISTS (SELECT 1 FROM guard_policy WHERE policy = 'decide_needs_claim' AND version = 1 AND state = 'enabled')")]);
    const key = "mirel-tosk";
    await d1.members.prepare("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) VALUES (?, ?, ?, 'claimed', ?)").bind(guildId, memberId, key, T0).run();
    const audit = (action: string, subject: string, at = T0 + 5) => d1.members.prepare("INSERT INTO audit (guild_id, at, actor_member_id, action, subject_member_id) VALUES (?, ?, ?, ?, ?)").bind(guildId, at, memberId, action, subject);
    const decideSql = d1.members.prepare("UPDATE character_claim SET state = 'approved', decided_at = ? WHERE guild_id = ? AND member_id = ? AND char_key = ? AND decided_at IS NULL").bind(T0 + 5, guildId, memberId, key);
    const run = async (stmts: D1PreparedStatement[]) => { try { await d1.members.batch(stmts); return null; } catch (e) { return String(e instanceof Error ? `${e.message} ${String(e.cause)}` : e); } };
    expect(await run([decideSql, audit("character_approve", newId())])).toMatch(/kg_decide_gone/);
    expect(await run([audit("character_reject", memberId)])).toMatch(/kg_decide_lost/); // no UPDATE before it
    expect(await run([decideSql, audit("character_reject", memberId)])).toMatch(/kg_decide_lost/); // applied, but not to rejected
    expect(await run([decideSql, audit("character_approve", memberId, T0 + 6)])).toMatch(/kg_decide_lost/); // another time
    expect(await run([decideSql, audit("character_approve", memberId)])).toBeNull();
    expect(await run([decideSql, audit("character_approve", memberId)])).toMatch(/kg_decide_lost/); // decided already: changes() = 0
    expect(await run([audit("character_unlink", memberId)])).toBeNull();
  });

  it("forgetting a member cascades to member-owned rows", async () => {
    const m = newId();
    await insert("member", { ...validRow("member"), member_id: m });
    for (const t of ["device", "consent", "contact_consent", "section"]) expect(await insert(t, { ...validRow(t), member_id: m })).toBeNull();
    await d1.members.prepare("DELETE FROM member WHERE guild_id = ? AND member_id = ?").bind(guildId, m).run();
    for (const t of ["device", "consent", "contact_consent", "section"]) {
      const r = await d1.members.prepare(`SELECT count(*) AS n FROM ${t} WHERE member_id = ?`).bind(m).all<{ n: number }>();
      expect([t, r.results[0]?.n]).toEqual([t, 0]);
    }
  });
});

describe("forget_log D1 schema", () => {
  it("is one table of hashed keys, a receipt id, an action, a time and (H-07a, forget_log 0002) a nullable consent group", () => {
    expect(forgetLog.tables.map((t) => t.name)).toEqual(["forget_event"]);
    const cols = forgetLog.tables[0]?.columns.map((c) => `${c.name}:${c.type}:${c.notnull ? "not null" : "null"}`);
    expect(cols).toEqual(["event_id:INTEGER:not null", "receipt_id:TEXT:not null", "guild_key_hash:BLOB:not null", "member_key_hash:BLOB:not null", "action:TEXT:not null", "at:INTEGER:not null", "consent_group:TEXT:null"]);
  });

  it("has UPDATE, DELETE and REPLACE guards", () => {
    expect(forgetLog.triggers.map((t) => t.name).sort()).toEqual(["forget_event_no_delete", "forget_event_no_replace", "forget_event_no_update"]);
  });
});

describe("schema rules fail on bad schemas", () => {
  let bad: LocalD1s;
  let tables: Schema["tables"];
  beforeAll(async () => {
    bad = await localD1s(false);
    const ddl = [
      "CREATE TABLE notes (guild_id TEXT, note TEXT) STRICT",
      "CREATE TABLE loose (guild_id TEXT NOT NULL CHECK (length(guild_id) = 32), discord_id TEXT CHECK (length(discord_id) < 30), access_token_enc TEXT CHECK (length(access_token_enc) < 9))",
      "CREATE TABLE late_index (guild_id TEXT NOT NULL CHECK (length(guild_id) = 32), member_id TEXT NOT NULL CHECK (length(member_id) = 32)) STRICT",
      "CREATE INDEX late_index_member ON late_index (member_id, guild_id)",
    ];
    for (const s of ddl) await bad.members.prepare(s).run();
    tables = (await schemaOf(bad.members)).tables;
  });
  afterAll(() => bad?.dispose());

  it("tenant rule: nullable guild_id, and no index leading with guild_id", () => {
    expect(tenantFindings(tables).sort()).toEqual([
      "late_index: no index leading with guild_id",
      "loose: no index leading with guild_id",
      "notes: guild_id must be NOT NULL",
      "notes: no index leading with guild_id",
    ]);
  });

  it("STRICT rule", () => {
    expect(strictFindings(tables)).toEqual(["loose: must be STRICT"]);
  });

  it("allowlist rule: an unlisted free-text column, and a column with no CHECK", () => {
    const allow = { notes: { guild_id: { class: "id", nullable: true } } } as Record<string, Record<string, ColumnSpec>>;
    const f = allowlistFindings(tables, allow);
    expect(f).toContain("notes.note: column not in the allowlist (could hold free text, a path or an account id)");
    expect(f).toContain("notes.guild_id: no inline CHECK (every column must be bounded)");
    expect(f).toContain("loose: table not in the column allowlist");
    expect(allowlistFindings(members.tables, { ...MEMBERS, extra: {} })).toContain("extra: in the allowlist but not in the database");
    const textAsTime = { ...MEMBERS, guild: { ...MEMBERS.guild, status: { class: "time_ms", nullable: false } } } as Record<string, Record<string, ColumnSpec>>;
    expect(allowlistFindings(members.tables, textAsTime)).toContain("guild.status: type TEXT, allowlist says INTEGER (time_ms)");
    const enumDrift = { ...MEMBERS, member: { ...MEMBERS.member, role: { class: "enum", nullable: false, values: ["member", "officer"] } } } as Record<string, Record<string, ColumnSpec>>;
    expect(allowlistFindings(members.tables, enumDrift)).toContain("member.role: SQL enum [member, officer, owner] differs from the allowlist");
  });

  it("Discord rule: a raw discord_id column and a TEXT *_enc column", () => {
    const f = discordFindings(tables, {});
    expect(f).toContain("loose.discord_id: looks like a raw Discord id, token or secret; store it as *_enc or *_hmac");
    expect(f).toContain("loose.access_token_enc: *_enc and *_hmac columns must be BLOB");
  });
});
