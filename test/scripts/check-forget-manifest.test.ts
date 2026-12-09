import { cpSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { listMigrations } from "../../scripts/apply-migrations.mjs";
import { checkForgetManifest } from "../../scripts/check-forget-manifest.mjs";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { localD1s, schemaOf, type LocalD1s, type Schema } from "../helpers-d1.ts";
import { ROOT, runScriptAsync, tempDir } from "../helpers.ts";

type Manifest = Parameters<typeof checkForgetManifest>[2];
type Tables = Schema["tables"];

let d1: LocalD1s;
let members: Tables;
let forgetLog: Tables;
beforeAll(async () => {
  d1 = await localD1s();
  members = (await schemaOf(d1.members)).tables;
  forgetLog = (await schemaOf(d1.forgetLog)).tables;
});
afterAll(() => d1?.dispose());

const M = FORGET_MANIFEST as Manifest;
/** One manifest entry (throws if absent, so spreads stay fully typed). */
const E = (table: string) => {
  const e = M[table];
  if (!e) throw new Error(`no manifest entry ${table}`);
  return e;
};
const withCols = (tables: Tables, table: string, ...cols: string[]): Tables =>
  tables.map((t) => (t.name === table ? { ...t, columns: [...t.columns, ...cols.map((name) => ({ name, type: "BLOB", notnull: false, pk: 0, def: "" }))] } : t));
const without = (m: Manifest, table: string): Manifest => Object.fromEntries(Object.entries(m).filter(([k]) => k !== table));

describe("checkForgetManifest", () => {
  it("passes the real migrations and manifest", () => {
    expect(checkForgetManifest(members, forgetLog, M)).toEqual([]);
  });

  it.each<[string, () => Parameters<typeof checkForgetManifest>, string]>([
    ["a table missing from the manifest", () => [members, forgetLog, without(M, "section")], "members.section: table is not in the forget manifest"],
    ["a new unlisted table", () => [[...members, { name: "notes", columns: [{ name: "guild_id" }] }] as Tables, forgetLog, M], "members.notes: table is not in the forget manifest"],
    ["a manifest table missing from the DB", () => [members.filter((t) => t.name !== "audit"), forgetLog, M], "members.audit: in the forget manifest but not in the database"],
    ["an unlisted Discord ciphertext column", () => [withCols(members, "member", "discord_avatar_enc"), forgetLog, M], "members.member.discord_avatar_enc: Discord column not listed"],
    ["an unlisted Discord lookup hash", () => [members, forgetLog, { ...M, member: { ...E("member"), discordColumns: ["discord_id_enc", "role_connection_enc"] } }], "members.member.discord_id_hmac: Discord column not listed"],
    ["an unlisted linked-role connection", () => [members, forgetLog, { ...M, member: { ...E("member"), discordColumns: ["discord_id_enc", "discord_id_hmac"] } }], "members.member.role_connection_enc: Discord column not listed"],
    ["a Discord column on another table", () => [withCols(members, "audit", "bot_token_enc"), forgetLog, M], "members.audit.bot_token_enc: Discord column not listed"],
    ["an unlisted member key", () => [withCols(members, "invite", "revoked_by"), forgetLog, M], "members.invite.revoked_by: member key not listed"],
    ["a listed column that does not exist", () => [members, forgetLog, { ...M, device: { ...E("device"), memberKeys: ["member_id", "owner_id"] } }], "members.device.owner_id: listed in the manifest but not in the table"],
    ["delete_rows with no member key", () => [members, forgetLog, { ...M, guild: { ...E("guild"), action: "delete_rows" } }], "members.guild: delete_rows needs at least one member key"],
    ["a kept table holding Discord data", () => [withCols(members, "tombstone", "discord_id_hmac"), forgetLog, { ...M, tombstone: { ...E("tombstone"), discordColumns: ["discord_id_hmac"] } }], "members.tombstone: keep_hashed tables must hold no member keys or Discord columns"],
    ["an unknown action", () => [members, forgetLog, { ...M, section: { ...E("section"), action: "archive" } }], "members.section: unknown action archive"],
    ["a member id in forget_log", () => [members, withCols(forgetLog, "forget_event", "member_id"), M], "forget_log.forget_event.member_id: forget_log may hold hashed keys only"],
    ["a Discord column in forget_log", () => [members, withCols(forgetLog, "forget_event", "discord_id_hmac"), M], "forget_log.forget_event.discord_id_hmac: forget_log may hold hashed keys only"],
  ])("flags %s", (_name, make, expected) => {
    expect(checkForgetManifest(...make())).toContainEqual(expect.stringContaining(expected));
  });
});

describe("check-forget-manifest CLI", () => {
  it("passes the repo", { timeout: 0 }, async () => {
    const r = await runScriptAsync("check-forget-manifest.mjs");
    expect(r.output).toContain("check-forget-manifest: ok");
    expect(r.code).toBe(0);
  });

  /** A copy of migrations/members with one extra migration. */
  const membersPlus = (sql: string) => {
    const dir = tempDir();
    cpSync(join(ROOT, "migrations/members"), dir, { recursive: true });
    const next = String(listMigrations(join(ROOT, "migrations/members")).length + 1).padStart(4, "0");
    writeFileSync(join(dir, `${next}_extra.sql`), sql);
    return dir;
  };

  it("exits 1 on an unlisted member-D1 table", { timeout: 0 }, async () => {
    const dir = membersPlus("CREATE TABLE notes (guild_id TEXT NOT NULL, member_id TEXT NOT NULL, PRIMARY KEY (guild_id, member_id)) STRICT;\n");
    const r = await runScriptAsync("check-forget-manifest.mjs", ["--members", dir]);
    expect(r.output).toContain("members.notes: table is not in the forget manifest");
    expect(r.code).toBe(1);
  });

  it("exits 1 on an unlisted Discord column added by a later migration", { timeout: 0 }, async () => {
    const dir = membersPlus("ALTER TABLE member ADD COLUMN discord_avatar_enc BLOB;\n");
    const r = await runScriptAsync("check-forget-manifest.mjs", ["--members", dir]);
    expect(r.output).toContain("members.member.discord_avatar_enc: Discord column not listed");
    expect(r.code).toBe(1);
  });

  it("exits 1 when the manifest drops the Discord ID columns", { timeout: 0 }, async () => {
    const dir = tempDir();
    const m = { ...M, member: { ...E("member"), discordColumns: [] } };
    writeFileSync(join(dir, "manifest.mjs"), `export const FORGET_MANIFEST = ${JSON.stringify(m)};\n`);
    const r = await runScriptAsync("check-forget-manifest.mjs", ["--manifest", join(dir, "manifest.mjs")]);
    expect(r.output).toContain("members.member.discord_id_enc: Discord column not listed");
    expect(r.output).toContain("members.member.discord_id_hmac: Discord column not listed");
    expect(r.code).toBe(1);
  });

  it("exits 1 on a manifest file with no FORGET_MANIFEST, and on a bad migration", { timeout: 0 }, async () => {
    const dir = tempDir();
    writeFileSync(join(dir, "manifest.mjs"), "export const OTHER = {};\n");
    expect((await runScriptAsync("check-forget-manifest.mjs", ["--manifest", join(dir, "manifest.mjs")])).code).toBe(1);
    expect((await runScriptAsync("check-forget-manifest.mjs", ["--members", membersPlus("DROP TABLE audit;\n")])).code).toBe(1);
    expect((await runScriptAsync("check-forget-manifest.mjs", ["--members"])).code).toBe(1);
  });
});
