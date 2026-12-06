// The device-auth contract the App lane implements (docs/device-auth.md): canonical string, device id, Ed25519,
// the ±5 minute window, the per-action guard requirements, and the abort → error-code mapping.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalString, CLOCK_WINDOW_MS, deviceIdFor, guardError, HEADERS, NONCE_TTL_MS, SIGNED_ACTIONS, SIGNED_BODY_LIMIT, timestampOk, verifyEd25519 } from "../../src/auth/device-key.ts";
import { MEMBER_STATUS_SETS, SIGNED_ACTION_KINDS } from "../../src/db/columns.ts";
import { ROOT } from "../helpers.ts";
import { T0, TestDevice } from "../helpers-hub.ts";

const DOC = readFileSync(join(ROOT, "docs/device-auth.md"), "utf8");

describe("canonical string", () => {
  const parts = { method: "POST", path: "/v1/admin/approve?x=1", timestamp: String(T0), guildId: "a".repeat(32), deviceId: "b".repeat(32), bodySha256Hex: "c".repeat(64) };

  it("is the seven documented lines, joined by \\n, no trailing newline", () => {
    expect(canonicalString(parts)).toBe(`KG-SIG-V1\nPOST\n/v1/admin/approve?x=1\n${T0}\n${"a".repeat(32)}\n${"b".repeat(32)}\n${"c".repeat(64)}`);
  });

  it("docs/device-auth.md documents the same headers, prefix, window, body cap and device-id derivation", () => {
    for (const h of Object.values(HEADERS)) expect(DOC).toContain(`\`${h}\``);
    expect(DOC).toContain("KG-SIG-V1");
    expect(CLOCK_WINDOW_MS).toBe(5 * 60 * 1000);
    expect(DOC).toContain("±5 minutes");
    expect(DOC).toContain(`${SIGNED_BODY_LIMIT} bytes`);
    expect(DOC).toContain("kitguide-hub/device-id/v1\\0");
  });
});

describe("device keys and the window", () => {
  it("device id = hex of the first 16 bytes of SHA-256('kitguide-hub/device-id/v1\\0' ‖ public key)", async () => {
    const d = await TestDevice.create();
    const want = (await crypto.subtle.digest("SHA-256", Buffer.concat([Buffer.from("kitguide-hub/device-id/v1\0"), d.publicKey]))).slice(0, 16);
    expect(await deviceIdFor(d.publicKey)).toBe(Buffer.from(want).toString("hex"));
  });

  it("verifies only the right key over the exact message", async () => {
    const d = await TestDevice.create();
    const other = await TestDevice.create();
    const sig = await d.sign("hello");
    expect(await verifyEd25519(d.publicKey, sig, "hello")).toBe(true);
    expect(await verifyEd25519(other.publicKey, sig, "hello")).toBe(false);
    expect(await verifyEd25519(d.publicKey, sig, "hello!")).toBe(false);
    expect(await verifyEd25519(d.publicKey, sig.slice(1), "hello")).toBe(false);
    expect(await verifyEd25519(new Uint8Array(32), sig, "hello")).toBe(false);
  });

  it("timestamps: 13-digit epoch ms within ±5 minutes, edges included", () => {
    expect(timestampOk(String(T0), T0)).toBe(true);
    expect(timestampOk(String(T0 + CLOCK_WINDOW_MS), T0)).toBe(true);
    expect(timestampOk(String(T0 - CLOCK_WINDOW_MS), T0)).toBe(true);
    expect(timestampOk(String(T0 - CLOCK_WINDOW_MS - 1), T0)).toBe(false);
    expect(timestampOk(String(T0 + CLOCK_WINDOW_MS + 1), T0)).toBe(false);
    for (const bad of ["", "1e12", ` ${T0}`, String(T0 / 1000), `0${T0}`]) expect(timestampOk(bad, T0)).toBe(false);
  });

  it("a nonce row outlives every replay the window can accept, with margin; the doc says at least 10 minutes", () => {
    // Accepted at t only if ts <= t + window; a replay passes only until ts + window <= t + 2 x window.
    expect(NONCE_TTL_MS).toBeGreaterThanOrEqual(2 * CLOCK_WINDOW_MS);
    expect(NONCE_TTL_MS).toBe(15 * 60 * 1000);
    expect(DOC).toMatch(/at least 10 minutes/);
  });
});

describe("guard requirements (Kitguide Lead ruling 2026-12-03 #3)", () => {
  it("every action kind has its requirement; only self_forget and unfreeze are freeze-exempt", () => {
    expect(Object.keys(SIGNED_ACTIONS).sort()).toEqual([...SIGNED_ACTION_KINDS].sort());
    expect(SIGNED_ACTIONS).toEqual({
      invite_member: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
      invite_officer: { minRole: "owner", memberStatuses: "active", onFreeze: "refuse" },
      member_approve: { minRole: "officer", memberStatuses: "active", onFreeze: "refuse" },
      self_forget: { minRole: "member", memberStatuses: "active_pending_suspended", onFreeze: "allow" },
      unfreeze: { minRole: "officer", memberStatuses: "active", onFreeze: "allow" },
      device_pair: { minRole: "member", memberStatuses: "active_pending", onFreeze: "refuse" },
      upload: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
      heartbeat: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
      consent_grant: { minRole: "member", memberStatuses: "active", onFreeze: "refuse" },
    });
    for (const r of Object.values(SIGNED_ACTIONS)) expect(MEMBER_STATUS_SETS).toContain(r.memberStatuses);
  });
});

describe("abort → error code", () => {
  // The shape miniflare's D1 gives (checked for real in test/integration/signed-write-guard.test.ts).
  const d1 = (msg: string, ext: string) => new Error(`D1_ERROR: ${msg}: SQLITE_CONSTRAINT (extended: ${ext})`, { cause: new Error(`${msg}: SQLITE_CONSTRAINT (extended: ${ext})`) });
  it.each([
    ["kg_guard_device", 401, "auth_invalid"],
    ["kg_guard_closed", 403, "guild_closed"],
    ["kg_guard_frozen", 403, "guild_frozen"],
    ["kg_guard_pending", 403, "member_pending"],
    ["kg_guard_status", 403, "member_suspended"],
    ["kg_guard_role", 403, "forbidden_role"],
    ["kg_approve_missing", 404, "member_not_found"],
    ["kg_approve_active", 409, "already_active"],
    ["kg_approve_not_pending", 409, "member_suspended"],
    // H-05b1 (member migration 0007): the device's upload timestamp mark is a replay; consent; the 15-minute slot.
    ["kg_upload_sequence", 401, "auth_replayed"],
    ["kg_upload_consent", 403, "consent_required"],
    ["kg_upload_throttle", 429, "upload_throttled"],
  ])("%s → %i %s", (token, status, code) => {
    expect(guardError(d1(token, "SQLITE_CONSTRAINT_TRIGGER"))).toMatchObject({ status, code });
  });

  it.each([
    "UNIQUE constraint failed: request_nonce.guild_id, request_nonce.request_hash",
    "UNIQUE constraint failed: request_nonce.guild_id, request_nonce.member_id, request_nonce.device_id, request_nonce.request_ts",
  ])("%s → 401 auth_replayed", (msg) => {
    expect(guardError(d1(msg, "SQLITE_CONSTRAINT_UNIQUE"))).toMatchObject({ status: 401, code: "auth_replayed" });
  });

  it("any other error is not a guard error (it propagates as a 500)", () => {
    for (const msg of ["UNIQUE constraint failed: invite.guild_id, invite.code_hash", "CHECK constraint failed: request_nonce", "kg_guard_unknown", "kg_upload_unknown", "kg_policy_keep", "network"]) {
      expect([msg, guardError(d1(msg, "SQLITE_CONSTRAINT"))]).toEqual([msg, null]);
    }
    expect(guardError("kg_guard_device")).toBeNull();
  });

  it("docs/device-auth.md lists every code the guard can produce, and the App contract", () => {
    for (const code of ["auth_missing", "auth_stale", "auth_invalid", "auth_replayed", "member_pending", "member_suspended", "forbidden_role", "guild_frozen", "guild_closed", "member_not_found", "already_active"]) expect(DOC).toContain(`\`${code}\``);
    expect(DOC).toMatch(/max\(now_ms, last_sent_ms \+ 1\)/);
    expect(DOC).toMatch(/`Date` header/);
  });
});
