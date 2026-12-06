// H-07b: the full-member forget is complete by construction. Every member key of every FORGET_MANIFEST delete_rows
// table has exactly one declared delete in src/forget/member.ts, of that table, keyed on that column, and
// memberForgetCalls runs each one; keep_hashed and no_member_data tables get none (the member tombstone is the one
// residue). A manifest member key added later without a statement fails here.
import { describe, expect, it } from "vitest";
import { QUERIES } from "../../src/db/queries.ts";
import { checkStatement, describeStatement } from "../../src/db/tenant.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { MEMBER_FORGET_STATEMENTS, MEMBER_TOMBSTONE_MS, memberForgetCalls } from "../../src/forget/member.ts";
import { RETENTION_MS } from "../../src/db/columns.ts";

const ID = "0123456789abcdef0123456789abcdef";

describe("full-member forget statements (H-07b)", () => {
  it("cover every member key of every delete_rows table, and no other table", () => {
    const want = Object.entries(FORGET_MANIFEST).filter(([, e]) => e.action === "delete_rows").map(([t, e]) => [t, [...e.memberKeys].sort()] as const).sort();
    const got = Object.entries(MEMBER_FORGET_STATEMENTS).map(([t, keys]) => [t, Object.keys(keys).sort()] as const).sort();
    expect(got).toEqual(want);
  });

  it("each is a well-formed, guild-scoped DELETE of its table on exactly its key (member scope for member_id)", () => {
    for (const [table, keys] of Object.entries(MEMBER_FORGET_STATEMENTS)) {
      for (const [key, name] of Object.entries(keys) as [string, keyof typeof QUERIES][]) {
        const stmt = QUERIES[name];
        expect([name, checkStatement(name, stmt)]).toEqual([name, []]);
        const shape = describeStatement(stmt.sql);
        if (Array.isArray(shape)) throw new Error(shape.join("; "));
        expect([name, shape.verb, shape.table]).toEqual([name, "DELETE", table]);
        expect([name, stmt.sql]).toEqual([name, `DELETE FROM ${table} WHERE guild_id = ? AND ${key} = ?`]);
        expect([name, stmt.scope]).toEqual([name, key === "member_id" ? "member" : "guild"]);
      }
    }
  });

  it("memberForgetCalls runs every one of them once, the member row after every other delete, then the residue", () => {
    const calls = memberForgetCalls(ID, 1_800_000_000_000, new Uint8Array(32));
    const names = calls.map(([n]) => n);
    const deletes = Object.values(MEMBER_FORGET_STATEMENTS).flatMap((k) => Object.values(k) as string[]);
    expect(names.filter((n) => deletes.includes(n)).sort()).toEqual([...deletes].sort());
    expect(new Set(names).size).toBe(names.length);
    expect(names.indexOf("memberForget")).toBe(deletes.length - 1);
    expect(names.slice(deletes.length)).toEqual(["tombstonePut", "auditInsert"]);
    // The guild-scoped deletes bind the forgotten member's id; nothing else names it.
    for (const [n, p] of calls) {
      const named = Object.entries(p).filter(([, v]) => v === ID).map(([k]) => k);
      expect([n, named]).toEqual([n, { inviteForgetCreator: ["created_by"], inviteForgetRedeemer: ["redeemed_by"], auditForgetActor: ["actor_member_id"], auditForgetSubject: ["subject_member_id"] }[n as string] ?? []]);
    }
  });

  it("the member tombstone lives RETENTION_MS (30 days) from the forget's clock reading, keyed by the given hash only", () => {
    expect(MEMBER_TOMBSTONE_MS).toBe(RETENTION_MS);
    const key = new Uint8Array(32).fill(5);
    const tomb = memberForgetCalls(ID, 1_800_000_000_000, key).find(([n]) => n === "tombstonePut");
    expect(tomb?.[1]).toEqual({ kind: "member", key_hash: key, created_at: 1_800_000_000_000, expires_at: 1_800_000_000_000 + RETENTION_MS });
  });
});
