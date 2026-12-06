// The slice of the Cloudflare D1 binding the hub uses (H-03). Kept local so no workers-types package is
// needed. Only src/db/tenant.ts (member D1), src/forget/log.ts (forget_log D1) and src/forget/verify.ts (H-07a: the
// read-only forget verifier, SELECT counts on the member D1) may call into it.

/** A value D1 can bind. Binary columns (*_enc, *_hmac, hashes, keys) take bytes only. */
export type D1Value = string | number | null | Uint8Array | ArrayBuffer;

export interface D1Meta {
  readonly rows_read?: number;
  readonly rows_written?: number;
  readonly changes?: number;
  readonly duration?: number;
}

export interface D1Result<T = Record<string, unknown>> {
  readonly results: T[];
  readonly success: boolean;
  readonly meta: D1Meta;
}

export interface D1PreparedStatement {
  bind(...values: D1Value[]): D1PreparedStatement;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

export interface D1Database {
  prepare(sql: string): D1PreparedStatement;
  batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
}
