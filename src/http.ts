// JSON responses with the hub's security headers (H-01), the fail-closed error mapping (H-04a), and the small
// request helpers the /v1 routes share (H-04b; H-04c adds optional boolean fields, H-04d the cookie reader). Error bodies carry a stable
// code only ({"ok":false,"error":"<code>"}), never a value from the request or an error message.
import { ConfigError } from "./crypto/at-rest.ts";

const SECURITY_HEADERS = {
  "Content-Type": "application/json",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
} as const;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...SECURITY_HEADERS, ...headers } });
}

export function error(status: number, message: string, headers: Record<string, string> = {}): Response {
  return json({ ok: false, error: message }, status, headers);
}

/** Thrown by route helpers; the /v1 router answers error(status, code, headers). */
export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly headers: Record<string, string>;
  constructor(status: number, code: string, headers: Record<string, string> = {}) {
    super(code);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

/** The HttpError a thrown value stands for: itself; a ConfigError 503 hub_not_configured; anything else 500 internal_error. */
export function failure(e: unknown): HttpError {
  if (e instanceof HttpError) return e;
  return e instanceof ConfigError ? new HttpError(503, "hub_not_configured") : new HttpError(500, "internal_error");
}

/**
 * Fail closed: an HttpError answers its own status and code; a missing binding or key (ConfigError) answers
 * 503 hub_not_configured; anything else 500 internal_error. Never the error's message or a value.
 */
export function failClosed(e: unknown): Response {
  const f = failure(e);
  return error(f.status, f.code, f.headers);
}

/** The raw body, refused (413 body_too_large) above `limit` bytes. */
export async function readBody(request: Request, limit: number): Promise<Uint8Array> {
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (!Number.isFinite(declared) || declared > limit) throw new HttpError(413, "body_too_large");
  const body = new Uint8Array(await request.arrayBuffer());
  if (body.byteLength > limit) throw new HttpError(413, "body_too_large");
  return body;
}

/**
 * (H-04d) The value of cookie `name` in the request's Cookie header, or null when it is absent or sent more than
 * once (an ambiguous binding is refused, never guessed).
 */
export function cookieValue(request: Request, name: string): string | null {
  const values = (request.headers.get("Cookie") ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`))
    .map((part) => part.slice(name.length + 1));
  return values.length === 1 ? (values[0] ?? null) : null;
}

/** A body field: a required string, an optional string, or (H-04c) an optional boolean. */
export type FieldType = "string" | "string?" | "boolean?";
export type Shape = Record<string, FieldType>;
export type Parsed<S extends Shape> = { [K in keyof S]: S[K] extends "string" ? string : S[K] extends "string?" ? string | undefined : boolean | undefined };

/**
 * Parse a JSON object body whose keys and types are exactly `shape` (optional keys end in "?"). Unknown keys,
 * wrong types and anything that is not a JSON object are refused (400 bad_request).
 */
export function parseJsonObject<S extends Shape>(body: Uint8Array, shape: S): Parsed<S> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    throw new HttpError(400, "bad_request");
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new HttpError(400, "bad_request");
  const obj = v as Record<string, unknown>;
  for (const k of Object.keys(obj)) if (!Object.hasOwn(shape, k)) throw new HttpError(400, "bad_request");
  const out: Record<string, string | boolean | undefined> = {};
  for (const [k, t] of Object.entries(shape)) {
    const val = obj[k];
    if (val === undefined && t.endsWith("?")) continue;
    if (typeof val !== (t.startsWith("boolean") ? "boolean" : "string")) throw new HttpError(400, "bad_request");
    out[k] = val as string | boolean;
  }
  return out as Parsed<S>;
}
