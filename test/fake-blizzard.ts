// The fake Blizzard (hub-v-bnet-adapter, V4): a Fetcher stub that test/unit/bnet.test.ts alone hands to HttpBnetIdP
// (E1 + P1 (a)), so nothing calls Battle.net. It records every request (URL, method, headers, body and the init,
// redirect and signal included) and answers the replies queued in order; an Error reply rejects as a network failure.
// Its BNET_* "secrets", codes, tokens and sentinels are random values made at run time, never a real credential.
import type { Fetcher } from "../src/runtime.ts";
import { randomAlnum } from "./helpers.ts";

/** BNET_* secrets for a test: random, made at run time. */
export const fakeBnetSecrets = (host: string) => ({ BNET_CLIENT_ID: randomAlnum(32), BNET_CLIENT_SECRET: randomAlnum(32), BNET_REDIRECT_URI: `${host}/v1/verify/bnet/callback` });

/** A reply with `body` as is (string or bytes) or as JSON. */
export const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A 200 whose body never ends: 64 KiB chunks until the reader cancels, counted in `sent` (a reader that buffers first never returns). */
export const endless = (headers: Record<string, string>, sent: { bytes: number }): Response =>
  new Response(new ReadableStream<Uint8Array>({ pull: (c) => ((sent.bytes += 65_536), c.enqueue(new Uint8Array(65_536).fill(0x20))) }, { highWaterMark: 0 }), { status: 200, headers });

/** A reply that throws `e` synchronously instead of rejecting, as a fetcher that validates headers before returning does. */
export const syncThrow = (e: Error) => (): never => {
  throw e;
};

/** A run-time random value no name rule accepts (it holds digits). */
export const sentinel = (): string => `s9${randomAlnum(22)}`;

/** A profile document whose every field but name and surname carries a distinct sentinel (ruling 1 sweep). */
export function profileWithSentinels(accounts: readonly (readonly { readonly name: unknown; readonly surname: unknown }[])[]): { doc: unknown; sentinels: string[] } {
  const sentinels: string[] = [];
  const s = (): string => {
    const v = sentinel();
    sentinels.push(v);
    return v;
  };
  const character = (c: { readonly name: unknown; readonly surname: unknown }) => ({ character: { href: s() }, name: c.name, surname: c.surname, id: s(), realm: { name: s(), slug: s() }, level: s() });
  const doc = { _links: { self: { href: s() } }, id: s(), wow_accounts: accounts.map((chars) => ({ id: s(), characters: chars.map(character) })), collections: { href: s() } };
  return { doc, sentinels };
}

export interface FakeCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Headers;
  readonly body: string;
  readonly init: RequestInit;
}

export class FakeBlizzard {
  readonly calls: FakeCall[] = [];
  readonly code = randomAlnum(30);
  readonly accessToken = randomAlnum(40);
  readonly #replies: (Response | Error | (() => never))[] = [];

  /** Queue replies, answered in order; a function reply throws synchronously from the fetcher (see syncThrow). */
  reply(...replies: (Response | Error | (() => never))[]): this {
    this.#replies.push(...replies);
    return this;
  }

  /** A token reply granting wow.profile, with `over` merged in (an undefined value drops the field). */
  token(over: Record<string, unknown> = {}): Response {
    return jsonResponse({ access_token: this.accessToken, token_type: "bearer", expires_in: 86_399, scope: "wow.profile", ...over });
  }

  readonly fetch: Fetcher = (url, init) => {
    this.calls.push({ url, method: init.method ?? "GET", headers: new Headers(init.headers), body: typeof init.body === "string" ? init.body : "", init });
    const r = this.#replies.shift();
    if (r === undefined) return Promise.reject(new Error("fake blizzard: no reply queued"));
    if (typeof r === "function") return r();
    return r instanceof Error ? Promise.reject(r) : Promise.resolve(r);
  };
}
