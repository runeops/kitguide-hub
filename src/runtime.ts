// The Worker's two real-world adapters (H-04a clock; H-04c outbound fetch), handed to the hub factory in
// src/index.ts and injected everywhere else:
//   * systemClock: the only Date.now in src/ and discord/. eslint.config.mjs exempts only this file from the
//     Date.now ban. Tests inject a fixed clock instead.
//   * outboundFetch: the only reference to the global fetch in src/ and discord/. src/index.ts hands it only to
//     HttpDiscordIdP (src/auth/discord.ts), the only code that would call the Discord API. Tests never use it:
//     they inject a fake IdP, and every hub test fails if the global fetch is called (test/helpers-hub.ts).
// test/unit/outbound.test.ts checks these facts, including what a lint-disable comment would hide.
import type { Clock } from "./time.ts";

export const systemClock: Clock = { now: () => Date.now() };

/** The slice of fetch the hub uses: a URL and an init, never a Request object. */
export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

// eslint-disable-next-line no-restricted-globals -- the single outbound call site; see the header comment.
export const outboundFetch: Fetcher = (url, init) => fetch(url, init);
