// H-04c acceptance 1: every hub test fails if the global fetch is called, in any test of a file, not only the
// last. vitest 5 clears every spy's call log before each test (clearMocks defaults to true), so the harness counts
// calls itself (test/helpers-hub.ts) and dispose() fails on any. Here a test calls fetch, a later test runs, and
// dispose must still refuse.
import { afterAll, beforeAll, expect, it } from "vitest";
import { openHub, type Hub } from "../helpers-hub.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(async () => {
  await expect(hub.dispose()).rejects.toThrow(/the global fetch must never be called/);
});

it("a test that calls the global fetch gets a rejection, never the network", async () => {
  await expect(fetch("https://discord.com/api/v10/users/@me")).rejects.toThrow("test: no network");
});

it("a later test: vitest has cleared the spy's call log, but the harness still counted the call", () => {
  expect(hub.fetchSpy.mock.calls).toHaveLength(0);
});
