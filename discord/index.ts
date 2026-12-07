// Discord HTTP interactions endpoint (D-025; H-12): HTTP interactions only, no Gateway, no message-content intent, no
// outbound calls, no DM, role or board writes, no Discord id stored. Contract: docs/discord-kit.md.
// Order: signature headers (401), the body through a 16 KiB cap (413), the Ed25519 signature and timestamp (401,
// discord/verify.ts), JSON (400), then dispatch: PING (type 1) answers {"type":1}; an APPLICATION_COMMAND (type 2)
// named "kit" runs /kit (discord/kit/kit.ts); everything else is 501. The hub dependencies are built only for a
// verified /kit, never for PING or any refusal. Nothing here logs; errors are stable codes, never a request value.
import type { HubDeps } from "../src/routes/deps.ts";
import { error, failClosed, json, readBody } from "../src/http.ts";
import { KIT_COMMAND, runKit } from "./kit/kit.ts";
import { rejectAll, type SignatureVerifier } from "./verify.ts";

const PING = 1;
const APPLICATION_COMMAND = 2;

/** The largest interaction body read (bytes); larger is 413 before verification. */
export const INTERACTION_BODY_LIMIT = 16 * 1024;

/** Anything but an explicit `true` (including a throw) is a rejection. */
async function verified(verifier: SignatureVerifier, signature: string, timestamp: string, body: string): Promise<boolean> {
  try {
    return (await verifier.verify(signature, timestamp, body)) === true;
  } catch {
    return false;
  }
}

/**
 * One interaction. `verifier` defaults to the fail-closed rejectAll; `hub` builds the hub dependencies and is called
 * only for a verified /kit (none: 503 hub_not_configured there).
 */
export async function handleInteraction(
  request: Request,
  verifier: SignatureVerifier = rejectAll,
  hub?: () => Promise<HubDeps>,
): Promise<Response> {
  const signature = request.headers.get("X-Signature-Ed25519");
  const timestamp = request.headers.get("X-Signature-Timestamp");
  if (!signature || !timestamp) return error(401, "unauthorized");
  let bytes: Uint8Array;
  try {
    bytes = await readBody(request, INTERACTION_BODY_LIMIT);
  } catch (e) {
    return failClosed(e);
  }
  // The exact bytes as text (a byte-order mark kept): invalid UTF-8 cannot be verified as signed text.
  let body: string;
  try {
    body = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return error(401, "unauthorized");
  }
  if (!(await verified(verifier, signature, timestamp, body))) return error(401, "unauthorized");
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return error(400, "bad request");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return error(400, "bad request");
  const interaction = parsed as Record<string, unknown>;
  const type = interaction["type"];
  if (type === PING) return json({ type: 1 });
  const data = interaction["data"];
  const name = typeof data === "object" && data !== null ? (data as Record<string, unknown>)["name"] : undefined;
  if (type === APPLICATION_COMMAND && name === KIT_COMMAND) {
    if (!hub) return error(503, "hub_not_configured");
    try {
      return await runKit(interaction, hub);
    } catch (e) {
      return failClosed(e);
    }
  }
  return error(501, "not implemented (H-12)");
}
