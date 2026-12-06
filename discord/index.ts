// Discord HTTP interactions endpoint stub (D-025): HTTP interactions only, no Gateway,
// no message-content intent, no outbound calls, no tokens or IDs stored. Commands land in H-12.
import { error, json } from "../src/http.ts";
import { rejectAll, type SignatureVerifier } from "./verify.ts";

const PING = 1;

/** Anything but an explicit `true` (including a throw) is a rejection. */
async function verified(verifier: SignatureVerifier, signature: string, timestamp: string, body: string): Promise<boolean> {
  try {
    return (await verifier.verify(signature, timestamp, body)) === true;
  } catch {
    return false;
  }
}

export async function handleInteraction(
  request: Request,
  verifier: SignatureVerifier = rejectAll,
): Promise<Response> {
  const signature = request.headers.get("X-Signature-Ed25519");
  const timestamp = request.headers.get("X-Signature-Timestamp");
  if (!signature || !timestamp) return error(401, "unauthorized");
  const body = await request.text();
  if (!(await verified(verifier, signature, timestamp, body))) return error(401, "unauthorized");
  let type: unknown;
  try {
    type = (JSON.parse(body) as { type?: unknown }).type;
  } catch {
    return error(400, "bad request");
  }
  if (type === PING) return json({ type: 1 });
  return error(501, "not implemented (H-12)");
}
