// Discord request-signature seam (D-025). Real Ed25519 verification lands in H-12.
export interface SignatureVerifier {
  verify(signature: string, timestamp: string, body: string): Promise<boolean>;
}

/** Fail-closed default: rejects every request until H-12 replaces it. */
export const rejectAll: SignatureVerifier = {
  verify: () => Promise.resolve(false),
};
