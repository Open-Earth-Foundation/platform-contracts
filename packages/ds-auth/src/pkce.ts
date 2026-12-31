/** PKCE with S256, the only method the identity service accepts (auth/v1, "Signing in"). */

const VERIFIER_BYTES = 32; // 43 characters once base64url-encoded, the RFC 7636 minimum.

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** A random URL-safe string, for the PKCE verifier, `state` and `nonce`. */
export function randomToken(bytes = VERIFIER_BYTES): string {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** The S256 challenge for a verifier: base64url(SHA-256(verifier)). */
export async function codeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

export async function createPkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomToken();
  return { verifier, challenge: await codeChallenge(verifier) };
}
