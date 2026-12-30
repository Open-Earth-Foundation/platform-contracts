import { readFileSync } from "node:fs";
import { vi } from "vitest";
import type { Discovery, PendingSignIn } from "../src/index.js";
import { base64url } from "../src/pkce.js";

export const example = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../auth/v1/examples/${name}.json`, import.meta.url), "utf8"));
export const discovery: Discovery = example("discovery");
export const ISSUER = discovery.issuer;

export const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

// A signing key standing in for the identity service's JWKS.
export const KID = "test-key";
const signingKey = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
export const jwks = { keys: [{ ...(await crypto.subtle.exportKey("jwk", signingKey.publicKey)), kid: KID, use: "sig", alg: "RS256" }] };
export const encode = (value: unknown) => base64url(new TextEncoder().encode(JSON.stringify(value)));

export async function sign(payload: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const input = `${encode({ alg: "RS256", typ: "JWT", kid: KID, ...header })}.${encode(payload)}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signingKey.privateKey, new TextEncoder().encode(input));
  return `${input}.${base64url(new Uint8Array(signature))}`;
}

// The contract's example id_token claims, issued at NOW.
export const NOW = example("id-token").iat * 1000;
export const idClaims = example("id-token");
export const pending: PendingSignIn = {
  state: "s1",
  nonce: idClaims.nonce,
  codeVerifier: "v1",
  redirectUri: "https://crva.example/auth/callback/",
  scopes: ["openid", "read", "write"],
};

/** Answers the token endpoint with `tokenBody` and the JWKS with the test key. */
export function identity(tokenBody: unknown) {
  return vi.fn(async (url: string | URL | Request) =>
    String(url) === discovery.jwks_uri ? jsonResponse(jwks) : jsonResponse(tokenBody),
  );
}

