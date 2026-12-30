import { AuthError } from "./errors.js";

/** The discovery fields the SDK relies on (auth/v1/discovery.schema.json). */
export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  revocation_endpoint: string;
  end_session_endpoint: string;
  jwks_uri: string;
  code_challenge_methods_supported: string[];
}

const REQUIRED = [
  "issuer",
  "authorization_endpoint",
  "token_endpoint",
  "userinfo_endpoint",
  "revocation_endpoint",
  "end_session_endpoint",
  "jwks_uri",
] as const;

/** The issuer as configured: no trailing slash, so URLs and `iss` compare exactly. */
export function normalizeIssuer(issuer: string): string {
  return issuer.replace(/\/+$/, "");
}

/**
 * Fetches `{issuer}/.well-known/openid-configuration/` and checks it.
 * Endpoint URLs are taken from the document, never built by hand.
 */
export async function fetchDiscovery(issuer: string, fetchFn: typeof fetch = fetch): Promise<Discovery> {
  const expected = normalizeIssuer(issuer);
  let response: Response;
  try {
    response = await fetchFn(`${expected}/.well-known/openid-configuration/`, {
      headers: { accept: "application/json" },
    });
  } catch (error) {
    throw new AuthError("discovery_failed", `could not reach ${expected}: ${String(error)}`);
  }
  if (!response.ok) {
    throw new AuthError("discovery_failed", `${expected} answered ${response.status}`);
  }
  const doc = (await response.json()) as Partial<Discovery>;
  const missing = REQUIRED.filter((field) => typeof doc[field] !== "string");
  if (missing.length) {
    throw new AuthError("discovery_failed", `missing ${missing.join(", ")}`);
  }
  if (normalizeIssuer(doc.issuer!) !== expected) {
    throw new AuthError("discovery_failed", `issuer is ${doc.issuer}, expected ${expected}`);
  }
  if (!doc.code_challenge_methods_supported?.includes("S256")) {
    throw new AuthError("discovery_failed", "S256 PKCE is not supported");
  }
  return doc as Discovery;
}
