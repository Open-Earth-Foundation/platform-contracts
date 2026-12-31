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

function urlOrigin(value: string): string | undefined {
  try {
    return new URL(value).origin;
  } catch {
    return undefined;
  }
}

/** The issuer must be https. Plain http is allowed only for localhost, for local development. */
function issuerOrigin(issuer: string): string {
  const url = URL.canParse(issuer) ? new URL(issuer) : undefined;
  const local = url?.hostname === "localhost" || url?.hostname === "127.0.0.1";
  if (!url || !(url.protocol === "https:" || (url.protocol === "http:" && local))) {
    throw new AuthError("discovery_failed", `the issuer must be an https URL, got ${issuer}`);
  }
  return url.origin;
}

/**
 * Fetches `{issuer}/.well-known/openid-configuration/` and checks it.
 * Endpoint URLs are taken from the document, never built by hand.
 */
export async function fetchDiscovery(issuer: string, fetchFn: typeof fetch = fetch): Promise<Discovery> {
  const expected = normalizeIssuer(issuer);
  issuerOrigin(expected);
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
  const missing = REQUIRED.filter((field) => typeof doc[field] !== "string" || !doc[field]);
  if (missing.length) {
    throw new AuthError("discovery_failed", `missing ${missing.join(", ")}`);
  }
  if (normalizeIssuer(doc.issuer!) !== expected) {
    throw new AuthError("discovery_failed", `issuer is ${doc.issuer}, expected ${expected}`);
  }
  // Every endpoint lives on the issuer's origin, so a tampered document cannot
  // send codes or refresh tokens to another host.
  const origin = issuerOrigin(expected);
  for (const field of REQUIRED.slice(1)) {
    if (urlOrigin(doc[field]!) !== origin) {
      throw new AuthError("discovery_failed", `${field} is not on ${origin}`);
    }
  }
  if (!doc.code_challenge_methods_supported?.includes("S256")) {
    throw new AuthError("discovery_failed", "S256 PKCE is not supported");
  }
  return doc as Discovery;
}
