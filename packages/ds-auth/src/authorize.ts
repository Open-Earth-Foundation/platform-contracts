import type { Discovery } from "./discovery.js";
import { AuthError } from "./errors.js";
import { createPkcePair, randomToken } from "./pkce.js";

export type Scope = "openid" | "read" | "write";

const SCOPES: readonly string[] = ["openid", "read", "write"];

export interface AuthorizationOptions {
  clientId: string;
  /** Registered exactly, including the trailing slash. */
  redirectUri: string;
  scopes: Scope[];
  /** `none` signs in silently, or fails with `login_required` / `consent_required`. */
  prompt?: "none";
}

/**
 * What the app keeps until the user comes back (for example in sessionStorage).
 * The verifier is secret: never put it in a URL or a log.
 */
export interface PendingSignIn {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  /** With `openid`, the code exchange requires and verifies an id_token. */
  scopes: Scope[];
}

/** Builds the authorization URL and the values to keep for the callback. */
export async function createAuthorizationRequest(
  discovery: Discovery,
  options: AuthorizationOptions,
): Promise<{ url: string; pending: PendingSignIn }> {
  // The contract allows openid, read and write: at least one, no others.
  if (!options.scopes.length) throw new AuthError("invalid_scope", "ask for at least one scope");
  const unknown = options.scopes.filter((scope) => !SCOPES.includes(scope));
  if (unknown.length) throw new AuthError("invalid_scope", `unknown scope ${unknown.join(", ")}`);
  if (new Set(options.scopes).size !== options.scopes.length) {
    throw new AuthError("invalid_scope", "a scope is listed twice");
  }
  const { verifier, challenge } = await createPkcePair();
  const pending: PendingSignIn = {
    state: randomToken(16),
    nonce: randomToken(16),
    codeVerifier: verifier,
    redirectUri: options.redirectUri,
    scopes: [...options.scopes],
  };
  const url = new URL(discovery.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: options.clientId,
    redirect_uri: options.redirectUri,
    scope: options.scopes.join(" "),
    state: pending.state,
    nonce: pending.nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
    ...(options.prompt ? { prompt: options.prompt } : {}),
  }).toString();
  return { url: url.toString(), pending };
}

/**
 * Reads the redirect back to the app. Returns the code when `state` matches.
 * Throws an AuthError for an OAuth error (check `needsInteraction` after a
 * silent sign-in) or for a state that does not match.
 */
export function parseCallback(callbackUrl: string | URL, pending: PendingSignIn): { code: string } {
  const params = new URL(callbackUrl).searchParams;
  if (params.get("state") !== pending.state) {
    throw new AuthError("state_mismatch", "the callback does not belong to this sign-in");
  }
  const error = params.get("error");
  if (error) throw new AuthError(error, params.get("error_description") ?? undefined);
  const code = params.get("code");
  if (!code) throw new AuthError("invalid_response", "the callback has no code");
  return { code };
}
