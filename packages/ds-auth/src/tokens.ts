import type { PendingSignIn } from "./authorize.js";
import type { Discovery } from "./discovery.js";
import { AuthError } from "./errors.js";
import { verifyIdToken, type IdTokenClaims } from "./id-token.js";
import type { Jwks } from "./jwt.js";

/** The token endpoint's answer (auth/v1/token-response.schema.json). */
export interface TokenSet {
  accessToken: string;
  /** Rotates: the previous one stops working. Store this one before using it. */
  refreshToken: string;
  scope: string;
  /** Milliseconds since the epoch. */
  expiresAt: number;
}

/** A finished sign-in. With `openid`, the id_token is verified and its claims are in `user`. */
export interface SignInResult extends TokenSet {
  idToken: string | undefined;
  user: IdTokenClaims | undefined;
}

interface TokenResponse {
  access_token?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  refresh_token?: unknown;
  scope?: unknown;
  id_token?: unknown;
  error?: unknown;
  error_description?: unknown;
}

async function requestTokens(
  discovery: Discovery,
  body: Record<string, string>,
  fetchFn: typeof fetch,
  now: () => number,
): Promise<TokenSet & { idToken: string | undefined }> {
  const response = await fetchFn(discovery.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: new URLSearchParams(body).toString(),
  });
  const json = (await response.json().catch(() => ({}))) as TokenResponse;
  if (!response.ok) {
    throw new AuthError(
      typeof json.error === "string" ? json.error : "invalid_response",
      typeof json.error_description === "string" ? json.error_description : `token endpoint answered ${response.status}`,
    );
  }
  const { access_token, token_type, expires_in, refresh_token, scope, id_token } = json;
  if (
    typeof access_token !== "string" ||
    token_type !== "Bearer" ||
    typeof expires_in !== "number" ||
    typeof refresh_token !== "string" ||
    typeof scope !== "string"
  ) {
    throw new AuthError("invalid_response", "the token response does not match the auth contract");
  }
  return {
    accessToken: access_token,
    refreshToken: refresh_token,
    idToken: typeof id_token === "string" ? id_token : undefined,
    scope,
    expiresAt: now() + expires_in * 1000,
  };
}

/**
 * Exchanges the code from the callback. Public client: no secret, PKCE proves it.
 * When the sign-in asked for `openid`, the id_token is required and verified
 * (signature, `iss`, `aud`, `exp`, `nonce`) before this resolves. Pass a shared
 * `jwks` to reuse fetched keys.
 */
export async function exchangeCode(
  discovery: Discovery,
  params: { clientId: string; code: string; pending: PendingSignIn; jwks?: Jwks },
  fetchFn: typeof fetch = fetch,
  now: () => number = Date.now,
): Promise<SignInResult> {
  const tokens = await requestTokens(
    discovery,
    {
      grant_type: "authorization_code",
      client_id: params.clientId,
      code: params.code,
      redirect_uri: params.pending.redirectUri,
      code_verifier: params.pending.codeVerifier,
    },
    fetchFn,
    now,
  );
  if (!params.pending.scopes.includes("openid")) return { ...tokens, user: undefined };
  if (!tokens.idToken) throw new AuthError("invalid_id_token", "openid was requested but there is no id_token");
  const user = await verifyIdToken(tokens.idToken, {
    discovery,
    clientId: params.clientId,
    nonce: params.pending.nonce,
    fetchFn,
    now: now(),
    ...(params.jwks ? { jwks: params.jwks } : {}),
  });
  return { ...tokens, user };
}

/**
 * Gets a new access token. The answer carries a new refresh token and the one
 * sent stops working, so never refresh twice in parallel with the same token.
 * The identity service sends no id_token on refresh; keep the user from sign-in.
 */
export async function refreshTokens(
  discovery: Discovery,
  params: { clientId: string; refreshToken: string },
  fetchFn: typeof fetch = fetch,
  now: () => number = Date.now,
): Promise<TokenSet> {
  const { idToken: _ignored, ...tokens } = await requestTokens(
    discovery,
    { grant_type: "refresh_token", client_id: params.clientId, refresh_token: params.refreshToken },
    fetchFn,
    now,
  );
  return tokens;
}
