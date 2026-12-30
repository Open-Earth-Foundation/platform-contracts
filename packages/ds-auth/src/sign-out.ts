import type { Discovery } from "./discovery.js";

/**
 * Revokes a refresh token at `revocation_endpoint` (RFC 7009, public client).
 * Returns false when the service could not be reached or refused; the token
 * then still expires on its own (30 days at most).
 */
export async function revokeRefreshToken(
  discovery: Discovery,
  params: { clientId: string; refreshToken: string },
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  try {
    const response = await fetchFn(discovery.revocation_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: params.refreshToken,
        token_type_hint: "refresh_token",
        client_id: params.clientId,
      }).toString(),
    });
    return response.ok; // RFC 7009: 200 also for a token that was already invalid
  } catch {
    return false;
  }
}

/**
 * The identity URL that ends the identity session (RP-initiated logout), so
 * every app is signed out on its next silent sign-in. `postLogoutRedirectUri`
 * must be registered for the client exactly; `state` is not returned.
 */
export function createEndSessionUrl(
  discovery: Discovery,
  params: { clientId: string; postLogoutRedirectUri: string },
): string {
  const url = new URL(discovery.end_session_endpoint);
  url.search = new URLSearchParams({
    client_id: params.clientId,
    post_logout_redirect_uri: params.postLogoutRedirectUri,
  }).toString();
  return url.toString();
}
