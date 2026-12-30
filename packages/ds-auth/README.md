# @open-earth-foundation/ds-auth

Sign users in to Digital Service apps through the platform identity service ([core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service)). It implements the [auth contract](../../auth/v1/README.md), so apps never handle OAuth details themselves. No runtime dependencies: it uses `fetch` and Web Crypto (Node 22, or any server runtime that has them).

> **Run it on the app's server.** Discovery, the JWKS, the code exchange and refreshes all happen on the app's own server (a Next.js route handler, for example). The browser only navigates: to the app's login route, to the identity sign-in page, and back to the app's callback route. Tokens never reach the browser; the app keeps them in its own server session and adds the access token when it calls APIs. This needs no CORS on the identity service.

**Status: 0.1, in progress ([CC-1186](https://linear.app/openearth/issue/CC-1186)).** The building blocks below work and are tested. The ready-made client that ties them together is next.

| Part | Status |
| --- | --- |
| Discovery: `fetchDiscovery`. Every endpoint must be on the issuer's https origin | Done |
| PKCE (S256), `state`, `nonce`. Only `openid`, `read` and `write`, each once | Done |
| Sign-in request and silent sign-in (`prompt=none`): `createAuthorizationRequest`, `parseCallback` | Done |
| Code exchange and refresh with rotation: `exchangeCode`, `refreshTokens` | Done |
| id_token check on sign-in: RS256 with the JWKS `kid`, `typ` JWT, `iss`, `aud` = client id, `exp`, `nonce`: `verifyIdToken`, run by `exchangeCode` | Done |
| `createAuthClient` for the app server: keeps the pending sign-in and the tokens in the server session, refreshes before expiry, one refresh at a time | Next |
| Sign-out: `end_session_endpoint` and revoking the refresh token | Next |
| Roles and permissions from CityCatalyst (`/api/v1/user/access-status`, `/api/v1/user/permissions`) | Next |
| Access token check for APIs: `createAccessTokenVerifier`, `requireScope` (JWKS, `typ: at+jwt`, issuer, audience, scope) | Done |
| Example app wired end to end (the CRVA app) | Next |

## Install

The package is on GitHub Packages. Add to your `.npmrc`:

```
@open-earth-foundation:registry=https://npm.pkg.github.com
```

```bash
npm install @open-earth-foundation/ds-auth
```

## Use the building blocks

Two routes on the app's server. This example uses Next.js route handlers; any server works the same way.

```ts
// app/auth/login/route.ts: send the user to sign in.
import { cookies } from "next/headers";
import { createAuthorizationRequest, fetchDiscovery } from "@open-earth-foundation/ds-auth";

export async function GET() {
  const discovery = await fetchDiscovery(process.env.IDENTITY_ISSUER!);
  const { url, pending } = await createAuthorizationRequest(discovery, {
    clientId: "crva-web",
    redirectUri: "https://crva.example/auth/callback/",
    scopes: ["openid", "read", "write"],
  });
  // Keep `pending` until the user comes back. It holds the PKCE verifier, so httpOnly.
  (await cookies()).set("ds-auth-pending", JSON.stringify(pending), {
    httpOnly: true, secure: true, sameSite: "lax", path: "/auth", maxAge: 600,
  });
  return Response.redirect(url);
}
```

```ts
// app/auth/callback/route.ts: check the callback, exchange the code, start the session.
import { cookies } from "next/headers";
import { exchangeCode, fetchDiscovery, parseCallback } from "@open-earth-foundation/ds-auth";

export async function GET(request: Request) {
  const jar = await cookies();
  const pending = JSON.parse(jar.get("ds-auth-pending")?.value ?? "null");
  jar.delete("ds-auth-pending");
  if (!pending) return new Response("Sign-in expired, try again", { status: 400 });

  const discovery = await fetchDiscovery(process.env.IDENTITY_ISSUER!);
  const { code } = parseCallback(request.url, pending);
  const signIn = await exchangeCode(discovery, { clientId: "crva-web", code, pending });

  // Signed in. With `openid`, exchangeCode has already verified the id_token
  // (signature, iss, aud, exp, nonce) and rejects the sign-in otherwise.
  // signIn.user.sub is the user id, equal to User.userId in CityCatalyst.
  // Store signIn in the app's server session; give the browser only a session cookie.
  return Response.redirect(new URL("/", request.url));
}
```

`exchangeCode` throws an `AuthError` with code `invalid_id_token` when the id_token is missing or fails a check. Never read claims from an id_token yourself: use `signIn.user`, or call `verifyIdToken`. Keep one `Jwks` per server process and pass it as `jwks` so keys are fetched once; an unknown `kid` fetches them again, for key rotation.

**Silent sign-in.** Add `prompt: "none"`. If the user has no identity session, `parseCallback` throws an `AuthError` whose `needsInteraction` is true: show a sign-in button. It must be a full-page redirect, not a hidden iframe (see the contract).

**Refreshing.** `refreshTokens` returns a new refresh token and the old one stops working. Save the new one first, and never run two refreshes with the same token at once. A refresh carries no id_token: keep the user from sign-in.

**Roles.** Tokens only identify the user. Ask CityCatalyst's API what they may do.

## Check access tokens in an API

For a service that other apps call with `Authorization: Bearer`. It follows "Checking an access token" in the contract: RS256 only, `typ: at+jwt` (so an id_token is refused), the signature by `kid`, the exact issuer, the audience, `exp` and `iat` with 60 s of skew, and `read` for GET and HEAD, `write` for everything else.

```ts
import { accessTokenErrorResponse, AuthError, createAccessTokenVerifier } from "@open-earth-foundation/ds-auth";

// Once per server process: discovery and the signing keys are fetched once.
const tokens = createAccessTokenVerifier({
  issuer: process.env.IDENTITY_ISSUER!,
  audience: process.env.IDENTITY_AUDIENCE!, // identity's OAUTH_AUDIENCE for this environment
});

export async function POST(request: Request) {
  let claims;
  try {
    claims = await tokens.verifyRequest(request); // token + scope for the method
  } catch (error) {
    if (error instanceof AuthError) return accessTokenErrorResponse(error); // 401, 403 or 503
    throw error;
  }
  // claims.sub is the user. Decide what they may do from your own data:
  // nothing in the token grants a right.
}
```

`accessTokenErrorResponse` answers 401 with `WWW-Authenticate` for a bad or missing token, 403 for a missing scope, and 503 when the identity service cannot be reached, so a good token is never reported as bad. The check is offline, so a revoked grant keeps working until its access token expires (15 minutes at most). Use the introspection endpoint where that matters.

## Develop

From the repository root:

```bash
npm install
npm run test:sdk                                   # typecheck and tests
npm run build -w @open-earth-foundation/ds-auth    # writes dist/
```

The tests read the contract's examples in `auth/v1/examples/`, so a contract change that the SDK doesn't follow fails here.
