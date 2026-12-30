# @open-earth-foundation/ds-auth

Sign users in to Digital Service apps through the platform identity service ([core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service)). It implements the [auth contract](../../auth/v1/README.md), so apps never handle OAuth details themselves. No runtime dependencies: it uses `fetch` and Web Crypto, in browsers and in Node 22.

> **Where the token calls run.** Discovery, the JWKS and the token endpoint are `fetch` calls. The identity service does not send CORS headers yet, so a browser app on another origin cannot make them. Until it does, run them on the app's own server (a Next.js route handler, for example). The sign-in redirect itself is a normal page navigation and works from anywhere.

**Status: 0.1, in progress ([CC-1186](https://linear.app/openearth/issue/CC-1186)).** The building blocks below work and are tested. The ready-made client that ties them together is next.

| Part | Status |
| --- | --- |
| Discovery: `fetchDiscovery`. Every endpoint must be on the issuer's https origin | Done |
| PKCE (S256), `state`, `nonce`. Only `openid`, `read` and `write`, each once | Done |
| Sign-in request and silent sign-in (`prompt=none`): `createAuthorizationRequest`, `parseCallback` | Done |
| Code exchange and refresh with rotation: `exchangeCode`, `refreshTokens` | Done |
| id_token check on sign-in: RS256 with the JWKS `kid`, `typ` JWT, `iss`, `aud` = client id, `exp`, `nonce`: `verifyIdToken`, run by `exchangeCode` | Done |
| `createAuthClient`: keeps the pending sign-in and tokens, refreshes before expiry, one refresh at a time | Next |
| Sign-out: `end_session_endpoint` and revoking the refresh token | Next |
| Roles and permissions from CityCatalyst (`/api/v1/user/access-status`, `/api/v1/user/permissions`) | Next |
| Access token check for APIs (JWKS, `typ: at+jwt`, issuer, audience, scope) | Next |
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

```ts
import { createAuthorizationRequest, exchangeCode, fetchDiscovery, parseCallback } from "@open-earth-foundation/ds-auth";

const discovery = await fetchDiscovery("https://identity.example.org");

// 1. Send the user to sign in. Keep `pending` until they come back.
const { url, pending } = await createAuthorizationRequest(discovery, {
  clientId: "crva-web",
  redirectUri: "https://crva.example/auth/callback/",
  scopes: ["openid", "read", "write"],
});
sessionStorage.setItem("ds-auth", JSON.stringify(pending));
location.assign(url);

// 2. On the redirect URI: check the callback, then exchange the code.
//    Run the exchange on the app's server until identity sends CORS headers (see above).
const saved = JSON.parse(sessionStorage.getItem("ds-auth")!);
const { code } = parseCallback(location.href, saved);
const signIn = await exchangeCode(discovery, { clientId: "crva-web", code, pending: saved });

// 3. Signed in. With `openid`, exchangeCode has already verified the id_token
//    (signature, iss, aud, exp, nonce) and rejects the sign-in otherwise.
signIn.user?.sub;   // the user id, equal to User.userId in CityCatalyst
signIn.accessToken; // for API calls: Authorization: Bearer …
```

`exchangeCode` throws an `AuthError` with code `invalid_id_token` when the id_token is missing or fails a check. Never read claims from an id_token yourself: use `signIn.user`, or call `verifyIdToken`. Keep one `Jwks` per app and pass it as `jwks` so keys are fetched once; an unknown `kid` fetches them again, for key rotation.

**Silent sign-in.** Add `prompt: "none"`. If the user has no identity session, `parseCallback` throws an `AuthError` whose `needsInteraction` is true: show a sign-in button. It must be a full-page redirect, not a hidden iframe (see the contract).

**Refreshing.** `refreshTokens` returns a new refresh token and the old one stops working. Save the new one first, and never run two refreshes with the same token at once. A refresh carries no id_token: keep the user from sign-in.

**Roles.** Tokens only identify the user. Ask CityCatalyst's API what they may do.

## Develop

From the repository root:

```bash
npm install
npm run test:sdk                                   # typecheck and tests
npm run build -w @open-earth-foundation/ds-auth    # writes dist/
```

The tests read the contract's examples in `auth/v1/examples/`, so a contract change that the SDK doesn't follow fails here.
