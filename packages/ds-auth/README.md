# @open-earth-foundation/ds-auth

Sign users in to Digital Service apps through the platform identity service ([core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service)). It implements the [auth contract](../../auth/v1/README.md), so apps never handle OAuth details themselves. No runtime dependencies: it uses `fetch` and Web Crypto, in browsers and in Node 22.

**Status: 0.1, in progress ([CC-1186](https://linear.app/openearth/issue/CC-1186)).** The building blocks below work and are tested. The ready-made client that ties them together is next.

| Part | Status |
| --- | --- |
| Discovery: `fetchDiscovery` | Done |
| PKCE (S256), `state`, `nonce` | Done |
| Sign-in request and silent sign-in (`prompt=none`): `createAuthorizationRequest`, `parseCallback` | Done |
| Code exchange and refresh with rotation: `exchangeCode`, `refreshTokens` | Done |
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

// 2. On the redirect URI: check the callback and get tokens.
const saved = JSON.parse(sessionStorage.getItem("ds-auth")!);
const { code } = parseCallback(location.href, saved);
const tokens = await exchangeCode(discovery, { clientId: "crva-web", code, pending: saved });
```

**Silent sign-in.** Add `prompt: "none"`. If the user has no identity session, `parseCallback` throws an `AuthError` whose `needsInteraction` is true: show a sign-in button. It must be a full-page redirect, not a hidden iframe (see the contract).

**Refreshing.** `refreshTokens` returns a new refresh token and the old one stops working. Save the new one first, and never run two refreshes with the same token at once.

**Roles.** Tokens only identify the user. Ask CityCatalyst's API what they may do.

## Develop

From the repository root:

```bash
npm install
npm run test:sdk                                   # typecheck and tests
npm run build -w @open-earth-foundation/ds-auth    # writes dist/
```

The tests read the contract's examples in `auth/v1/examples/`, so a contract change that the SDK doesn't follow fails here.
