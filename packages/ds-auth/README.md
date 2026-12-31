# @open-earth-foundation/ds-auth

Sign users in to Digital Service apps through the platform identity service ([core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service)). It implements the [auth contract](../../auth/v1/README.md), so apps never handle OAuth details themselves. No runtime dependencies: it uses `fetch` and Web Crypto (Node 22, or any server runtime that has them).

> **Run it on the app's server.** Discovery, the JWKS, the code exchange and refreshes all happen on the app's own server (a Next.js route handler, for example). The browser only navigates: to the app's login route, to the identity sign-in page, and back to the app's callback route. Tokens never reach the browser; the app keeps them in its own server session and adds the access token when it calls APIs. This needs no CORS on the identity service.

**Status: 0.1, in progress ([CC-1186](https://linear.app/openearth/issue/CC-1186)).** Sign-in, access tokens with refresh, sign-out and roles work and are tested, and the CRVA signs in with them.

**Adding sign-in to an app? Start with the [guide for app teams](GUIDE.md)**: registering a client, install, the routes, roles, sign-out, running it locally and troubleshooting.

| Part | Status |
| --- | --- |
| Discovery: `fetchDiscovery`. Every endpoint must be on the issuer's https origin | Done |
| PKCE (S256), `state`, `nonce`. Only `openid`, `read` and `write`, each once | Done |
| Sign-in request and silent sign-in (`prompt=none`): `createAuthorizationRequest`, `parseCallback` | Done |
| Code exchange and refresh with rotation: `exchangeCode`, `refreshTokens` | Done |
| id_token check on sign-in: RS256 with the JWKS `kid`, `typ` JWT, `iss`, `aud` = client id, `exp`, `nonce`: `verifyIdToken`, run by `exchangeCode` | Done |
| `createAuthClient` for the app server: keeps the pending sign-in and the tokens in the app's store, refreshes before expiry, one refresh at a time | Done |
| Sign-out: `signOut` revokes the refresh token and ends the identity session (`end_session_endpoint`) | Done |
| Roles and permissions from CityCatalyst: `createCityCatalystClient` (`/api/v1/user`, `/user/access-status`, `/user/permissions`) | Done |
| Access token check for APIs (JWKS, `typ: at+jwt`, issuer, audience, scope) | Next |
| Example app wired end to end: the [CRVA](https://github.com/Open-Earth-Foundation/crva) | Done |

## Install

The package is on GitHub Packages. Add to your `.npmrc`:

```
@open-earth-foundation:registry=https://npm.pkg.github.com
```

```bash
npm install @open-earth-foundation/ds-auth
```

## Sign users in

Create one client per server process. It caches discovery and the signing keys, and makes sure a refresh token is used by one refresh at a time.

```ts
// lib/auth.ts
import { cookies } from "next/headers";
import { createAuthClient, type AuthStore } from "@open-earth-foundation/ds-auth";

export const auth = createAuthClient({
  issuer: process.env.IDENTITY_ISSUER!,
  clientId: "crva-web",
  redirectUri: "https://crva.example/auth/callback/", // registered exactly, trailing slash included
  postLogoutRedirectUri: "https://crva.example/signed-out/", // registered exactly too
});

/**
 * Where one user's sign-in lives. It holds tokens, so keep it on the server or
 * in an encrypted httpOnly cookie (seal/unseal from a library such as iron-session).
 */
export async function authStore(): Promise<AuthStore> {
  const jar = await cookies();
  return {
    get: async (key) => {
      const value = jar.get(`ds-auth-${key}`)?.value;
      return value && (await unseal(value));
    },
    set: async (key, value) =>
      jar.set(`ds-auth-${key}`, await seal(value), {
        httpOnly: true, secure: true, sameSite: "lax", path: "/",
        maxAge: key === "pending" ? 600 : 30 * 24 * 3600, // a refresh token lives 30 days
      }),
    delete: (key) => void jar.delete(`ds-auth-${key}`),
  };
}
```

```ts
// app/auth/login/route.ts
import { auth, authStore } from "@/lib/auth";

export async function GET() {
  return Response.redirect(await auth.signIn(await authStore()));
}

// app/auth/callback/route.ts
export async function GET(request: Request) {
  const { user } = await auth.handleCallback(await authStore(), request.url);
  // user.sub is the user id, equal to User.userId in CityCatalyst.
  return Response.redirect(new URL("/", request.url));
}
```

```ts
// Anywhere on the server: call an API as the user.
const token = await auth.getAccessToken(await authStore());
await fetch(`${process.env.CITYCATALYST_URL}/api/v1/user/access-status`, {
  headers: { authorization: `Bearer ${token}` },
});
```

`handleCallback` verifies the id_token (signature, `iss`, `aud`, `exp`, `nonce`) before it starts the session, and a callback works only once. `getAccessToken` returns the stored token while it has more than a minute left and refreshes it otherwise. A refresh writes the store, so with a cookie store call it where Next.js lets you set cookies: route handlers, server actions and middleware, not while a Server Component renders.

**When the user must sign in again.** `getAccessToken` and `handleCallback` throw an `AuthError`. When its `needsInteraction` is true (`login_required`, `consent_required`), send the user to the login route. That happens when nobody is signed in, when a silent sign-in finds no identity session, and when a refresh is refused (revoked, older than 30 days, or already used). A refused refresh also clears the app session.

**Silent sign-in.** `auth.signInSilently(store)` returns a URL with `prompt=none`. It must be a full-page redirect, not a hidden iframe (see the contract).

**Refreshing.** Refresh tokens rotate: the one sent stops working. The client stores the new one before returning, and requests that arrive together, even with copies of the same session cookie, share one refresh. That holds inside one server process. With several instances behind a load balancer, two can still refresh the same token at once and one gets `invalid_grant`; route a user to one instance, or keep sessions in a shared store with a lock.

## Sign users out

```ts
// app/auth/logout/route.ts
export async function POST() {
  const { url } = await auth.signOut(await authStore());
  return Response.redirect(url);
}
```

`signOut` clears the app session first, then revokes the refresh token, then returns the identity URL that ends the identity session. Identity also revokes the refresh tokens of every other app the user signed in to during that session, so each is signed out at its next refresh, within 15 minutes. `revoked` is false when the identity service could not be reached; the user is signed out of the app anyway, and the token expires on its own. `clearSession` signs out of this app only.

## Roles and permissions

Tokens only identify the user. What they may do lives in CityCatalyst, asked with the user's access token:

```ts
import { createCityCatalystClient } from "@open-earth-foundation/ds-auth";

const store = await authStore();
const citycatalyst = createCityCatalystClient({
  baseUrl: process.env.CITYCATALYST_URL!,
  getAccessToken: () => auth.getAccessToken(store),
});

const user = await citycatalyst.getUser();            // role: "admin" (OEF) or "user"
const status = await citycatalyst.getAccessStatus();  // isOrgOwner / isProjectAdmin / isCollaborator
const access = await citycatalyst.checkAccess({ cityId }); // hasAccess, role: ORG_ADMIN … NO_ACCESS
```

| Call | Endpoint | Answers |
| --- | --- | --- |
| `getUser()` | `GET /api/v1/user` | The platform role: `admin` is an Open Earth Foundation administrator |
| `getAccessStatus()` | `GET /api/v1/user/access-status` | The first that applies: organization owner, project admin, collaborator on a city, with that `organizationId` and `projectId` |
| `checkAccess(context)` | `GET /api/v1/user/permissions` | For the most specific of `inventoryId`, `cityId`, `projectId`, `organizationId`: `hasAccess` and the role there (`ORG_ADMIN`, `PROJECT_ADMIN`, `COLLABORATOR`, `PUBLIC_READER`, `NO_ACCESS`) |

A role the SDK does not know reads as the least access: `user` for the platform role, `NO_ACCESS` in a context. A 401 from CityCatalyst throws `login_required`.

## Building blocks

`createAuthClient` is built from these, exported for apps with other needs: `fetchDiscovery`, `createAuthorizationRequest`, `parseCallback`, `exchangeCode`, `refreshTokens`, `verifyIdToken`, `Jwks`, `revokeRefreshToken` and `createEndSessionUrl`. `exchangeCode` throws `invalid_id_token` when the id_token is missing or fails a check: never read claims from an id_token yourself.

## Develop

From the repository root:

```bash
npm install
npm run test:sdk                                   # typecheck and tests
npm run build -w @open-earth-foundation/ds-auth    # writes dist/
```

The tests read the contract's examples in `auth/v1/examples/`, so a contract change that the SDK doesn't follow fails here.
