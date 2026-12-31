# Add sign-in to a Digital Service app

For app teams adding platform sign-in to a web app with `@open-earth-foundation/ds-auth`. When you are done:

- Users sign in with their platform account, the same one as in CityCatalyst.
- A user already signed in to another platform app gets in without a second login.
- Signing out in your app signs them out everywhere.
- Your server calls platform APIs as the user, and asks CityCatalyst what the user may do.

The examples are Next.js (App Router), as in the [CRVA](https://github.com/Open-Earth-Foundation/crva), which is the reference app: [`frontend/src/lib/auth.ts`](https://github.com/Open-Earth-Foundation/crva/blob/main/frontend/src/lib/auth.ts) and [`frontend/src/app/auth/`](https://github.com/Open-Earth-Foundation/crva/tree/main/frontend/src/app/auth). Other frameworks need the same four routes. The rules behind each step are in the [auth contract](../../auth/v1/README.md). For every function, see the [README](README.md).

## How it works

```
browser ─▶ your /auth/login ─▶ identity sign-in page ─▶ your /auth/callback ─▶ your page
                                  (skipped when the user is already signed in)
your server ─▶ identity: discovery, code exchange, refresh, revoke
your server ─▶ platform APIs, with the user's access token
```

**The SDK runs on your server, never in the browser.** The browser only follows redirects. The tokens stay in your server's session, which can be an encrypted cookie. The browser calls your server, and your server adds the access token when it calls an API.

## 1. Register your client

The identity team registers clients. Ask them in the platform channel and give, for each environment:

| What | Example | Notes |
| --- | --- | --- |
| Client id | `crva-web` | One per app, the same in every environment |
| Redirect URI | `https://crva.<env>/auth/callback` | Must match exactly what your app sends, trailing slash or not |
| Post-logout URI | `https://crva.<env>/auth/signed-out` | Where users land after signing out. Registered as a redirect URI too |
| Type | public, first-party | Public: PKCE, no secret. First-party: no consent page |

They send back the **issuer URL** for each environment. Configure it, and never build it from another URL.

## 2. Install

The package is on GitHub Packages. Add an `.npmrc` next to your `package.json`:

```
@open-earth-foundation:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

`GITHUB_TOKEN` needs `read:packages`. Locally, `export GITHUB_TOKEN=$(gh auth token)` works. In a Docker build, pass it as a build secret, not a build argument, so it does not end up in the image:

```dockerfile
COPY package.json package-lock.json .npmrc ./
RUN --mount=type=secret,id=github_token GITHUB_TOKEN="$(cat /run/secrets/github_token)" npm ci
```

```bash
npm install @open-earth-foundation/ds-auth
```

## 3. Configure

| Variable | Example | |
| --- | --- | --- |
| `IDENTITY_ISSUER` | `https://identity.<env>` | From the identity team |
| `IDENTITY_CLIENT_ID` | `crva-web` | Your client id |
| `APP_PUBLIC_ORIGIN` | `https://crva.<env>` | Your app's public origin. Build redirect URIs from it, not from the incoming request: behind a proxy the request's host is an internal one |
| `SESSION_SECRET` | 32+ random characters | Encrypts the session cookie. `openssl rand -base64 32` |

Read them at request time, so one image runs in every environment.

## 4. Sign users in

Create one client per server process. It caches discovery and the signing keys, and makes sure a refresh token is used once.

```ts
// lib/auth.ts
import "server-only";
import { cookies } from "next/headers";
import { createAuthClient, type AuthStore } from "@open-earth-foundation/ds-auth";
import { seal, unseal } from "./seal";

const origin = process.env.APP_PUBLIC_ORIGIN!;

export const auth = createAuthClient({
  issuer: process.env.IDENTITY_ISSUER!,
  clientId: process.env.IDENTITY_CLIENT_ID!,
  redirectUri: `${origin}/auth/callback`,
  postLogoutRedirectUri: `${origin}/auth/signed-out`,
});

/** The current user's sign-in state, in encrypted httpOnly cookies. */
export async function authStore(): Promise<AuthStore> {
  const jar = await cookies();
  return {
    get: async (key) => {
      const value = jar.get(`app-auth-${key}`)?.value;
      return value ? unseal(value) : undefined;
    },
    set: async (key, value) =>
      jar.set(`app-auth-${key}`, await seal(value), {
        httpOnly: true,
        secure: origin.startsWith("https:"),
        sameSite: "lax",
        path: "/",
        maxAge: key === "pending" ? 600 : 30 * 24 * 3600, // a refresh token lives 30 days
      }),
    delete: (key) => void jar.delete(`app-auth-${key}`),
  };
}
```

`seal` and `unseal` encrypt with a key from `SESSION_SECRET`. Use authenticated encryption: [iron-session](https://github.com/vvo/iron-session), or AES-GCM with Web Crypto as in the CRVA's [`seal.ts`](https://github.com/Open-Earth-Foundation/crva/blob/main/frontend/src/lib/seal.ts). The cookie holds the tokens, so it must not be readable or editable in the browser. It is about 1.7 KB, under the 4 KB cookie limit. If you add more to it, keep it under that limit.

The two routes:

```ts
// app/auth/login/route.ts
import { NextResponse, type NextRequest } from "next/server";
import { auth, authStore } from "@/lib/auth";

export async function GET(request: NextRequest) {
  const store = await authStore();
  // Silent first: a user signed in to another platform app comes straight back.
  const url =
    request.nextUrl.searchParams.get("prompt") === "login"
      ? await auth.signIn(store)
      : await auth.signInSilently(store);
  return NextResponse.redirect(url);
}
```

```ts
// app/auth/callback/route.ts
import { AuthError } from "@open-earth-foundation/ds-auth";
import { NextResponse, type NextRequest } from "next/server";
import { auth, authStore } from "@/lib/auth";

const origin = process.env.APP_PUBLIC_ORIGIN!;

export async function GET(request: NextRequest) {
  try {
    await auth.handleCallback(await authStore(), request.url);
  } catch (error) {
    if (error instanceof AuthError && error.needsInteraction) {
      // The silent sign-in found no identity session: show the sign-in page.
      return NextResponse.redirect(`${origin}/auth/login?prompt=login`);
    }
    return NextResponse.redirect(`${origin}/auth/signed-out?error=sign-in-failed`);
  }
  return NextResponse.redirect(`${origin}/`);
}
```

To send users back to the page they asked for, keep the path in a short-lived cookie at `/auth/login` and read it in the callback. Accept only paths that start with a single `/`, never a full URL, so the parameter cannot send users to another site.

`handleCallback` checks `state`, verifies the id_token (signature, issuer, audience, expiry, `nonce`) and stores the session. A callback works once. The signed-in user is `session.user`: `sub` is the user id, the same as `userId` in CityCatalyst, and `name` and `email` are there when the user has them.

**Protect your pages.** Send visitors without a session cookie to `/auth/login`, in `proxy.ts` (Next.js 16) or your framework's equivalent. Checking that the cookie is there is enough at this point. Your API routes check the session itself (step 5).

## 5. Call APIs as the user

```ts
const token = await auth.getAccessToken(await authStore());
const response = await fetch(`${apiUrl}/things`, {
  headers: { authorization: `Bearer ${token}` },
});
```

- `getAccessToken` returns the stored token while it has more than a minute left, and refreshes it otherwise.
- **A refresh writes the cookie**, so call it where your framework can set cookies. In Next.js that means route handlers, server actions and proxy, not while a Server Component renders. Proxy your browser's API calls through a route handler, as the CRVA does in [`api/v1/city/[city]/crva/[...path]/route.ts`](https://github.com/Open-Earth-Foundation/crva/blob/main/frontend/src/app/api/v1/city/%5Bcity%5D/crva/%5B...path%5D/route.ts).
- When the user must sign in again, it throws an `AuthError` with `needsInteraction` true. That happens when nobody is signed in, when the refresh token was revoked or has expired, and when the user signed out in another app. Answer 401 with a header of your own, and have the browser go to `/auth/login` when it sees that header. Don't redirect on every 401: a 401 from the API itself would loop through sign-in.

## 6. Ask what the user may do

Tokens only say who the user is. Roles and memberships live in CityCatalyst. Ask it with the user's access token:

```ts
import { createCityCatalystClient } from "@open-earth-foundation/ds-auth";

const store = await authStore();
const citycatalyst = createCityCatalystClient({
  baseUrl: process.env.CITYCATALYST_URL!,
  getAccessToken: () => auth.getAccessToken(store),
});

const access = await citycatalyst.checkAccess({ cityId });
if (!access.hasAccess) return new Response("Forbidden", { status: 403 });
```

| Call | Use it for |
| --- | --- |
| `checkAccess({ organizationId?, projectId?, cityId?, inventoryId? })` | Can this user work on this city (or project, organization, inventory)? Returns `hasAccess` and the role there |
| `getAccessStatus()` | What kind of user is this: organization owner, project admin or collaborator, and in which organization and project |
| `getUser()` | The platform role: `admin` is an Open Earth Foundation administrator |

Decide access on your server, for every request that reads or changes data. Hiding a button is not access control. A role the SDK does not know reads as the least access. Never use the `org_ids` claim: it is empty in v1.

## 7. Sign users out

A form that posts to your logout route, so it cannot be triggered by a link or an image:

```tsx
<form method="post" action="/auth/logout">
  <button type="submit">Sign out</button>
</form>
```

```ts
// app/auth/logout/route.ts
import { NextResponse } from "next/server";
import { auth, authStore } from "@/lib/auth";

export async function POST() {
  const { url } = await auth.signOut(await authStore());
  return NextResponse.redirect(url, 303); // 303: the browser follows with a GET
}
```

`signOut` clears your session, revokes your refresh token and sends the browser to identity, which ends the identity session. Identity then lands the user on your `/auth/signed-out` page. Make it a public page with a **Sign in** link to `/auth/login?prompt=login`.

**Other apps** are signed out at their next refresh, within 15 minutes: identity revokes every refresh token from that session. Their access tokens keep working until they expire.

`auth.clearSession(store)` signs out of your app only. The identity session stays, so the next silent sign-in signs the user straight back in.

## 8. If you also run an API

An API that accepts platform access tokens checks them with `createAccessTokenVerifier` from this package, see ["Check access tokens in an API"](README.md#check-access-tokens-in-an-api). It needs the platform audience of the environment from the identity team. A Python API follows the same rules from the [contract](../../auth/v1/README.md#checking-an-access-token).

## Run it locally

1. Run [core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service) on port 4000 as its README says, with `PUBLIC_ORIGIN=http://localhost:4000`.
2. Register your client in its database. The identity team's admin API does the same in shared environments:

   ```sql
   INSERT INTO "OAuthClient"(client_id, redirect_uri, first_party, created, last_updated)
     VALUES ('my-app', 'http://localhost:3004/auth/callback', true, now(), now());
   INSERT INTO "OAuthClientRedirectUri"(client_id, redirect_uri) VALUES
     ('my-app', 'http://localhost:3004/auth/callback'),
     ('my-app', 'http://localhost:3004/auth/signed-out');
   INSERT INTO "OAuthClientI18N"(client_id, language, name) VALUES ('my-app', 'en', 'My app');
   ```

3. Create a user with a verified email through `/signup/` (the verification link is printed in the identity log when SMTP is not set).
4. Start your app with `IDENTITY_ISSUER=http://localhost:4000` and `APP_PUBLIC_ORIGIN=http://localhost:3004`.

The SDK accepts `http` only for `localhost` and `127.0.0.1`. Everywhere else the issuer must be `https`.

**To try single sign-on between two apps**, run the second one on `127.0.0.1` instead of `localhost`, for example `http://127.0.0.1:3005`, and register it as a second client. Cookies ignore the port, so two apps on `localhost` share their cookies and would look signed in for the wrong reason.

## Troubleshooting

| What you see | Why | Fix |
| --- | --- | --- |
| Identity shows "invalid redirect URI" and does not redirect | The redirect URI your app sends is not registered exactly | Compare character by character, including the trailing slash and the port. Build it from `APP_PUBLIC_ORIGIN` |
| `state_mismatch` in the callback | The pending sign-in cookie did not come back | Start and finish on the same host (`localhost` and `127.0.0.1` are different hosts); don't set `secure` on `http`; finish within 10 minutes; open the callback only once |
| The user goes round and round through sign-in | The browser redirects to `/auth/login` on every 401, and the API keeps refusing the token | Redirect only on your own "sign in again" header. If the API refuses fresh tokens, check its audience and issuer settings |
| `discovery_failed` | The issuer is wrong, is `http` on a host other than localhost, or publishes endpoints on another origin | Use the issuer URL exactly as the identity team gave it |
| `jwks_failed`, or `invalid_id_token` about time | Your server cannot reach `jwks_uri`, or its clock is off by more than 60 seconds | Check outbound network access and NTP on the server |
| `consent_required` from a silent sign-in | Your client is not first-party and the user has not approved it yet | Ask the identity team to make it first-party, or send the user to `/auth/login?prompt=login` |
| Signed in, but `getAccessToken` throws `login_required` after a while | The refresh was refused: the user signed out in another app, the token is older than 30 days, or it was used twice | Expected after sign-out. If it happens otherwise with several server instances, two refreshed the same token at once: route a user to one instance, or keep sessions in a shared store with a lock |
| The session cookie is not set | A refresh ran while a Server Component rendered | Call `getAccessToken` in a route handler, server action or proxy |
| Still signed in to another app right after signing out | Its access token is still valid | It signs out at its next refresh, within 15 minutes |
