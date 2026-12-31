# Auth contract (v1)

How apps sign users in through the platform identity service ([core-identity-service](https://github.com/Open-Earth-Foundation/core-identity-service)), and how APIs check the tokens it issues. It describes what the service issues at `develop` [`d773166`](https://github.com/Open-Earth-Foundation/core-identity-service/commit/d773166). Where its [architecture document](https://github.com/Open-Earth-Foundation/core-identity-service/blob/develop/docs/architecture.md) plans something else, this contract follows the code and lists the difference under [Not in v1](#not-in-v1).

| Who | Reads |
| --- | --- |
| An app that signs users in (relying party) | [Discovery](#discovery), [Signing in](#signing-in), [Tokens](#tokens), [Signing out](#signing-out), [Roles and permissions](#roles-and-permissions) |
| An API that accepts access tokens (resource server) | [Tokens](#tokens), [Checking an access token](#checking-an-access-token), [Introspection](#introspection) |

Machine-readable parts: [`discovery.schema.json`](discovery.schema.json), [`token-response.schema.json`](token-response.schema.json), [`access-token.schema.json`](access-token.schema.json), [`id-token.schema.json`](id-token.schema.json), with [examples](examples/). Check a payload with `node scripts/validate-auth.mjs <kind> <file.json>`.

## Discovery

The issuer publishes [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) metadata at `{issuer}/.well-known/openid-configuration/` (also `{issuer}/.well-known/oauth-authorization-server/`). Apps read endpoint URLs from it and never build them by hand.

- The issuer is one URL per environment, on its own host (for example `https://identity.<env>`). Configure it, do not derive it.
- Every endpoint URL ends in a slash. Use them exactly as published.
- The signing keys are a JWKS at `jwks_uri`. A key is chosen by the token's `kid`. Keys rotate: when a `kid` is unknown, fetch the JWKS again before rejecting the token.

## Signing in

Authorization code flow with PKCE ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)).

| Rule | Detail |
| --- | --- |
| PKCE | Required on every request, method `S256` only |
| Clients | Registered by the identity team. A browser app is a **public** client (`token_endpoint_auth_method: none`). A server with a secret uses `client_secret_basic` |
| Redirect URIs | Must match a registered URI exactly, including the trailing slash |
| Scopes | `openid` (an id_token), `read` (API reads), `write` (API changes). At least one, no others |
| `state` | Returned unchanged on success and on errors. Apps must send and check it |
| `nonce` | Optional, up to 255 characters. Returned in the id_token |
| Consent | First-party clients skip the consent page. Other clients see it once per grant |

### Silent sign-in

Send the authorization request with `prompt=none` to sign a user in without a page when they already have an identity session.

- Signed in: the app gets a code as usual.
- No session: redirect to the app with `error=login_required`.
- Session but no grant for a client that needs consent: `error=consent_required`.

The session cookie is host-only and `SameSite=Lax` on the identity host. **Silent sign-in uses a top-level redirect. It does not work in a hidden iframe**, because the browser does not send the cookie there. The cookie's name and lifetime are not part of this contract.

### Codes and the token endpoint

- A code is valid for **60 seconds** and once.
- `POST` the code with `grant_type=authorization_code`, `redirect_uri` and `code_verifier` to `token_endpoint`. The response follows [`token-response.schema.json`](token-response.schema.json).
- An id_token is in the response only when the grant has the `openid` scope.

### Refreshing

- `POST` `grant_type=refresh_token` and `refresh_token`. The response has a new access token **and a new refresh token**.
- Refresh tokens **rotate**: the one you sent stops working. Store the new one before using it, and do not refresh twice in parallel with the same token.
- A refresh token is valid for **30 days** from when it was issued, and only for the client it was issued to.
- Revoke one at `revocation_endpoint` when the user signs out of the app.
- `invalid_grant` on a refresh means the session has ended: revoked, expired, already used, or the user signed out in another app. Sign the user in again.

## Tokens

Both are JWTs signed with **RS256**. The JWT `typ` header says which kind a token is ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) explicit typing).

| | Access token | id_token |
| --- | --- | --- |
| `typ` header | `at+jwt` ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) | `JWT` |
| For | Calling APIs (`Authorization: Bearer`) | The app, to know who signed in. Never send it to an API |
| Lifetime | **15 minutes** | **15 minutes** |
| `aud` | The platform audience of the environment | The app's `client_id` |
| Claims | [`access-token.schema.json`](access-token.schema.json): `iss`, `sub`, `aud`, `exp`, `iat`, `client_id`, `scope` | [`id-token.schema.json`](id-token.schema.json): `iss`, `sub`, `aud`, `exp`, `iat`, `amr`, `org_ids`, and `email`, `name`, `nonce` when present |

- **`sub` is the user id.** It is a UUID and equals `User.userId` in CityCatalyst, so apps can join on it.
- **An access token carries no profile.** Read `email` and `name` from the id_token or from `userinfo_endpoint`.
- **`amr`** is `["pwd"]` or `["pwd", "otp"]`.
- **`org_ids` is always an empty array in v1.** The claim is kept so parsers do not break when it is filled. It is a hint at most and never decides access.
- Consumers must ignore claims they do not know.

## Checking an access token

A resource server accepts a token only when all of these hold:

1. The `alg` header is `RS256`. Reject `none` and every HMAC algorithm.
2. The `typ` header is `at+jwt`. This stops an id_token from being used as an access token.
3. The signature verifies with the JWKS key matching `kid`.
4. `iss` equals the configured issuer, exactly.
5. `aud` equals the platform audience configured for the environment.
6. `exp` is in the future and `iat` is not, with at most 60 seconds of clock skew.
7. `scope` allows the request: `read` for `GET` and `HEAD`, `write` for every other method.
8. Access decisions use the resource server's own data for `sub`. Nothing in the token grants a right.

Verifying offline with the JWKS is the default. A revoked grant can then keep working until the access token expires, at most 15 minutes.

## Introspection

For a resource server that needs to know a token is still active ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). Only resource servers registered with the identity service may call `introspection_endpoint`, with `client_secret_basic`. An inactive, expired or revoked token returns `{"active": false}` and nothing else. An active one returns `active`, `sub`, `client_id`, `scope`, `iss`, `aud`, `exp`, `iat` and `token_type`.

## Signing out

[RP-initiated logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html): send the browser to `end_session_endpoint` with `client_id` and `post_logout_redirect_uri`.

- It ends the identity session and revokes every refresh token issued during it, for every app. Each other app's next refresh then fails with `invalid_grant`, so it signs the user out **within the access-token lifetime (15 minutes)**. Its next silent sign-in answers `login_required`.
- An access token already issued keeps working until it expires. An API that must stop it sooner uses [introspection](#introspection).
- `post_logout_redirect_uri` must be registered for the client exactly. If it is not, the user lands on the identity login page.
- `id_token_hint` is accepted and not required. `state` is not returned.
- Also revoke the app's refresh token and clear the app's own session.

## Roles and permissions

**Tokens identify a user. They do not say what the user may do.** Roles, organization, project and city membership, and permissions stay in CityCatalyst. Apps ask its API with the user's access token. These endpoints are in the [v1 OpenAPI](../../openapi/v1/citycatalyst-api.json) and covered by its compatibility guarantee:

| Endpoint | Returns |
| --- | --- |
| `GET /api/v1/user` | The platform `role`: `admin` (an Open Earth Foundation administrator) or `user` |
| `GET /api/v1/user/access-status` | How the user takes part: `isOrgOwner`, `isProjectAdmin` or `isCollaborator` (the first that applies), with that `organizationId` and `projectId` |
| `GET /api/v1/user/permissions?organizationId=&projectId=&cityId=&inventoryId=` | Access for the most specific context given: `hasAccess` and `userRole` (`ORG_ADMIN`, `PROJECT_ADMIN`, `COLLABORATOR`, `PUBLIC_READER`, `NO_ACCESS`) |

Apps must treat a role they do not know as no access. The response schemas are in the OpenAPI snapshot from CityCatalyst [#3582](https://github.com/Open-Earth-Foundation/CityCatalyst/pull/3582) on.

CityCatalyst accepts these tokens when it is configured with the issuer's JWKS (`OAUTH_JWKS_URI`, CC-1278).

## Superseded

CityCatalyst's own OAuth server (`GET /api/v1/oauth/metadata`, `POST /api/v1/token`, HS256, 7-day access tokens) is replaced by this contract for new apps. Those paths stay in the v1 OpenAPI and keep working. They will be deprecated under [POLICY.md](../../POLICY.md#deprecation) once CityCatalyst signs in through the identity service.

## Not in v1

Planned in the architecture document, not issued today. Each would arrive as a MINOR release.

| Item | Status |
| --- | --- |
| `email_verified` claim | Left out until the service records verification |
| Identity claims (`email`, `name`, `amr`, `org_ids`) in the access token | Only in the id_token and userinfo |
| `jti` claim | Not issued |
| `auth_time` in the id_token | Not issued |
| Filled `org_ids` | Always empty |
| A fixed audience value (`gcom-ds-platform`) | Configured per environment. The default is the issuer's origin |
