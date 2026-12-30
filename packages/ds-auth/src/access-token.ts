import { fetchDiscovery, normalizeIssuer } from "./discovery.js";
import { AuthError } from "./errors.js";
import { checkTimes, Jwks, verifyJwtSignature } from "./jwt.js";

/** Access token claims (auth/v1/access-token.schema.json). No profile: use the id_token or userinfo. */
export interface AccessTokenClaims {
  /** The user id. Look up what they may do in your own data; nothing in the token grants a right. */
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  /** The client the token was issued to. */
  client_id: string;
  /** Space-separated: `openid`, `read`, `write`. */
  scope: string;
  [claim: string]: unknown;
}

export interface AccessTokenVerifierOptions {
  issuer: string;
  /** The platform audience configured for the environment (identity's OAUTH_AUDIENCE). */
  audience: string;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface AccessTokenVerifier {
  /** Checks 1–6 of "Checking an access token". Throws `invalid_token`. */
  verify(token: string): Promise<AccessTokenClaims>;
  /** Reads `Authorization: Bearer`, verifies the token and checks the scope for the method. */
  verifyRequest(request: Request): Promise<AccessTokenClaims>;
}

const INVALID = "invalid_token";

/**
 * For APIs that accept access tokens. Create one per server process: it
 * fetches discovery and the JWKS once and fetches the JWKS again for an
 * unknown `kid`, so key rotation works without a restart.
 */
export function createAccessTokenVerifier(options: AccessTokenVerifierOptions): AccessTokenVerifier {
  const fetchFn = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  const issuer = normalizeIssuer(options.issuer);
  let jwks: Promise<Jwks> | undefined;
  const getJwks = () => {
    jwks ??= fetchDiscovery(issuer, fetchFn).then(
      (discovery) => new Jwks(discovery, fetchFn),
      (error: unknown) => {
        jwks = undefined; // try again on the next request
        throw error;
      },
    );
    return jwks;
  };

  async function verify(token: string): Promise<AccessTokenClaims> {
    const claims = await verifyJwtSignature(token, { typ: "at+jwt", jwks: await getJwks(), errorCode: INVALID });
    if (claims.iss !== issuer) throw new AuthError(INVALID, `iss is ${String(claims.iss)}`);
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(options.audience)) throw new AuthError(INVALID, `aud does not include ${options.audience}`);
    checkTimes(claims, now(), INVALID);
    if (typeof claims.sub !== "string" || !claims.sub) throw new AuthError(INVALID, "the token has no sub");
    if (typeof claims.scope !== "string") throw new AuthError(INVALID, "the token has no scope");
    return claims as AccessTokenClaims;
  }

  return {
    verify,
    async verifyRequest(request) {
      const claims = await verify(bearerToken(request));
      requireScope(claims, request.method);
      return claims;
    },
  };
}

/** The token from `Authorization: Bearer …`. Throws `invalid_token` when there is none. */
export function bearerToken(request: Request): string {
  const match = /^Bearer\s+(\S+)\s*$/i.exec(request.headers.get("authorization") ?? "");
  if (!match) throw new AuthError(INVALID, "no bearer token");
  return match[1]!;
}

/** `read` for GET and HEAD, `write` for every other method. Throws `insufficient_scope`. */
export function requireScope(claims: Pick<AccessTokenClaims, "scope">, method: string): void {
  const needed = ["GET", "HEAD"].includes(method.toUpperCase()) ? "read" : "write";
  if (!claims.scope.split(" ").includes(needed)) {
    throw new AuthError("insufficient_scope", `${method.toUpperCase()} needs the ${needed} scope`);
  }
}

/**
 * The HTTP answer for a failed check (RFC 6750): 401 for `invalid_token`,
 * 403 for `insufficient_scope`, both with `WWW-Authenticate`. When the identity
 * service cannot be reached (`discovery_failed`, `jwks_failed`), the token was
 * not judged: 503.
 */
export function accessTokenErrorResponse(error: AuthError): Response {
  if (error.code === "discovery_failed" || error.code === "jwks_failed") {
    return Response.json({ error: "temporarily_unavailable" }, { status: 503 });
  }
  const code = error.code === "insufficient_scope" ? "insufficient_scope" : "invalid_token";
  return Response.json(
    { error: code, error_description: error.description },
    { status: code === "insufficient_scope" ? 403 : 401, headers: { "www-authenticate": `Bearer error="${code}"` } },
  );
}
