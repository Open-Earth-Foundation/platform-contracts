import type { Discovery } from "./discovery.js";
import { AuthError } from "./errors.js";
import { checkTimes, Jwks, verifyJwtSignature } from "./jwt.js";

/** The id_token claims the SDK checks or passes on (auth/v1/id-token.schema.json). */
export interface IdTokenClaims {
  /** The user id. Equals `User.userId` in CityCatalyst. */
  sub: string;
  iss: string;
  aud: string;
  exp: number;
  iat: number;
  amr: string[];
  /** Always empty in v1. Never use it to decide access. */
  org_ids: string[];
  email?: string;
  name?: string;
  nonce?: string;
  [claim: string]: unknown;
}

const ERROR = "invalid_id_token";

/**
 * Verifies an id_token as the relying party: RS256 with the JWKS key for
 * `kid`, `typ` JWT, `iss` = the issuer, `aud` = the client id, `exp`/`iat`
 * with 60 s of skew, and `nonce` = the one sent with the sign-in.
 */
export async function verifyIdToken(
  idToken: string,
  options: { discovery: Discovery; clientId: string; nonce: string; jwks?: Jwks; fetchFn?: typeof fetch; now?: number },
): Promise<IdTokenClaims> {
  const jwks = options.jwks ?? new Jwks(options.discovery, options.fetchFn);
  const claims = await verifyJwtSignature(idToken, { typ: "JWT", jwks, errorCode: ERROR });
  if (claims.iss !== options.discovery.issuer) throw new AuthError(ERROR, `iss is ${String(claims.iss)}`);
  if (claims.aud !== options.clientId) throw new AuthError(ERROR, `aud is ${String(claims.aud)}, expected ${options.clientId}`);
  checkTimes(claims, options.now ?? Date.now(), ERROR);
  if (claims.nonce !== options.nonce) throw new AuthError(ERROR, "nonce does not match this sign-in");
  if (typeof claims.sub !== "string" || !claims.sub) throw new AuthError(ERROR, "the id_token has no sub");
  return claims as IdTokenClaims;
}
