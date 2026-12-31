import type { Discovery } from "./discovery.js";
import { AuthError } from "./errors.js";

/** Allowed clock skew when checking `exp` and `iat` (auth/v1, "Checking an access token"). */
export const CLOCK_SKEW_SECONDS = 60;

export interface JwtHeader {
  alg?: unknown;
  typ?: unknown;
  kid?: unknown;
}

export interface DecodedJwt {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: Uint8Array<ArrayBuffer>;
  signature: Uint8Array<ArrayBuffer>;
}

function base64urlDecode(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(base64);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function decodeJson(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(new TextDecoder().decode(base64urlDecode(value)));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
  return parsed as Record<string, unknown>;
}

/** Splits a compact JWS. Does not verify anything. */
export function decodeJwt(jwt: string, errorCode: string): DecodedJwt {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new AuthError(errorCode, "not a JWT");
  try {
    return {
      header: decodeJson(parts[0]!),
      payload: decodeJson(parts[1]!),
      signingInput: new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
      signature: base64urlDecode(parts[2]!),
    };
  } catch {
    throw new AuthError(errorCode, "the JWT cannot be decoded");
  }
}

interface Jwk extends JsonWebKey {
  kid?: string;
}

/**
 * The identity service's signing keys from `jwks_uri`. Keys rotate, so an
 * unknown `kid` fetches the JWKS once more before the token is rejected.
 * Keep one per app and reuse it.
 */
export class Jwks {
  private keys = new Map<string, Promise<CryptoKey>>();
  private loaded: Promise<void> | undefined;

  constructor(
    private readonly discovery: Discovery,
    private readonly fetchFn: typeof fetch = fetch,
  ) {}

  async key(kid: string, errorCode: string): Promise<CryptoKey> {
    const firstLoad = !this.loaded;
    await (this.loaded ??= this.load(errorCode));
    if (!this.keys.has(kid) && !firstLoad) {
      // A kid we have not seen: the keys may have rotated since the last fetch.
      this.loaded = this.load(errorCode);
      await this.loaded;
    }
    const key = this.keys.get(kid);
    if (!key) throw new AuthError(errorCode, `no signing key with kid ${kid}`);
    return key;
  }

  private async load(errorCode: string): Promise<void> {
    let body: { keys?: unknown };
    try {
      const response = await this.fetchFn(this.discovery.jwks_uri, { headers: { accept: "application/json" } });
      if (!response.ok) throw new Error(`answered ${response.status}`);
      body = (await response.json()) as { keys?: unknown };
    } catch (error) {
      this.loaded = undefined;
      throw new AuthError(errorCode, `could not read the JWKS: ${String(error)}`);
    }
    const keys = new Map<string, Promise<CryptoKey>>();
    for (const jwk of Array.isArray(body.keys) ? (body.keys as Jwk[]) : []) {
      const { kty, n, e } = jwk;
      if (kty !== "RSA" || !n || !e || typeof jwk.kid !== "string" || (jwk.use && jwk.use !== "sig")) continue;
      keys.set(
        jwk.kid,
        crypto.subtle.importKey("jwk", { kty, n, e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]),
      );
    }
    this.keys = keys;
  }
}

/** Checks the header (`alg` RS256, `typ`, `kid`) and the signature. Claims are the caller's job. */
export async function verifyJwtSignature(
  jwt: string,
  options: { typ: string; jwks: Jwks; errorCode: string },
): Promise<Record<string, unknown>> {
  const { header, payload, signingInput, signature } = decodeJwt(jwt, options.errorCode);
  if (header.alg !== "RS256") throw new AuthError(options.errorCode, `alg must be RS256, got ${String(header.alg)}`);
  if (header.typ !== options.typ) {
    throw new AuthError(options.errorCode, `typ must be ${options.typ}, got ${String(header.typ)}`);
  }
  if (typeof header.kid !== "string" || !header.kid) throw new AuthError(options.errorCode, "the JWT has no kid");
  const key = await options.jwks.key(header.kid, options.errorCode);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, signingInput);
  if (!valid) throw new AuthError(options.errorCode, "the signature does not verify");
  return payload;
}

/** `exp` in the future and `iat` not, with CLOCK_SKEW_SECONDS of slack. `now` is in milliseconds. */
export function checkTimes(payload: Record<string, unknown>, now: number, errorCode: string): void {
  const seconds = now / 1000;
  const { exp, iat } = payload;
  if (typeof exp !== "number" || exp <= seconds - CLOCK_SKEW_SECONDS) throw new AuthError(errorCode, "the token has expired");
  if (typeof iat !== "number" || iat > seconds + CLOCK_SKEW_SECONDS) throw new AuthError(errorCode, "iat is in the future");
}
