import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  AuthError,
  codeChallenge,
  createPkcePair,
  createAuthorizationRequest,
  exchangeCode,
  fetchDiscovery,
  parseCallback,
  Jwks,
  refreshTokens,
  verifyIdToken,
} from "../src/index.js";
import { discovery, encode, example, identity, idClaims, ISSUER, jsonResponse, NOW, pending, sign } from "./fixtures.js";

describe("PKCE", () => {
  it("is base64url(SHA-256(verifier)) with no padding", async () => {
    const verifier = "dBjftJeZ4CVP-mJ92K1vfOe1UoOKZ9b3eE6sQpR5Ap0";
    const expected = createHash("sha256").update(verifier).digest("base64url");
    expect(await codeChallenge(verifier)).toBe(expected);
    expect(expected).toBe("Q1Y8VvIcnzIO4_0i8ClgCgZaC1nAPIrI8B0sC_mdlAE"); // also checked with openssl
  });

  it("makes verifiers of 43 URL-safe characters", async () => {
    const { verifier } = await createPkcePair();
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});

describe("fetchDiscovery", () => {
  it("reads the contract's example document", async () => {
    const fetchFn = vi.fn(async () => jsonResponse(discovery));
    await expect(fetchDiscovery(`${ISSUER}/`, fetchFn)).resolves.toEqual(discovery);
    expect(fetchFn).toHaveBeenCalledWith(`${ISSUER}/.well-known/openid-configuration/`, expect.anything());
  });

  it("rejects a document for another issuer", async () => {
    const fetchFn = async () => jsonResponse({ ...discovery, issuer: "https://evil.example" });
    await expect(fetchDiscovery(ISSUER, fetchFn)).rejects.toMatchObject({ code: "discovery_failed" });
  });

  it("rejects an empty endpoint", async () => {
    const fetchFn = async () => jsonResponse({ ...discovery, token_endpoint: "" });
    await expect(fetchDiscovery(ISSUER, fetchFn)).rejects.toThrow(/missing token_endpoint/);
  });

  it("rejects an endpoint on another host", async () => {
    const fetchFn = async () => jsonResponse({ ...discovery, token_endpoint: "https://evil.example/oauth/token/" });
    await expect(fetchDiscovery(ISSUER, fetchFn)).rejects.toThrow(/token_endpoint is not on/);
  });

  it("rejects an http issuer, except localhost", async () => {
    await expect(fetchDiscovery("http://identity.example.org", vi.fn())).rejects.toMatchObject({ code: "discovery_failed" });
    const local = JSON.parse(JSON.stringify(discovery).replaceAll(ISSUER, "http://localhost:4000"));
    await expect(fetchDiscovery("http://localhost:4000", async () => jsonResponse(local))).resolves.toEqual(local);
  });

  it("rejects a document without S256", async () => {
    const fetchFn = async () => jsonResponse({ ...discovery, code_challenge_methods_supported: ["plain"] });
    await expect(fetchDiscovery(ISSUER, fetchFn)).rejects.toMatchObject({ code: "discovery_failed" });
  });
});

describe("createAuthorizationRequest", () => {
  const options = { clientId: "crva-web", redirectUri: "https://crva.example/auth/callback/", scopes: ["openid", "read"] as const };

  it("asks for a code with PKCE S256, state and nonce", async () => {
    const { url, pending } = await createAuthorizationRequest(discovery, { ...options, scopes: [...options.scopes] });
    const params = new URL(url).searchParams;
    expect(url.startsWith(discovery.authorization_endpoint)).toBe(true);
    expect(Object.fromEntries(params)).toMatchObject({
      response_type: "code",
      client_id: "crva-web",
      redirect_uri: options.redirectUri,
      scope: "openid read",
      state: pending.state,
      nonce: pending.nonce,
      code_challenge: await codeChallenge(pending.codeVerifier),
      code_challenge_method: "S256",
    });
    expect(params.has("prompt")).toBe(false);
    expect(url).not.toContain(pending.codeVerifier);
  });

  it("adds prompt=none for a silent sign-in", async () => {
    const { url } = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid"], prompt: "none" });
    expect(new URL(url).searchParams.get("prompt")).toBe("none");
  });

  it("keeps the requested scopes for the code exchange", async () => {
    const { pending } = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid", "read"] });
    expect(pending.scopes).toEqual(["openid", "read"]);
  });

  it("rejects unknown and repeated scopes before redirecting", async () => {
    const unknown = ["openid", "admin"] as unknown as ["openid"];
    await expect(createAuthorizationRequest(discovery, { ...options, scopes: unknown })).rejects.toMatchObject({
      code: "invalid_scope",
    });
    await expect(createAuthorizationRequest(discovery, { ...options, scopes: ["read", "read"] })).rejects.toMatchObject({
      code: "invalid_scope",
    });
  });

  it("uses a new state and verifier every time", async () => {
    const a = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid"] });
    const b = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid"] });
    expect(a.pending.state).not.toBe(b.pending.state);
    expect(a.pending.codeVerifier).not.toBe(b.pending.codeVerifier);
  });
});

describe("parseCallback", () => {
  it("returns the code when state matches", () => {
    expect(parseCallback("https://crva.example/auth/callback/?code=abc&state=s1", pending)).toEqual({ code: "abc" });
  });

  it("rejects another sign-in's callback", () => {
    expect(() => parseCallback("https://crva.example/auth/callback/?code=abc&state=other", pending)).toThrow(
      expect.objectContaining({ code: "state_mismatch" }),
    );
  });

  it("reports login_required from a silent sign-in as needing interaction", () => {
    try {
      parseCallback("https://crva.example/auth/callback/?error=login_required&state=s1", pending);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AuthError);
      expect((error as AuthError).needsInteraction).toBe(true);
    }
  });
});

describe("token endpoint", () => {
  it("exchanges a code, verifies the id_token and returns the user", async () => {
    const fetchFn = identity({ ...example("token-response"), id_token: await sign(idClaims) });
    const tokens = await exchangeCode(discovery, { clientId: "crva-web", code: "abc", pending }, fetchFn, () => NOW);
    expect(tokens).toMatchObject({ scope: "openid read write", expiresAt: NOW + 900_000 });
    expect(tokens.user).toMatchObject({ sub: idClaims.sub, email: idClaims.email, org_ids: [] });
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(discovery.token_endpoint);
    expect(Object.fromEntries(new URLSearchParams(init.body as string))).toEqual({
      grant_type: "authorization_code",
      client_id: "crva-web",
      code: "abc",
      redirect_uri: pending.redirectUri,
      code_verifier: "v1",
    });
  });

  it("requires an id_token when openid was requested", async () => {
    const { id_token: _, ...noIdToken } = example("token-response");
    await expect(
      exchangeCode(discovery, { clientId: "crva-web", code: "abc", pending }, identity(noIdToken), () => NOW),
    ).rejects.toMatchObject({ code: "invalid_id_token" });
  });

  it("does not need an id_token without openid", async () => {
    const { id_token: _, ...noIdToken } = example("token-response");
    const apiOnly = { ...pending, scopes: ["read" as const] };
    const tokens = await exchangeCode(discovery, { clientId: "crva-web", code: "abc", pending: apiOnly }, identity(noIdToken));
    expect(tokens.user).toBeUndefined();
  });

  it("refreshes and returns the rotated refresh token", async () => {
    const response = { ...example("token-response"), refresh_token: "next-token" };
    const tokens = await refreshTokens(discovery, { clientId: "crva-web", refreshToken: "old" }, async () => jsonResponse(response));
    expect(tokens.refreshToken).toBe("next-token");
  });

  it("passes on the service's OAuth error", async () => {
    const fetchFn = async () => jsonResponse({ error: "invalid_grant", error_description: "refresh token reused" }, 400);
    await expect(refreshTokens(discovery, { clientId: "c", refreshToken: "old" }, fetchFn)).rejects.toMatchObject({
      code: "invalid_grant",
    });
  });

  it("rejects a response that breaks the contract", async () => {
    const fetchFn = async () => jsonResponse({ access_token: "x", token_type: "bearer", expires_in: 900 });
    await expect(exchangeCode(discovery, { clientId: "c", code: "abc", pending }, fetchFn)).rejects.toMatchObject({
      code: "invalid_response",
    });
  });
});

describe("verifyIdToken", () => {
  const verify = async (jwt: string, now = NOW) =>
    verifyIdToken(jwt, { discovery, clientId: "crva-web", nonce: pending.nonce, fetchFn: identity({}), now });
  const rejects = async (jwt: Promise<string>, message: RegExp, now = NOW) =>
    expect(verify(await jwt, now)).rejects.toThrow(message);

  it("accepts the contract's example claims", async () => {
    await expect(verify(await sign(idClaims))).resolves.toMatchObject({ sub: idClaims.sub, nonce: pending.nonce });
  });

  it("rejects another sign-in's nonce", () => rejects(sign({ ...idClaims, nonce: "other" }), /nonce/));
  it("rejects a token for another client", () => rejects(sign({ ...idClaims, aud: "other-app" }), /aud/));
  it("rejects another issuer", () => rejects(sign({ ...idClaims, iss: "https://evil.example" }), /iss/));
  it("rejects an access token", () => rejects(sign(idClaims, { typ: "at+jwt" }), /typ must be JWT/));
  it("rejects alg none and HS256", async () => {
    await rejects(sign(idClaims, { alg: "none" }), /RS256/);
    await rejects(sign(idClaims, { alg: "HS256" }), /RS256/);
  });
  it("rejects an expired token, with 60 s of skew", async () => {
    const jwt = await sign(idClaims);
    await expect(verify(jwt, idClaims.exp * 1000 + 59_000)).resolves.toBeDefined();
    await rejects(Promise.resolve(jwt), /expired/, idClaims.exp * 1000 + 61_000);
  });
  it("rejects a changed payload", async () => {
    const [header, , signature] = (await sign(idClaims)).split(".");
    await rejects(Promise.resolve(`${header}.${encode({ ...idClaims, sub: "someone-else" })}.${signature}`), /signature/);
  });

  it("fetches the JWKS again once for an unknown kid", async () => {
    const fetchFn = identity({});
    const keys = new Jwks(discovery, fetchFn);
    const options = { discovery, clientId: "crva-web", nonce: pending.nonce, jwks: keys, now: NOW };
    await verifyIdToken(await sign(idClaims), options);
    await verifyIdToken(await sign(idClaims), options);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    await expect(verifyIdToken(await sign(idClaims, { kid: "rotated" }), options)).rejects.toThrow(/kid rotated/);
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });
});
