import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import {
  AuthError,
  codeChallenge,
  createPkcePair,
  createAuthorizationRequest,
  exchangeCode,
  fetchDiscovery,
  parseCallback,
  refreshTokens,
  type Discovery,
} from "../src/index.js";

const example = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../auth/v1/examples/${name}.json`, import.meta.url), "utf8"));
const discovery: Discovery = example("discovery");
const ISSUER = discovery.issuer;

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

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

  it("uses a new state and verifier every time", async () => {
    const a = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid"] });
    const b = await createAuthorizationRequest(discovery, { ...options, scopes: ["openid"] });
    expect(a.pending.state).not.toBe(b.pending.state);
    expect(a.pending.codeVerifier).not.toBe(b.pending.codeVerifier);
  });
});

describe("parseCallback", () => {
  const pending = { state: "s1", nonce: "n1", codeVerifier: "v1", redirectUri: "https://app.example/cb/" };

  it("returns the code when state matches", () => {
    expect(parseCallback("https://app.example/cb/?code=abc&state=s1", pending)).toEqual({ code: "abc" });
  });

  it("rejects another sign-in's callback", () => {
    expect(() => parseCallback("https://app.example/cb/?code=abc&state=other", pending)).toThrow(
      expect.objectContaining({ code: "state_mismatch" }),
    );
  });

  it("reports login_required from a silent sign-in as needing interaction", () => {
    try {
      parseCallback("https://app.example/cb/?error=login_required&state=s1", pending);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AuthError);
      expect((error as AuthError).needsInteraction).toBe(true);
    }
  });
});

describe("token endpoint", () => {
  const pending = { state: "s1", nonce: "n1", codeVerifier: "v1", redirectUri: "https://app.example/cb/" };

  it("exchanges a code and reads the contract's example response", async () => {
    const fetchFn = vi.fn(async () => jsonResponse(example("token-response")));
    const tokens = await exchangeCode(discovery, { clientId: "crva-web", code: "abc", pending }, fetchFn, () => 1_000);
    expect(tokens).toMatchObject({ scope: "openid read write", expiresAt: 1_000 + 900_000 });
    expect(tokens.idToken).toBeDefined();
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
