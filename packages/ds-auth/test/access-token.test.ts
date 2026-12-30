import { describe, expect, it, vi } from "vitest";
import {
  accessTokenErrorResponse,
  AuthError,
  bearerToken,
  createAccessTokenVerifier,
  requireScope,
} from "../src/index.js";
import { discovery, encode, example, ISSUER, jsonResponse, jwks, sign } from "./fixtures.js";

const AUDIENCE = example("access-token").aud as string;
const claims = example("access-token");
const NOW = claims.iat * 1000;

/** An access token as identity issues it: RS256, typ at+jwt, the contract's example claims. */
const accessToken = (overrides: Record<string, unknown> = {}, header: Record<string, unknown> = {}) =>
  sign({ ...claims, ...overrides }, { typ: "at+jwt", ...header });

function setup(now = NOW) {
  const fetchFn = vi.fn(async (url: string | URL | Request) => {
    const target = String(url);
    if (target === `${ISSUER}/.well-known/openid-configuration/`) return jsonResponse(discovery);
    if (target === discovery.jwks_uri) return jsonResponse(jwks);
    return jsonResponse({}, 404);
  });
  const verifier = createAccessTokenVerifier({ issuer: ISSUER, audience: AUDIENCE, fetch: fetchFn, now: () => now });
  return { verifier, fetchFn };
}

const rejects = async (token: Promise<string>, message: RegExp, now = NOW) => {
  const error = await setup(now)
    .verifier.verify(await token)
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(AuthError);
  expect(error).toMatchObject({ code: "invalid_token" });
  expect((error as AuthError).message).toMatch(message);
};

describe("createAccessTokenVerifier", () => {
  it("accepts the contract's example access token", async () => {
    await expect(setup().verifier.verify(await accessToken())).resolves.toMatchObject({
      sub: claims.sub,
      client_id: "crva-web",
      scope: "openid read write",
    });
  });

  it("accepts an aud array that includes the audience", async () => {
    await expect(setup().verifier.verify(await accessToken({ aud: ["other", AUDIENCE] }))).resolves.toBeDefined();
  });

  it("rejects an id_token used as an access token", () => rejects(sign(example("id-token")), /typ must be at\+jwt/));
  it("rejects HS256", () => rejects(accessToken({}, { alg: "HS256" }), /RS256/));
  it("rejects alg none", async () => {
    const unsigned = `${encode({ alg: "none", typ: "at+jwt" })}.${encode(claims)}.`;
    await rejects(Promise.resolve(unsigned), /RS256/);
  });
  it("rejects another issuer, even a trailing slash", async () => {
    await rejects(accessToken({ iss: "https://evil.example" }), /iss/);
    await rejects(accessToken({ iss: `${ISSUER}/` }), /iss/);
  });
  it("rejects another audience", () => rejects(accessToken({ aud: "https://other-env.example" }), /aud/));
  it("rejects a token without a sub or scope", async () => {
    await rejects(accessToken({ sub: undefined }), /sub/);
    await rejects(accessToken({ scope: undefined }), /scope/);
  });
  it("allows 60 s of skew on exp and iat, and no more", async () => {
    await expect(setup(claims.exp * 1000 + 59_000).verifier.verify(await accessToken())).resolves.toBeDefined();
    await rejects(accessToken(), /expired/, claims.exp * 1000 + 61_000);
    await expect(setup(NOW - 59_000).verifier.verify(await accessToken())).resolves.toBeDefined();
    await rejects(accessToken(), /iat/, NOW - 61_000);
  });
  it("rejects a changed payload", async () => {
    const [header, , signature] = (await accessToken()).split(".");
    await rejects(Promise.resolve(`${header}.${encode({ ...claims, scope: "openid read write" , sub: "admin" })}.${signature}`), /signature/);
  });
  it("rejects a token that is not a JWT", () => rejects(Promise.resolve("opaque-token"), /not a JWT/));

  it("fetches discovery and the JWKS once, and the JWKS again for an unknown kid", async () => {
    const { verifier, fetchFn } = setup();
    await verifier.verify(await accessToken());
    await verifier.verify(await accessToken());
    expect(fetchFn).toHaveBeenCalledTimes(2); // discovery + JWKS
    await expect(verifier.verify(await accessToken({}, { kid: "rotated" }))).rejects.toThrow(/kid rotated/);
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });
});

describe("verifyRequest and requireScope", () => {
  const request = async (method: string, scope: string) =>
    new Request("https://api.example/v1/things", {
      method,
      headers: { authorization: `Bearer ${await accessToken({ scope })}` },
    });

  it("lets read tokens GET and HEAD, and refuses them other methods", async () => {
    const { verifier } = setup();
    await expect(verifier.verifyRequest(await request("GET", "read"))).resolves.toMatchObject({ sub: claims.sub });
    await expect(verifier.verifyRequest(await request("HEAD", "read"))).resolves.toBeDefined();
    await expect(verifier.verifyRequest(await request("POST", "read"))).rejects.toMatchObject({ code: "insufficient_scope" });
    await expect(verifier.verifyRequest(await request("DELETE", "openid read"))).rejects.toMatchObject({
      code: "insufficient_scope",
    });
  });

  it("needs write for every other method", async () => {
    const { verifier } = setup();
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      await expect(verifier.verifyRequest(await request(method, "write"))).resolves.toBeDefined();
    }
    expect(() => requireScope({ scope: "write" }, "get")).toThrow(/read/);
  });

  it("reads only Bearer tokens", () => {
    expect(bearerToken(new Request("https://a.example", { headers: { authorization: "bearer abc" } }))).toBe("abc");
    expect(() => bearerToken(new Request("https://a.example", { headers: { authorization: "Basic abc" } }))).toThrow(
      expect.objectContaining({ code: "invalid_token" }),
    );
    expect(() => bearerToken(new Request("https://a.example"))).toThrow(/no bearer token/);
  });
});

describe("accessTokenErrorResponse", () => {
  it("answers 401 for a bad token and 403 for a missing scope", async () => {
    const unauthorized = accessTokenErrorResponse(new AuthError("invalid_token", "the token has expired"));
    expect(unauthorized.status).toBe(401);
    expect(unauthorized.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
    expect(await unauthorized.json()).toEqual({ error: "invalid_token", error_description: "the token has expired" });
    expect(accessTokenErrorResponse(new AuthError("insufficient_scope")).status).toBe(403);
  });

  it("answers 503 when identity cannot be reached, so a good token is not called bad", async () => {
    const down = vi.fn(async () => {
      throw new Error("ECONNREFUSED");
    });
    const verifier = createAccessTokenVerifier({ issuer: ISSUER, audience: AUDIENCE, fetch: down, now: () => NOW });
    const error = (await verifier.verify(await accessToken()).catch((caught: unknown) => caught)) as AuthError;
    expect(error.code).toBe("discovery_failed");
    expect(accessTokenErrorResponse(error).status).toBe(503);
  });
});
