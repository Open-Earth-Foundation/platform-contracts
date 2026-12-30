import { describe, expect, it, vi } from "vitest";
import { AuthError, createAuthClient, memoryStore, type AuthSession, type AuthStore } from "../src/index.js";
import { discovery, example, idClaims, ISSUER, jsonResponse, jwks, NOW, sign } from "./fixtures.js";

const REDIRECT = "https://crva.example/auth/callback/";

/**
 * A stand-in identity service: discovery, JWKS, and a token endpoint that
 * rotates refresh tokens and refuses a spent one, as the contract says.
 */
function fakeIdentity() {
  const live = new Set<string>();
  let issued = 0;
  const state = {
    nonce: "",
    refreshes: 0,
    discoveries: 0,
    revoked: [] as Record<string, string>[],
    revocationDown: false,
  };
  const fetchFn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const target = String(url);
    if (target === `${ISSUER}/.well-known/openid-configuration/`) {
      state.discoveries++;
      return jsonResponse(discovery);
    }
    if (target === discovery.jwks_uri) return jsonResponse(jwks);
    const body = new URLSearchParams(init?.body as string);
    if (target === discovery.revocation_endpoint) {
      if (state.revocationDown) throw new Error("ECONNREFUSED");
      state.revoked.push(Object.fromEntries(body));
      live.delete(body.get("token")!);
      return new Response(null, { status: 200 });
    }
    if (target !== discovery.token_endpoint) return jsonResponse({}, 404);

    const next = () => {
      const token = `rt-${++issued}`;
      live.add(token);
      return token;
    };
    const base = { ...example("token-response"), access_token: `at-${issued + 1}` };
    if (body.get("grant_type") === "authorization_code") {
      return jsonResponse({ ...base, refresh_token: next(), id_token: await sign({ ...idClaims, nonce: state.nonce }) });
    }
    state.refreshes++;
    await new Promise((resolve) => setTimeout(resolve, 5)); // let parallel callers pile up
    const used = body.get("refresh_token")!;
    if (!live.delete(used)) return jsonResponse({ error: "invalid_grant", error_description: "refresh token reused" }, 400);
    const { id_token: _, ...noIdToken } = base;
    return jsonResponse({ ...noIdToken, refresh_token: next() });
  });
  return { fetchFn, state, live };
}

function setup() {
  const identity = fakeIdentity();
  let time = NOW;
  const client = createAuthClient({
    issuer: ISSUER,
    clientId: "crva-web",
    redirectUri: REDIRECT,
    postLogoutRedirectUri: "https://crva.example/signed-out/",
    fetch: identity.fetchFn,
    now: () => time,
  });
  const advance = (ms: number) => (time += ms);

  /** Runs a full sign-in into `store`. */
  async function signedIn(store = memoryStore()) {
    const url = new URL(await client.signIn(store));
    identity.state.nonce = url.searchParams.get("nonce")!;
    await client.handleCallback(store, `${REDIRECT}?code=abc&state=${url.searchParams.get("state")}`);
    return store;
  }
  return { client, identity, advance, signedIn };
}

const sessionOf = async (store: AuthStore) => JSON.parse((await store.get("session"))!) as AuthSession;

describe("createAuthClient: signing in", () => {
  it("redirects to identity and keeps the pending sign-in in the store", async () => {
    const { client } = setup();
    const store = memoryStore();
    const url = new URL(await client.signIn(store));
    expect(url.origin + url.pathname).toBe(discovery.authorization_endpoint);
    expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(url.searchParams.get("scope")).toBe("openid read write");
    expect(JSON.parse(store.values.get("pending")!)).toMatchObject({ state: url.searchParams.get("state") });
  });

  it("asks for prompt=none on a silent sign-in", async () => {
    const { client } = setup();
    const url = new URL(await client.signInSilently(memoryStore()));
    expect(url.searchParams.get("prompt")).toBe("none");
  });

  it("starts the session with the verified user and drops the pending sign-in", async () => {
    const { signedIn } = setup();
    const store = await signedIn();
    expect(store.values.has("pending")).toBe(false);
    const session = await sessionOf(store);
    expect(session.user).toMatchObject({ sub: idClaims.sub, email: idClaims.email });
    expect(session.tokens).toMatchObject({ accessToken: "at-1", refreshToken: "rt-1" });
  });

  it("refuses a callback with no sign-in waiting, so a callback works once", async () => {
    const { client, identity } = setup();
    const store = memoryStore();
    const url = new URL(await client.signIn(store));
    identity.state.nonce = url.searchParams.get("nonce")!;
    const callback = `${REDIRECT}?code=abc&state=${url.searchParams.get("state")}`;
    await client.handleCallback(store, callback);
    await expect(client.handleCallback(store, callback)).rejects.toMatchObject({ code: "state_mismatch" });
  });

  it("fetches discovery once per client", async () => {
    const { client, identity, signedIn } = setup();
    await signedIn();
    await client.signIn(memoryStore());
    expect(identity.state.discoveries).toBe(1);
  });
});

describe("createAuthClient: access tokens", () => {
  it("returns the current token without calling identity", async () => {
    const { client, identity, signedIn } = setup();
    const store = await signedIn();
    const calls = identity.fetchFn.mock.calls.length;
    expect(await client.getAccessToken(store)).toBe("at-1");
    expect(identity.fetchFn.mock.calls.length).toBe(calls);
  });

  it("refreshes a minute before expiry and stores the rotated refresh token", async () => {
    const { client, identity, advance, signedIn } = setup();
    const store = await signedIn();
    advance(14 * 60_000 + 1);
    expect(await client.getAccessToken(store)).toBe("at-2");
    expect((await sessionOf(store)).tokens.refreshToken).toBe("rt-2");
    expect((await sessionOf(store)).user?.sub).toBe(idClaims.sub); // the user stays from sign-in
    expect(identity.live.has("rt-1")).toBe(false);
  });

  it("runs one refresh for many parallel requests", async () => {
    const { client, identity, advance, signedIn } = setup();
    const store = await signedIn();
    advance(15 * 60_000);
    const tokens = await Promise.all(Array.from({ length: 5 }, () => client.getAccessToken(store)));
    expect(new Set(tokens)).toEqual(new Set(["at-2"]));
    expect(identity.state.refreshes).toBe(1);
  });

  it("shares a refresh between requests that each carry a copy of the old session", async () => {
    // Cookie sessions: two requests arrive with the same cookie before either has written the new one.
    const { client, identity, advance, signedIn } = setup();
    const first = await signedIn();
    const second = memoryStore();
    second.values.set("session", first.values.get("session")!);
    advance(15 * 60_000);
    const [a, b] = await Promise.all([client.getAccessToken(first), client.getAccessToken(second)]);
    expect(a).toBe(b);
    expect(identity.state.refreshes).toBe(1);
    expect((await sessionOf(second)).tokens.refreshToken).toBe("rt-2");
  });

  it("ends the session when the refresh token is refused", async () => {
    const { client, identity, advance, signedIn } = setup();
    const store = await signedIn();
    identity.live.clear(); // revoked, expired after 30 days, or spent elsewhere
    advance(15 * 60_000);
    const error = await client.getAccessToken(store).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AuthError);
    expect(error).toMatchObject({ code: "login_required", needsInteraction: true });
    expect(store.values.has("session")).toBe(false);
  });

  it("asks for a sign-in when nobody is signed in", async () => {
    const { client } = setup();
    await expect(client.getAccessToken(memoryStore())).rejects.toMatchObject({ code: "login_required" });
  });

  it("clears the app session", async () => {
    const { client, signedIn } = setup();
    const store = await signedIn();
    await client.clearSession(store);
    expect(await client.getSession(store)).toBeUndefined();
  });
});

describe("createAuthClient: signing out", () => {
  it("revokes the refresh token, clears the session and ends the identity session", async () => {
    const { client, identity, signedIn } = setup();
    const store = await signedIn();
    const { url, revoked } = await client.signOut(store);
    expect(revoked).toBe(true);
    expect(identity.state.revoked).toEqual([{ token: "rt-1", token_type_hint: "refresh_token", client_id: "crva-web" }]);
    expect(identity.live.has("rt-1")).toBe(false);
    expect(await client.getSession(store)).toBeUndefined();
    const end = new URL(url);
    expect(end.origin + end.pathname).toBe(discovery.end_session_endpoint);
    expect(Object.fromEntries(end.searchParams)).toEqual({
      client_id: "crva-web",
      post_logout_redirect_uri: "https://crva.example/signed-out/",
    });
  });

  it("signs the app out even when revocation fails", async () => {
    const { client, identity, signedIn } = setup();
    const store = await signedIn();
    identity.state.revocationDown = true;
    const { url, revoked } = await client.signOut(store);
    expect(revoked).toBe(false);
    expect(url).toContain(discovery.end_session_endpoint);
    expect(store.values.has("session")).toBe(false);
  });

  it("still ends the identity session when the app has no session", async () => {
    const { client, identity } = setup();
    const { url } = await client.signOut(memoryStore());
    expect(url).toContain(discovery.end_session_endpoint);
    expect(identity.state.revoked).toEqual([]);
  });

  it("needs a post-logout redirect URI", async () => {
    const client = createAuthClient({ issuer: ISSUER, clientId: "crva-web", redirectUri: REDIRECT, fetch: vi.fn() });
    await expect(client.signOut(memoryStore())).rejects.toMatchObject({ code: "invalid_request" });
  });
});
