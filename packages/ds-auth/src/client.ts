import { createAuthorizationRequest, parseCallback, type PendingSignIn, type Scope } from "./authorize.js";
import { fetchDiscovery, type Discovery } from "./discovery.js";
import { AuthError } from "./errors.js";
import type { IdTokenClaims } from "./id-token.js";
import { Jwks } from "./jwt.js";
import { createEndSessionUrl, revokeRefreshToken } from "./sign-out.js";
import { exchangeCode, refreshTokens, type TokenSet } from "./tokens.js";

/**
 * Where the client keeps one user's sign-in state: the app's server session,
 * or cookies (the pending sign-in in a short-lived httpOnly cookie). Values are
 * strings so a cookie-backed store needs no extra encoding. It may be async.
 */
export interface AuthStore {
  get(key: StoreKey): string | undefined | Promise<string | undefined>;
  set(key: StoreKey, value: string): void | Promise<void>;
  delete(key: StoreKey): void | Promise<void>;
}

/** `pending` lives from signIn to the callback. `session` holds the tokens and the user. */
export type StoreKey = "pending" | "session";

/** What the store keeps under `session`. */
export interface AuthSession {
  tokens: TokenSet;
  /** The verified id_token claims from sign-in. Refreshes do not change it. */
  user: IdTokenClaims | undefined;
}

export interface AuthClientOptions {
  issuer: string;
  clientId: string;
  /** Registered exactly, including the trailing slash. */
  redirectUri: string;
  /** Where identity sends the user after sign-out. Registered exactly for the client. */
  postLogoutRedirectUri?: string;
  /** Default `["openid", "read", "write"]`. */
  scopes?: Scope[];
  /** Refresh this long before the access token expires. Default 60 s. */
  refreshMarginMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface AuthClient {
  /** The identity URL to redirect to. Keeps the pending sign-in in `store`. */
  signIn(store: AuthStore): Promise<string>;
  /** Like signIn with `prompt=none`. The callback fails with `needsInteraction` when there is no identity session. */
  signInSilently(store: AuthStore): Promise<string>;
  /** On the redirect URI: checks the callback, exchanges the code and starts the session. */
  handleCallback(store: AuthStore, callbackUrl: string | URL): Promise<AuthSession>;
  /** A current access token, refreshed when needed. Throws `login_required` when there is no session. */
  getAccessToken(store: AuthStore): Promise<string>;
  /** The signed-in session, or undefined. Does not refresh. */
  getSession(store: AuthStore): Promise<AuthSession | undefined>;
  /** Forgets the app session only. The identity session stays, so a silent sign-in would succeed again. */
  clearSession(store: AuthStore): Promise<void>;
  /**
   * Signs out everywhere: clears the app session, revokes the refresh token,
   * and returns the identity URL to redirect to, which ends the identity
   * session for every app. `revoked` is false when revocation failed; the app
   * is signed out anyway.
   */
  signOut(store: AuthStore): Promise<{ url: string; revoked: boolean }>;
}

const DEFAULT_SCOPES: Scope[] = ["openid", "read", "write"];
const REUSE_WINDOW_MS = 30_000;

function readJson<T>(value: string | undefined): T | undefined {
  if (!value) return undefined;
  try {
    return JSON.parse(value) as T;
  } catch {
    return undefined;
  }
}

/**
 * The one object apps use. Create it once per server process: it caches
 * discovery and the signing keys, and makes sure a refresh token is used by
 * one refresh at a time. Every method takes the store for the current user.
 */
export function createAuthClient(options: AuthClientOptions): AuthClient {
  const fetchFn = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  const scopes = options.scopes ?? DEFAULT_SCOPES;
  const margin = options.refreshMarginMs ?? 60_000;

  let discovery: Promise<Discovery> | undefined;
  let jwks: Jwks | undefined;
  const getDiscovery = () => {
    discovery ??= fetchDiscovery(options.issuer, fetchFn).catch((error: unknown) => {
      discovery = undefined; // try again on the next call
      throw error;
    });
    return discovery;
  };
  const getJwks = async () => (jwks ??= new Jwks(await getDiscovery(), fetchFn));

  /** In-flight refreshes, by the refresh token they use. */
  const refreshing = new Map<string, Promise<TokenSet>>();

  async function start(store: AuthStore, prompt?: "none"): Promise<string> {
    const { url, pending } = await createAuthorizationRequest(await getDiscovery(), {
      clientId: options.clientId,
      redirectUri: options.redirectUri,
      scopes,
      ...(prompt ? { prompt } : {}),
    });
    await store.set("pending", JSON.stringify(pending));
    return url;
  }

  async function getSession(store: AuthStore): Promise<AuthSession | undefined> {
    return readJson<AuthSession>(await store.get("session"));
  }

  async function refresh(store: AuthStore, session: AuthSession): Promise<TokenSet> {
    const used = session.tokens.refreshToken;
    let pending = refreshing.get(used);
    if (!pending) {
      pending = (async () =>
        refreshTokens(await getDiscovery(), { clientId: options.clientId, refreshToken: used }, fetchFn, now))();
      refreshing.set(used, pending);
      // Keep the result a little while: a request that read the old session just
      // before the store was updated still gets the new tokens instead of
      // sending the spent refresh token.
      pending.then(
        () => {
          const timer = setTimeout(() => refreshing.delete(used), REUSE_WINDOW_MS);
          (timer as { unref?: () => void }).unref?.();
        },
        () => refreshing.delete(used),
      );
    }
    try {
      const tokens = await pending;
      await store.set("session", JSON.stringify({ ...session, tokens } satisfies AuthSession));
      return tokens;
    } catch (error) {
      if (error instanceof AuthError && error.code === "invalid_grant") {
        await store.delete("session");
        throw new AuthError("login_required", "the session has ended, sign in again");
      }
      throw error;
    }
  }

  return {
    signIn: (store) => start(store),
    signInSilently: (store) => start(store, "none"),

    async handleCallback(store, callbackUrl) {
      const pending = readJson<PendingSignIn>(await store.get("pending"));
      await store.delete("pending"); // one use, whatever happens next
      if (!pending) throw new AuthError("state_mismatch", "no sign-in is waiting for this callback");
      const { code } = parseCallback(callbackUrl, pending);
      const { idToken: _idToken, user, ...tokens } = await exchangeCode(
        await getDiscovery(),
        { clientId: options.clientId, code, pending, jwks: await getJwks() },
        fetchFn,
        now,
      );
      const session: AuthSession = { tokens, user };
      await store.set("session", JSON.stringify(session));
      return session;
    },

    async getAccessToken(store) {
      const session = await getSession(store);
      if (!session) throw new AuthError("login_required", "nobody is signed in");
      if (session.tokens.expiresAt - margin > now()) return session.tokens.accessToken;
      return (await refresh(store, session)).accessToken;
    },

    getSession,

    async clearSession(store) {
      await store.delete("session");
      await store.delete("pending");
    },

    async signOut(store) {
      if (!options.postLogoutRedirectUri) {
        throw new AuthError("invalid_request", "set postLogoutRedirectUri to sign out of identity");
      }
      const discovered = await getDiscovery();
      const session = await getSession(store);
      // The app is signed out first, whatever happens with revocation.
      await store.delete("session");
      await store.delete("pending");
      const revoked = session
        ? await revokeRefreshToken(
            discovered,
            { clientId: options.clientId, refreshToken: session.tokens.refreshToken },
            fetchFn,
          )
        : true;
      const url = createEndSessionUrl(discovered, {
        clientId: options.clientId,
        postLogoutRedirectUri: options.postLogoutRedirectUri,
      });
      return { url, revoked };
    },
  };
}

/** A store in memory, for tests and scripts. */
export function memoryStore(): AuthStore & { values: Map<StoreKey, string> } {
  const values = new Map<StoreKey, string>();
  return {
    values,
    get: (key) => values.get(key),
    set: (key, value) => void values.set(key, value),
    delete: (key) => void values.delete(key),
  };
}
