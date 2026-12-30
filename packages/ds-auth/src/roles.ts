import { AuthError } from "./errors.js";

/**
 * What a user may do, from CityCatalyst's API (auth/v1, "Roles and permissions").
 * Tokens carry no roles: these calls use the user's access token.
 * Types follow the v1 OpenAPI: GET /api/v1/user, /user/access-status, /user/permissions.
 */

/** The platform role. `admin` is an Open Earth Foundation administrator. */
export type PlatformRole = "admin" | "user";

/** A role in one organization, project, city or inventory. */
export type ContextRole = "ORG_ADMIN" | "PROJECT_ADMIN" | "COLLABORATOR" | "PUBLIC_READER" | "NO_ACCESS";

const PLATFORM_ROLES: readonly string[] = ["admin", "user"];
const CONTEXT_ROLES: readonly string[] = ["ORG_ADMIN", "PROJECT_ADMIN", "COLLABORATOR", "PUBLIC_READER", "NO_ACCESS"];

export interface CityCatalystUser {
  /** Equals `sub` in identity tokens. */
  userId: string;
  name: string | null;
  email: string | null;
  /** A role this SDK does not know reads as `user`, never as `admin`. */
  role: PlatformRole;
  preferredLanguage: string | null;
}

/** How the user takes part. Only the first that applies is true: owner, then project admin, then collaborator. */
export interface AccessStatus {
  isOrgOwner: boolean;
  isProjectAdmin: boolean;
  isCollaborator: boolean;
  organizationId: string | null;
  projectId: string | null;
}

/** Give one or more; CityCatalyst checks the most specific (inventory, city, project, organization). */
export interface AccessContext {
  organizationId?: string;
  projectId?: string;
  cityId?: string;
  inventoryId?: string;
}

export interface ContextAccess {
  hasAccess: boolean;
  /** A role this SDK does not know reads as `NO_ACCESS`, with `hasAccess` false. */
  role: ContextRole;
  organizationId: string | null;
}

export interface CityCatalystClientOptions {
  /** CityCatalyst's origin, for example https://citycatalyst.openearth.dev */
  baseUrl: string;
  /** The user's current access token, for example `() => auth.getAccessToken(store)`. */
  getAccessToken: () => Promise<string>;
  fetch?: typeof fetch;
}

export interface CityCatalystClient {
  getUser(): Promise<CityCatalystUser>;
  getAccessStatus(): Promise<AccessStatus>;
  checkAccess(context: AccessContext): Promise<ContextAccess>;
}

const str = (value: unknown): string | null => (typeof value === "string" ? value : null);

export function createCityCatalystClient(options: CityCatalystClientOptions): CityCatalystClient {
  const fetchFn = options.fetch ?? fetch;
  const base = options.baseUrl.replace(/\/+$/, "");

  async function get(path: string): Promise<Record<string, unknown>> {
    // Trailing slash: CityCatalyst redirects paths without one.
    const response = await fetchFn(`${base}/api/v1/${path}`, {
      headers: { authorization: `Bearer ${await options.getAccessToken()}`, accept: "application/json" },
    });
    if (response.status === 401) throw new AuthError("login_required", "CityCatalyst did not accept the access token");
    if (!response.ok) throw new AuthError("citycatalyst_failed", `CityCatalyst answered ${response.status}`);
    const body = (await response.json().catch(() => ({}))) as { data?: unknown };
    if (!body.data || typeof body.data !== "object") {
      throw new AuthError("citycatalyst_failed", "the answer has no data");
    }
    return body.data as Record<string, unknown>;
  }

  return {
    async getUser() {
      const data = await get("user/");
      if (typeof data.userId !== "string") throw new AuthError("citycatalyst_failed", "the user has no userId");
      return {
        userId: data.userId,
        name: str(data.name),
        email: str(data.email),
        role: PLATFORM_ROLES.includes(data.role as string) ? (data.role as PlatformRole) : "user",
        preferredLanguage: str(data.preferredLanguage),
      };
    },

    async getAccessStatus() {
      const data = await get("user/access-status/");
      return {
        isOrgOwner: data.isOrgOwner === true,
        isProjectAdmin: data.isProjectAdmin === true,
        isCollaborator: data.isCollaborator === true,
        organizationId: str(data.organizationId),
        projectId: str(data.projectId),
      };
    },

    async checkAccess(context) {
      const params = new URLSearchParams();
      for (const key of ["organizationId", "projectId", "cityId", "inventoryId"] as const) {
        if (context[key]) params.set(key, context[key]);
      }
      if (![...params.keys()].length) {
        throw new AuthError("invalid_request", "give an organizationId, projectId, cityId or inventoryId");
      }
      const data = await get(`user/permissions/?${params}`);
      const known = CONTEXT_ROLES.includes(data.userRole as string);
      const role = known ? (data.userRole as ContextRole) : "NO_ACCESS";
      return {
        hasAccess: known && role !== "NO_ACCESS" && data.hasAccess === true,
        role,
        organizationId: str(data.organizationId),
      };
    },
  };
}
