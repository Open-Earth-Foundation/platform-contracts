import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { AuthError, createCityCatalystClient } from "../src/index.js";

// The 200 examples from CityCatalyst's OpenAPI (CityCatalyst #3582). Read them
// from openapi/v1/citycatalyst-api.json once the snapshot is regenerated.
const examples = JSON.parse(readFileSync(new URL("./citycatalyst-examples.json", import.meta.url), "utf8"));

const BASE = "https://citycatalyst.example";

function setup(answer: (path: string) => Response) {
  const fetchFn = vi.fn(async (url: string | URL | Request) => answer(new URL(String(url)).pathname + new URL(String(url)).search));
  const getAccessToken = vi.fn(async () => "at-1");
  const client = createCityCatalystClient({ baseUrl: `${BASE}/`, getAccessToken, fetch: fetchFn });
  return { client, fetchFn, getAccessToken };
}
const json = (body: unknown, status = 200) => Response.json(body, { status });

describe("createCityCatalystClient", () => {
  it("reads the platform role with the user's access token", async () => {
    const { client, fetchFn } = setup(() => json(examples["/api/v1/user"].user));
    await expect(client.getUser()).resolves.toEqual({
      userId: "11111111-1111-4111-8111-111111111111",
      name: "Example User",
      email: "user@example.org",
      role: "user",
      preferredLanguage: "en",
    });
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`${BASE}/api/v1/user/`);
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer at-1");
  });

  it("never reads an unknown platform role as admin", async () => {
    const { client } = setup(() => json({ data: { ...examples["/api/v1/user"].user.data, role: "superadmin" } }));
    expect((await client.getUser()).role).toBe("user");
  });

  it("reads the access status", async () => {
    const { client, fetchFn } = setup(() => json(examples["/api/v1/user/access-status"].projectAdmin));
    await expect(client.getAccessStatus()).resolves.toEqual(examples["/api/v1/user/access-status"].projectAdmin.data);
    expect(fetchFn.mock.calls[0]![0]).toBe(`${BASE}/api/v1/user/access-status/`);
    const none = setup(() => json(examples["/api/v1/user/access-status"].noRole));
    await expect(none.client.getAccessStatus()).resolves.toMatchObject({ isCollaborator: false, organizationId: null });
  });

  it("checks access for one context", async () => {
    const cityId = examples["/api/v1/user/permissions"].collaborator.data.context.cityId;
    const { client, fetchFn } = setup(() => json(examples["/api/v1/user/permissions"].collaborator));
    await expect(client.checkAccess({ cityId })).resolves.toEqual({
      hasAccess: true,
      role: "COLLABORATOR",
      organizationId: "2b1c7a4e-3f6d-4a8b-9c0d-1e2f3a4b5c6d",
    });
    expect(fetchFn.mock.calls[0]![0]).toBe(`${BASE}/api/v1/user/permissions/?cityId=${cityId}`);
  });

  it("reports no access, and reads an unknown role as no access", async () => {
    const denied = setup(() => json(examples["/api/v1/user/permissions"].noAccess));
    await expect(denied.client.checkAccess({ projectId: "p" })).resolves.toMatchObject({ hasAccess: false, role: "NO_ACCESS" });
    const odd = setup(() => json({ data: { hasAccess: true, userRole: "SUPER_ADMIN", organizationId: null } }));
    await expect(odd.client.checkAccess({ projectId: "p" })).resolves.toMatchObject({ hasAccess: false, role: "NO_ACCESS" });
  });

  it("needs a context before calling", async () => {
    const { client, fetchFn } = setup(() => json({}));
    await expect(client.checkAccess({})).rejects.toMatchObject({ code: "invalid_request" });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("asks for a sign-in when CityCatalyst refuses the token", async () => {
    const { client } = setup(() => json({ error: { message: "Unauthorized" } }, 401));
    const error = await client.getUser().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AuthError);
    expect(error).toMatchObject({ code: "login_required", needsInteraction: true });
  });

  it("reports other failures", async () => {
    const { client } = setup(() => json({}, 500));
    await expect(client.getAccessStatus()).rejects.toMatchObject({ code: "citycatalyst_failed" });
  });
});
