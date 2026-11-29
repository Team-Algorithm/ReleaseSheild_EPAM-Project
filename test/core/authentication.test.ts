import { describe, it, expect, vi } from "vitest";
import { authenticateAndResolveContext } from "../../packages/core/src/Database/authentication.js";

function createMockSupabaseClient(handlers: {
  organizations?: any;
  users?: any;
  repositories?: any;
}) {
  return {
    schema: vi.fn((schemaName: string) => ({
      from: vi.fn((tableName: string) => {
        if (tableName === "organizations") {
          return {
            select: vi.fn().mockReturnThis(),
            eq: vi.fn().mockReturnThis(),
            maybeSingle: vi.fn().mockResolvedValue(handlers.organizations?.select ?? { data: null, error: null }),
            insert: vi.fn(() => ({
              select: vi.fn().mockReturnThis(),
              single: vi.fn().mockResolvedValue(handlers.organizations?.insert ?? { data: { id: "new-org-id" }, error: null }),
            })),
          };
        }
        if (tableName === "users") {
          return {
            select: vi.fn().mockReturnThis(),
            eq: vi.fn().mockReturnThis(),
            maybeSingle: vi.fn().mockResolvedValue(handlers.users?.select ?? { data: null, error: null }),
            insert: vi.fn(() => ({
              select: vi.fn().mockReturnThis(),
              single: vi.fn().mockResolvedValue(handlers.users?.insert ?? { data: { id: "new-user-id" }, error: null }),
            })),
          };
        }
        if (tableName === "repositories") {
          return {
            select: vi.fn().mockReturnThis(),
            eq: vi.fn().mockReturnThis(),
            maybeSingle: vi.fn().mockResolvedValue(handlers.repositories?.select ?? { data: null, error: null }),
            insert: vi.fn(() => ({
              select: vi.fn().mockReturnThis(),
              single: vi.fn().mockResolvedValue(handlers.repositories?.insert ?? { data: { id: "new-repo-id" }, error: null }),
            })),
          };
        }
        return {};
      }),
    })),
  } as any;
}

describe("Database Authentication & Resolution (Option A)", () => {
  it("authenticates existing user under the same organization and reuses existing repo", async () => {
    const mockClient = createMockSupabaseClient({
      organizations: {
        select: { data: { id: "org-1", name: "SecurityOrg" }, error: null },
      },
      users: {
        select: { data: { id: "user-1", name: "alice", organization_id: "org-1", email: "alice@securityorg.local" }, error: null },
      },
      repositories: {
        select: { data: { id: "repo-1", name: "NodeGoat", organization_id: "org-1" }, error: null },
      },
    });

    const result = await authenticateAndResolveContext(mockClient, {
      organizationName: "SecurityOrg",
      userName: "alice",
      targetPath: "./NodeGoat",
    });

    expect(result.allowed).toBe(true);
    expect(result.organizationId).toBe("org-1");
    expect(result.userId).toBe("user-1");
    expect(result.repositoryId).toBe("repo-1");
  });

  it("registers user under new organization when user exists in a different organization", async () => {
    const mockClient = createMockSupabaseClient({
      organizations: {
        select: { data: { id: "org-2", name: "SecondOrg" }, error: null },
      },
      users: {
        // User exists but under org-1
        select: { data: { id: "user-old", name: "bob", organization_id: "org-1" }, error: null },
        insert: { data: { id: "user-new-org2" }, error: null },
      },
      repositories: {
        select: { data: { id: "repo-2", name: "NodeGoat", organization_id: "org-2" }, error: null },
      },
    });

    const result = await authenticateAndResolveContext(mockClient, {
      organizationName: "SecondOrg",
      userName: "bob",
      targetPath: "./NodeGoat",
    });

    expect(result.allowed).toBe(true);
    expect(result.organizationId).toBe("org-2");
    expect(result.userId).toBe("user-new-org2");
    expect(result.repositoryId).toBe("repo-2");
  });

  it("creates organization, registers brand new user, and creates repository when none exist", async () => {
    const mockClient = createMockSupabaseClient({
      organizations: {
        select: { data: null, error: null },
        insert: { data: { id: "auto-created-org" }, error: null },
      },
      users: {
        select: { data: null, error: null },
        insert: { data: { id: "auto-created-user" }, error: null },
      },
      repositories: {
        select: { data: null, error: null },
        insert: { data: { id: "auto-created-repo" }, error: null },
      },
    });

    const result = await authenticateAndResolveContext(mockClient, {
      organizationName: "BrandNewOrg",
      userName: "charlie",
      targetPath: "./NodeGoat",
    });

    expect(result.allowed).toBe(true);
    expect(result.organizationId).toBe("auto-created-org");
    expect(result.userId).toBe("auto-created-user");
    expect(result.repositoryId).toBe("auto-created-repo");
  });
});
