import path from "node:path";
import { execFileSync } from "node:child_process";
import type { SupabaseClient } from "@supabase/supabase-js";

export interface UserContextInput {
  organizationName: string;
  userName: string;
  targetPath: string;
}

export interface ResolvedUserContext {
  organizationId: string;
  userId: string;
  repositoryId: string;
  allowed: boolean;
  message?: string;
}

function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function resolveRepoUrl(targetPath: string, orgName: string, repoName: string): string {
  try {
    const remoteUrl = execFileSync("git", ["config", "--get", "remote.origin.url"], {
      cwd: targetPath,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (remoteUrl) {
      return remoteUrl;
    }
  } catch {
    // Fall back to constructed URL if not a git repository with remote
  }
  return `https://github.com/${slugify(orgName)}/${repoName}`;
}

/**
 * Handles organization, user, and repository verification and registration:
 * 1. Resolves or creates the organization.
 * 2. Checks if the user exists:
 *    - If user exists in this organization -> allow scan persistence.
 *    - If user exists in a different organization -> register user under this organization.
 *    - If user does not exist -> register new user under this organization.
 * 3. Checks if the repository exists under this organization:
 *    - If repo does not exist -> create repo under this organization (created_by: userId).
 *    - If repo exists -> reuse existing repo.
 */
export async function authenticateAndResolveContext(
  client: SupabaseClient,
  input: UserContextInput
): Promise<ResolvedUserContext> {
  const orgNameClean = input.organizationName.trim();
  const userNameClean = input.userName.trim();
  const repoName = path.basename(path.resolve(input.targetPath));

  // 1. Resolve or create organization in identity.organizations
  const { data: existingOrg, error: orgSelectErr } = await client
    .schema("identity")
    .from("organizations")
    .select("id, name")
    .eq("name", orgNameClean)
    .maybeSingle();

  if (orgSelectErr) {
    throw new Error(`Failed to check organization: ${orgSelectErr.message}`);
  }

  let organizationId: string;

  if (existingOrg?.id) {
    organizationId = String(existingOrg.id);
  } else {
    const { data: newOrg, error: orgInsertErr } = await client
      .schema("identity")
      .from("organizations")
      .insert({ name: orgNameClean })
      .select("id")
      .single();

    if (orgInsertErr || !newOrg?.id) {
      throw new Error(`Failed to create organization: ${orgInsertErr?.message}`);
    }
    organizationId = String(newOrg.id);
  }

  // 2. Resolve or register user in identity.users (Option A: username@organization.local)
  const baseEmail = userNameClean.includes("@")
    ? userNameClean.toLowerCase()
    : `${slugify(userNameClean)}@${slugify(orgNameClean)}.local`;

  // Check if user exists by name or email
  const { data: existingUserByName, error: userSelectErr } = await client
    .schema("identity")
    .from("users")
    .select("id, organization_id, name, email")
    .eq("name", userNameClean)
    .maybeSingle();

  if (userSelectErr) {
    throw new Error(`Failed to check user: ${userSelectErr.message}`);
  }

  let userId: string;

  if (existingUserByName?.id) {
    // User exists. Check organization:
    if (String(existingUserByName.organization_id) === organizationId) {
      // User exists with the same organization -> allow
      userId = String(existingUserByName.id);
    } else {
      // User exists but with different organization -> register user as new user with that organization
      const orgScopedEmail = `${slugify(userNameClean)}+${slugify(orgNameClean)}@releaseshield.local`;
      const { data: newUserForOrg, error: insertUserErr } = await client
        .schema("identity")
        .from("users")
        .insert({
          organization_id: organizationId,
          name: userNameClean,
          email: orgScopedEmail,
        })
        .select("id")
        .single();

      if (insertUserErr || !newUserForOrg?.id) {
        throw new Error(`Failed to register user for organization: ${insertUserErr?.message}`);
      }
      userId = String(newUserForOrg.id);
    }
  } else {
    // User does not exist at all -> register as new user
    const { data: newUser, error: insertUserErr } = await client
      .schema("identity")
      .from("users")
      .insert({
        organization_id: organizationId,
        name: userNameClean,
        email: baseEmail,
      })
      .select("id")
      .single();

    if (insertUserErr || !newUser?.id) {
      throw new Error(`Failed to register new user: ${insertUserErr?.message}`);
    }
    userId = String(newUser.id);
  }

  // 3. Resolve or create repository in repository_management.repositories
  const repoUrl = resolveRepoUrl(input.targetPath, orgNameClean, repoName);

  const { data: existingRepo, error: repoSelectErr } = await client
    .schema("repository_management")
    .from("repositories")
    .select("id")
    .eq("organization_id", organizationId)
    .eq("name", repoName)
    .maybeSingle();

  if (repoSelectErr) {
    throw new Error(`Failed to check repository: ${repoSelectErr.message}`);
  }

  let repositoryId: string;

  if (existingRepo?.id) {
    repositoryId = String(existingRepo.id);
  } else {
    // Organization and user exist, but repository does not exist -> create repo
    const { data: newRepo, error: insertRepoErr } = await client
      .schema("repository_management")
      .from("repositories")
      .insert({
        organization_id: organizationId,
        created_by: userId,
        name: repoName,
        repository_url: repoUrl,
        default_branch: "main",
      })
      .select("id")
      .single();

    if (insertRepoErr || !newRepo?.id) {
      throw new Error(`Failed to create repository: ${insertRepoErr?.message}`);
    }
    repositoryId = String(newRepo.id);
  }

  return {
    organizationId,
    userId,
    repositoryId,
    allowed: true,
  };
}
