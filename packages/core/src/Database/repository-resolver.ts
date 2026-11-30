import type { SupabaseClient } from "@supabase/supabase-js";

export interface ResolveRepositoryOptions {
  repoName: string;
  organizationId?: string;
  explicitRepoId?: string;
}

/**
 * Resolves the Supabase repository UUID.
 *
 * Strategy:
 * 1. If explicitRepoId is already set (e.g. via RELEASESHIELD_REPO_ID in .env), returns it immediately.
 * 2. Otherwise, queries repository_management.repositories table by name (and organization_id if provided).
 * 3. Returns the repository UUID if found, or null if unresolvable.
 */
export async function resolveRepositoryId(
  client: SupabaseClient,
  options: ResolveRepositoryOptions
): Promise<string | null> {
  // 1. Fast-path: explicit UUID from .env
  if (
    options.explicitRepoId &&
    options.explicitRepoId !== "33333333-3333-3333-3333-333333333333" &&
    options.explicitRepoId.trim().length > 0
  ) {
    return options.explicitRepoId.trim();
  }

  // 2. Query repository_management.repositories in Supabase
  try {
    let query = client
      .schema("repository_management")
      .from("repositories")
      .select("id")
      .eq("name", options.repoName);

    if (
      options.organizationId &&
      options.organizationId !== "11111111-1111-1111-1111-111111111111"
    ) {
      query = query.eq("organization_id", options.organizationId);
    }

    const { data, error } = await query.maybeSingle();

    if (error || !data?.id) {
      return null;
    }

    return String(data.id);
  } catch {
    return null;
  }
}
