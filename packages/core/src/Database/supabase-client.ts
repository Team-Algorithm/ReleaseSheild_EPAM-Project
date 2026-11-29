import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { SupabaseConfig } from "./types.js";

// ============================================================================
// DUMMY SUPABASE CONNECTION PLACEHOLDERS
// These defaults are used when .env values are not yet filled in.
// ============================================================================
export const DUMMY_SUPABASE_URL = "https://DUMMY-PROJECT-REF.supabase.co";
export const DUMMY_SUPABASE_ANON_KEY = "DUMMY_SUPABASE_ANON_KEY";
export const DUMMY_COMMIT_SHA = "0000000000000000000000000000000000000000";
export const DUMMY_BRANCH_NAME = "main";

let envLoaded = false;

/**
 * Automatically loads .env from packages/core/src/.env (or project root) if present.
 */
export function ensureEnvLoaded(): void {
  if (envLoaded) return;
  envLoaded = true;

  const candidatePaths: string[] = [];

  try {
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    candidatePaths.push(path.resolve(currentDir, "../.env")); // packages/core/src/.env (in ts)
    candidatePaths.push(path.resolve(currentDir, "../../src/.env")); // packages/core/src/.env (in dist)
    candidatePaths.push(path.resolve(currentDir, "../../.env")); // packages/core/.env
    candidatePaths.push(path.resolve(currentDir, "../../../.env")); // monorepo root .env
  } catch {
    // fallback if import.meta.url is not available
  }

  candidatePaths.push(path.resolve(process.cwd(), "packages/core/src/.env"));
  candidatePaths.push(path.resolve(process.cwd(), ".env"));

  for (const envPath of candidatePaths) {
    if (fs.existsSync(envPath)) {
      try {
        if (typeof (process as any).loadEnvFile === "function") {
          (process as any).loadEnvFile(envPath);
        } else {
          // Fallback parser if loadEnvFile is not present
          const content = fs.readFileSync(envPath, "utf8");
          for (const line of content.split("\n")) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith("#")) continue;
            const eqIndex = trimmed.indexOf("=");
            if (eqIndex > 0) {
              const key = trimmed.slice(0, eqIndex).trim();
              const val = trimmed.slice(eqIndex + 1).trim().replace(/^['"]|['"]$/g, "");
              if (process.env[key] === undefined) {
                process.env[key] = val;
              }
            }
          }
        }
        break;
      } catch {
        // continue to next candidate
      }
    }
  }
}

function resolveGitMetadata(targetPath: string): {
  commitSha: string;
  branchName: string;
} {
  try {
    const commitSha = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: targetPath,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const branchName = execFileSync(
      "git",
      ["rev-parse", "--abbrev-ref", "HEAD"],
      {
        cwd: targetPath,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }
    ).trim();

    return {
      commitSha: commitSha || DUMMY_COMMIT_SHA,
      branchName: branchName || DUMMY_BRANCH_NAME,
    };
  } catch {
    return {
      commitSha: process.env.RELEASESHIELD_COMMIT_SHA ?? DUMMY_COMMIT_SHA,
      branchName: process.env.RELEASESHIELD_BRANCH_NAME ?? DUMMY_BRANCH_NAME,
    };
  }
}

export function getSupabaseConfig(targetPath: string): SupabaseConfig {
  ensureEnvLoaded();
  const git = resolveGitMetadata(targetPath);

  const rawUrl = (process.env.SUPABASE_URL ?? DUMMY_SUPABASE_URL).trim();
  // Strip trailing slashes and redundant /rest/v1 (supabase-js appends /rest/v1 automatically)
  const cleanUrl = rawUrl.replace(/\/rest\/v1\/?$/i, "").replace(/\/+$/, "");

  return {
    supabaseUrl: cleanUrl,
    supabaseAnonKey: (process.env.SUPABASE_ANON_KEY ?? DUMMY_SUPABASE_ANON_KEY).trim(),
    commitSha: process.env.RELEASESHIELD_COMMIT_SHA ?? git.commitSha,
    branchName: process.env.RELEASESHIELD_BRANCH_NAME ?? git.branchName,
  };
}

export function isDummySupabaseConfig(config: SupabaseConfig): boolean {
  if (process.env.NODE_ENV === "test" && !process.env.RELEASESHIELD_ENABLE_DB_IN_TEST) {
    return true;
  }
  return (
    !config.supabaseUrl ||
    config.supabaseUrl === DUMMY_SUPABASE_URL ||
    config.supabaseUrl.toLowerCase().includes("dummy") ||
    !config.supabaseAnonKey ||
    config.supabaseAnonKey === DUMMY_SUPABASE_ANON_KEY ||
    config.supabaseAnonKey.toLowerCase().includes("dummy")
  );
}

export function createAuthenticatedSupabaseClient(
  config: SupabaseConfig
): SupabaseClient {
  return createClient(config.supabaseUrl, config.supabaseAnonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
    global: {
      fetch: (input, init = {}) => {
        const headers = new Headers(init.headers);
        // For modern sb_publishable_* or sb_secret_* keys, supabase-js incorrectly
        // passes Authorization: Bearer sb_... which causes PostgREST to fail
        // with "Expected 3 parts in JWT; got 1". Strip it so PostgREST uses the valid apikey.
        if (headers.get("Authorization")?.startsWith("Bearer sb_")) {
          headers.delete("Authorization");
        }
        return fetch(input, { ...init, headers });
      },
    },
  });
}
