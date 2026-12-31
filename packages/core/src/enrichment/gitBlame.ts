import { execFile } from "node:child_process";
import * as path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export interface GitBlameAuthor {
  author_name: string | null;
  author_email: string | null;
}

interface CommitMeta {
  authorName: string | null;
  authorEmail: string | null;
  authorTime: number;
}

function stripAngleBrackets(email: string): string {
  const trimmed = email.trim();
  if (trimmed.startsWith("<") && trimmed.endsWith(">")) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Parses `git blame --porcelain` output and returns the author of the
 * most recently modified line (`max(author-time)`) in the inspected range.
 */
export function parseLatestAuthorFromPorcelain(stdout: string): GitBlameAuthor {
  const commits = new Map<string, CommitMeta>();
  let currentSha: string | null = null;

  for (const line of stdout.split(/\r?\n/)) {
    const headerMatch = /^([0-9a-f]{40})\s+\d+\s+\d+/.exec(line);
    if (headerMatch) {
      currentSha = headerMatch[1];
      if (!commits.has(currentSha)) {
        commits.set(currentSha, {
          authorName: null,
          authorEmail: null,
          authorTime: -1,
        });
      }
      continue;
    }

    if (!currentSha) continue;
    const meta = commits.get(currentSha);
    if (!meta) continue;

    if (line.startsWith("author ")) {
      meta.authorName = line.slice("author ".length).trim() || null;
    } else if (line.startsWith("author-mail ")) {
      const cleaned = stripAngleBrackets(line.slice("author-mail ".length));
      meta.authorEmail = cleaned || null;
    } else if (line.startsWith("author-time ")) {
      const parsed = Number(line.slice("author-time ".length).trim());
      if (Number.isFinite(parsed)) {
        meta.authorTime = parsed;
      }
    }
  }

  let latest: CommitMeta | null = null;
  for (const meta of commits.values()) {
    // Ignore uncommitted all-zero SHA entries if no author-time exists
    if (meta.authorTime < 0 && !meta.authorName) continue;
    if (!latest || meta.authorTime > latest.authorTime) {
      latest = meta;
    }
  }

  return {
    author_name: latest?.authorName ?? null,
    author_email: latest?.authorEmail ?? null,
  };
}

/**
 * Runs `git blame -w -L <start>,<end> --porcelain` for a file inside targetPath
 * and returns the latest non-whitespace author in that range.
 */
export async function getLatestAuthorForRange(
  targetPath: string,
  filePath: string,
  startLine: number,
  endLine: number
): Promise<GitBlameAuthor> {
  if (!targetPath || !filePath) {
    return { author_name: null, author_email: null };
  }

  const resolvedTarget = path.resolve(targetPath);
  const safeStart = Math.max(1, Math.floor(startLine || 1));
  const safeEnd = Math.max(safeStart, Math.floor(endLine || safeStart));
  const normalizedRelPath = filePath.replace(/\\/g, "/").replace(/^\.\//, "");

  try {
    const { stdout } = await execFileAsync(
      "git",
      [
        "-C",
        resolvedTarget,
        "-c",
        `safe.directory=${resolvedTarget}`,
        "blame",
        "-w",
        "-L",
        `${safeStart},${safeEnd}`,
        "--porcelain",
        "--",
        normalizedRelPath,
      ],
      { maxBuffer: 4 * 1024 * 1024, timeout: 10_000 }
    );

    return parseLatestAuthorFromPorcelain(stdout);
  } catch {
    return { author_name: null, author_email: null };
  }
}

export async function resolveGitBranch(targetPath?: string): Promise<string> {
  const envBranch = process.env.GITHUB_REF_NAME?.trim();
  if (envBranch) return envBranch;

  if (!targetPath) return "unknown";
  const resolvedTarget = path.resolve(targetPath);

  try {
    const { stdout } = await execFileAsync(
      "git",
      [
        "-C",
        resolvedTarget,
        "-c",
        `safe.directory=${resolvedTarget}`,
        "rev-parse",
        "--abbrev-ref",
        "HEAD",
      ],
      { timeout: 5_000 }
    );
    const branch = stdout.trim();
    return branch || "unknown";
  } catch {
    return "unknown";
  }
}
