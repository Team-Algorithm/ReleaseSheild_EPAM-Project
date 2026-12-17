import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { SandboxError, type PatchProposal } from "../types.js";
import {
  assertSafeDiffRelativePath,
  reanchorDiffContextForSandbox,
} from "./patch-generator.js";

function getSafeGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ["PATH", "Path", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "HOME"]) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  env.GIT_TERMINAL_PROMPT = "0";
  return env;
}

function runGit(
  cwd: string,
  args: string[],
  timeoutMs: number = 15_000
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const proc = spawn("git", args, {
      cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      env: getSafeGitEnv(),
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      proc.kill("SIGTERM");
    }, timeoutMs);

    proc.stdout?.on("data", (chunk) => {
      if (stdout.length < 32_768) stdout += chunk.toString();
    });
    proc.stderr?.on("data", (chunk) => {
      if (stderr.length < 32_768) stderr += chunk.toString();
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    proc.on("close", (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(new Error(`git ${args[0]} timed out after ${timeoutMs}ms`));
        return;
      }
      resolve({ exitCode: code ?? 1, stdout, stderr });
    });
  });
}

export async function captureTargetFileHashes(
  repoRoot: string,
  relativePaths: string[]
): Promise<Record<string, string>> {
  const hashes: Record<string, string> = {};
  const resolvedRoot = path.resolve(repoRoot);
  for (const rel of relativePaths) {
    const safeRel = assertSafeDiffRelativePath(rel.replace(/\\/g, "/"));
    const content = await readFile(path.join(resolvedRoot, safeRel), "utf8");
    hashes[safeRel] = createHash("sha256").update(content, "utf8").digest("hex");
  }
  return hashes;
}

export async function getGitHeadSha(repoRoot: string): Promise<string | undefined> {
  try {
    const res = await runGit(path.resolve(repoRoot), ["rev-parse", "HEAD"]);
    return res.exitCode === 0 ? res.stdout.trim() || undefined : undefined;
  } catch {
    return undefined;
  }
}

export interface ApplyVerifiedPatchInput {
  proposal: PatchProposal;
  repoRoot: string;
  approvedByHuman: boolean;
  expectedBaselineSha?: string;
  expectedTargetHashes?: Record<string, string>;
}

export interface ApplyVerifiedPatchResult {
  applied: boolean;
  appliedFiles: string[];
  baselineSha?: string;
}

/**
 * Applies a validated patch to the real repository ONLY after explicit human approval,
 * clean worktree verification, baseline SHA consistency, and target-file hash validation.
 * Never runs git commit, push, merge, or rebase.
 */
export async function applyVerifiedPatchToRepo(
  input: ApplyVerifiedPatchInput
): Promise<ApplyVerifiedPatchResult> {
  if (!input.approvedByHuman) {
    throw new SandboxError(
      "Explicit human approval is required before applying a patch to the real repository.",
      "APPROVAL_REQUIRED"
    );
  }

  const resolvedRoot = path.resolve(input.repoRoot);
  const changedFiles = (
    input.proposal.patches && input.proposal.patches.length > 0
      ? input.proposal.patches.map((p) => p.filePath)
      : [input.proposal.filePath ?? ""]
  )
    .filter(Boolean)
    .map((p) => assertSafeDiffRelativePath(p.replace(/\\/g, "/")));

  if (changedFiles.length === 0) {
    throw new SandboxError(
      "No target file paths present on PatchProposal.",
      "DIRTY_WORKTREE"
    );
  }

  // 1. Verify clean Git worktree
  const statusRes = await runGit(resolvedRoot, ["status", "--porcelain"]);
  if (statusRes.exitCode !== 0) {
    throw new SandboxError(
      `Refusing application: could not verify Git worktree state (${statusRes.stderr.trim()}).`,
      "DIRTY_WORKTREE"
    );
  }
  if (statusRes.stdout.trim().length > 0) {
    throw new SandboxError(
      "Refusing application: repository worktree is dirty or contains uncommitted modifications. Regenerate/review on a clean worktree.",
      "DIRTY_WORKTREE"
    );
  }

  // 2. Verify baseline HEAD SHA consistency
  const currentSha = await getGitHeadSha(resolvedRoot);
  if (
    input.expectedBaselineSha &&
    currentSha &&
    currentSha !== input.expectedBaselineSha
  ) {
    throw new SandboxError(
      `Refusing application: repository HEAD changed from ${input.expectedBaselineSha} to ${currentSha}.`,
      "DIRTY_WORKTREE"
    );
  }

  // 3. Revalidate target-file content hashes
  if (input.expectedTargetHashes) {
    const currentHashes = await captureTargetFileHashes(resolvedRoot, changedFiles);
    for (const [file, expectedHash] of Object.entries(input.expectedTargetHashes)) {
      if (currentHashes[file] !== expectedHash) {
        throw new SandboxError(
          `Refusing application: target file "${file}" changed since patch generation.`,
          "DIRTY_WORKTREE"
        );
      }
    }
  }

  // 4. Re-anchor context safely and apply without committing
  const reanchoredDiff = await reanchorDiffContextForSandbox(
    resolvedRoot,
    input.proposal.unifiedDiff
  );

  const tempDir = await mkdtemp(path.join(tmpdir(), "releaseshield-real-apply-"));
  try {
    const patchFile = path.join(tempDir, "approved.patch");
    await writeFile(patchFile, reanchoredDiff, "utf8");

    const checkRes = await runGit(resolvedRoot, ["apply", "--check", patchFile]);
    if (checkRes.exitCode !== 0) {
      throw new SandboxError(
        `Refusing application: patch failed git apply --check (${checkRes.stderr.trim()}).`,
        "DIRTY_WORKTREE"
      );
    }

    const applyRes = await runGit(resolvedRoot, ["apply", "--whitespace=nowarn", patchFile]);
    if (applyRes.exitCode !== 0) {
      throw new SandboxError(
        `git apply failed on real repository (${applyRes.stderr.trim()}).`,
        "DIRTY_WORKTREE"
      );
    }

    return {
      applied: true,
      appliedFiles: changedFiles,
      baselineSha: currentSha,
    };
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}
