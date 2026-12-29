import { spawn } from "node:child_process";
import { lstatSync, realpathSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  PatchValidationError,
  type FilePatchHunk,
  type PatchProposal,
  type RedactedPromptContext,
  type RiskLevel,
} from "../types.js";
import {
  ISSUE_ENTROPY_MIN_LENGTH,
  HIGH_ENTROPY_THRESHOLD,
  redactText,
} from "./redactor.js";

export const MAX_DIFF_BYTES = 64 * 1024;
const GIT_APPLY_TIMEOUT_MS = 15_000;
const REDACTED_TOKEN_REGEX = /\[REDACTED_[A-Z0-9_]+\]/g;
const HUNK_HEADER_REGEX = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/;

export interface BuildAndValidatePatchOptions {
  allowedFilePaths?: string[];
  jobId?: string;
  attemptId?: string;
  correlationId?: string;
  modelUsed?: string;
  isMock?: boolean;
}

interface ParsedLlmPatchPayload {
  unifiedDiff: string;
  rationale: string;
  confidence: number;
  summary?: string;
  riskLevel?: RiskLevel;
  warnings?: string[];
  assumptions?: string[];
}

interface ParsedDiffSection {
  oldPath: string;
  newPath: string;
  lines: string[];
}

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

function spawnGitApplyCheck(
  cwd: string,
  patchFile: string,
  options: { timeoutMs?: number; unidiffZero?: boolean } = {}
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const timeoutMs = options.timeoutMs ?? GIT_APPLY_TIMEOUT_MS;
  const args = ["apply", "--check"];
  if (options.unidiffZero) {
    args.push("--unidiff-zero");
  }
  args.push(patchFile);

  const env = getSafeGitEnv();
  env.GIT_CEILING_DIRECTORIES = path.dirname(cwd);

  return new Promise((resolve, reject) => {
    const proc = spawn("git", args, {
      cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      env,
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      proc.kill("SIGTERM");
    }, timeoutMs);

    proc.stdout?.on("data", (chunk) => {
      if (stdout.length < 8192) stdout += chunk.toString();
    });
    proc.stderr?.on("data", (chunk) => {
      if (stderr.length < 8192) stderr += chunk.toString();
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    proc.on("close", (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(new Error(`git apply --check timed out after ${timeoutMs}ms`));
        return;
      }
      resolve({ exitCode: code ?? 1, stdout, stderr });
    });
  });
}

/**
 * Strips accidental markdown code fences and extracts the JSON payload from LLM output.
 */
export function stripMarkdownFences(rawText: string): string {
  let cleaned = rawText.trim();

  const fenceMatch = cleaned.match(/^```(?:json|diff|patch)?\s*\r?\n([\s\S]*?)\r?\n```$/i);
  if (fenceMatch) {
    cleaned = fenceMatch[1].trim();
  } else {
    cleaned = cleaned
      .replace(/^```(?:json|diff|patch)?\s*\r?\n?/i, "")
      .replace(/\r?\n?```$/i, "")
      .trim();
  }

  if (!cleaned.startsWith("{")) {
    const firstBrace = cleaned.indexOf("{");
    const lastBrace = cleaned.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      cleaned = cleaned.slice(firstBrace, lastBrace + 1);
    }
  }

  return cleaned;
}

const VALID_RISK_LEVELS = new Set<RiskLevel>(["low", "medium", "high", "critical"]);

function parseLlmPatchResponse(rawText: string): ParsedLlmPatchPayload {
  const cleaned = stripMarkdownFences(rawText);

  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PatchValidationError(
      `Invalid LLM JSON response: ${msg}`,
      "INVALID_LLM_RESPONSE"
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PatchValidationError(
      "Invalid LLM response: expected a JSON object.",
      "INVALID_LLM_RESPONSE"
    );
  }

  const record = parsed as Record<string, unknown>;
  let unifiedDiff = typeof record.unifiedDiff === "string" ? record.unifiedDiff : "";
  const rationale = typeof record.rationale === "string" ? record.rationale.trim() : "";
  const confidence = record.confidence;

  unifiedDiff = unifiedDiff
    .replace(/^```(?:diff|patch)?\s*\r?\n/i, "")
    .replace(/\r?\n```$/i, "")
    .replace(/\r\n/g, "\n")
    .trim();

  if (!unifiedDiff) {
    throw new PatchValidationError(
      'Invalid LLM response: missing non-empty "unifiedDiff" string.',
      "INVALID_PATCH"
    );
  }

  if (Buffer.byteLength(unifiedDiff, "utf8") > MAX_DIFF_BYTES) {
    throw new PatchValidationError(
      `Diff exceeds maximum allowed size of ${MAX_DIFF_BYTES} bytes.`,
      "INVALID_PATCH"
    );
  }

  if (!rationale) {
    throw new PatchValidationError(
      'Invalid LLM response: missing non-empty "rationale" string.',
      "INVALID_LLM_RESPONSE"
    );
  }

  if (
    typeof confidence !== "number" ||
    !Number.isFinite(confidence) ||
    confidence < 0 ||
    confidence > 1
  ) {
    throw new PatchValidationError(
      'Invalid LLM response: "confidence" must be a finite number between 0.0 and 1.0.',
      "INVALID_LLM_RESPONSE"
    );
  }

  const summary =
    typeof record.summary === "string" && record.summary.trim()
      ? record.summary.trim()
      : undefined;
  const riskLevel =
    typeof record.riskLevel === "string" &&
      VALID_RISK_LEVELS.has(record.riskLevel as RiskLevel)
      ? (record.riskLevel as RiskLevel)
      : undefined;
  const warnings = Array.isArray(record.warnings)
    ? record.warnings.filter((w): w is string => typeof w === "string")
    : undefined;
  const assumptions = Array.isArray(record.assumptions)
    ? record.assumptions.filter((a): a is string => typeof a === "string")
    : undefined;

  return {
    unifiedDiff: `${unifiedDiff}\n`,
    rationale,
    confidence,
    ...(summary ? { summary } : {}),
    ...(riskLevel ? { riskLevel } : {}),
    ...(warnings ? { warnings } : {}),
    ...(assumptions ? { assumptions } : {}),
  };
}

/**
 * Validates that a relative diff path contains no traversal, drive letters, UNC paths,
 * null bytes, encoded traversal, or unexpected separators.
 */
export function assertSafeDiffRelativePath(rawPath: string): string {
  const trimmed = rawPath.trim();

  if (!trimmed) {
    throw new PatchValidationError("Empty file path in diff header.", "PATH_SECURITY_ERROR");
  }
  if (trimmed.includes("\0")) {
    throw new PatchValidationError("Null byte detected in diff file path.", "PATH_SECURITY_ERROR");
  }
  if (/%2e/i.test(trimmed) || /%2f/i.test(trimmed) || /%5c/i.test(trimmed)) {
    throw new PatchValidationError(
      `URL-encoded traversal or separator detected in path: "${trimmed}".`,
      "PATH_SECURITY_ERROR"
    );
  }
  if (trimmed.includes("\\")) {
    throw new PatchValidationError(
      `Unexpected backslash separator in unified diff path: "${trimmed}".`,
      "PATH_SECURITY_ERROR"
    );
  }
  if (trimmed.startsWith("/") || trimmed.startsWith("//") || /^[a-zA-Z]:/.test(trimmed)) {
    throw new PatchValidationError(
      `Absolute, drive-letter, or UNC path rejected in diff: "${trimmed}".`,
      "PATH_SECURITY_ERROR"
    );
  }

  const normalized = trimmed.replace(/^\.\//, "");
  const segments = normalized.split("/");
  if (segments.some((seg) => seg === ".." || seg === "")) {
    throw new PatchValidationError(
      `Path traversal or invalid segment rejected in diff: "${trimmed}".`,
      "PATH_SECURITY_ERROR"
    );
  }

  return normalized;
}

function resolveCanonicalRepoFilePath(repoRoot: string, relPath: string): string {
  const safeRel = assertSafeDiffRelativePath(relPath);
  const resolvedRoot = realpathSync(path.resolve(repoRoot));
  const target = path.resolve(resolvedRoot, safeRel);

  const relFromRoot = path.relative(resolvedRoot, target);
  if (!relFromRoot || relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
    throw new PatchValidationError(
      `Path escapes repository root: "${relPath}".`,
      "PATH_SECURITY_ERROR"
    );
  }

  // Reject symlinks along existing path components
  const parts = safeRel.split("/");
  let current = resolvedRoot;
  for (const part of parts) {
    current = path.join(current, part);
    try {
      const stat = lstatSync(current);
      if (stat.isSymbolicLink()) {
        throw new PatchValidationError(
          `Symlink path component rejected: "${relPath}".`,
          "PATH_SECURITY_ERROR"
        );
      }
    } catch (err) {
      if (err instanceof PatchValidationError) throw err;
      // Non-existent intermediate component will fail during file read / git apply
      break;
    }
  }

  return target;
}

function parseDiffSections(unifiedDiff: string): ParsedDiffSection[] {
  if (/^GIT binary patch/m.test(unifiedDiff) || /^Binary files .* differ/m.test(unifiedDiff)) {
    throw new PatchValidationError(
      "Binary patches are rejected by remediation policy.",
      "INVALID_PATCH"
    );
  }
  if (/^(?:rename from|rename to|delete file mode|new file mode)\b/m.test(unifiedDiff)) {
    throw new PatchValidationError(
      "Unexpected file rename/create/delete operation in diff.",
      "INVALID_PATCH"
    );
  }

  const lines = unifiedDiff.replace(/\r\n?/g, "\n").split("\n");
  const sections: ParsedDiffSection[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("diff --git ")) {
      i++;
      continue;
    }
    if (line.startsWith("--- ")) {
      const oldRaw = line.slice(4).trim();
      const nextLine = lines[i + 1] ?? "";
      if (!nextLine.startsWith("+++ ")) {
        throw new PatchValidationError(
          'Invalid unified diff: "---" header must be immediately followed by "+++".',
          "INVALID_PATCH"
        );
      }
      const newRaw = nextLine.slice(4).trim();

      if (oldRaw === "/dev/null" || newRaw === "/dev/null") {
        throw new PatchValidationError(
          "File creation/deletion (/dev/null) is rejected in remediation diffs.",
          "INVALID_PATCH"
        );
      }
      if (!oldRaw.startsWith("a/") || !newRaw.startsWith("b/")) {
        throw new PatchValidationError(
          'Invalid unified diff: missing standard Git headers ("--- a/..." and "+++ b/...").',
          "INVALID_PATCH"
        );
      }

      const oldPath = assertSafeDiffRelativePath(oldRaw.slice(2));
      const newPath = assertSafeDiffRelativePath(newRaw.slice(2));
      if (oldPath !== newPath) {
        throw new PatchValidationError(
          `Diff file rename mismatch: "${oldPath}" -> "${newPath}".`,
          "INVALID_PATCH"
        );
      }

      const sectionLines: string[] = [line, nextLine];
      i += 2;
      while (
        i < lines.length &&
        !lines[i].startsWith("diff --git ") &&
        !lines[i].startsWith("--- ")
      ) {
        sectionLines.push(lines[i]);
        i++;
      }

      sections.push({ oldPath, newPath, lines: sectionLines });
      continue;
    }
    i++;
  }

  if (sections.length === 0) {
    throw new PatchValidationError(
      'Invalid unified diff: missing standard Git headers ("--- a/..." and "+++ b/...").',
      "INVALID_PATCH"
    );
  }

  const seenPaths = new Set<string>();
  for (const section of sections) {
    if (seenPaths.has(section.newPath)) {
      throw new PatchValidationError(
        `Duplicate or conflicting diff sections for "${section.newPath}".`,
        "INVALID_PATCH"
      );
    }
    seenPaths.add(section.newPath);

    const hasHunk = section.lines.some((l) => HUNK_HEADER_REGEX.test(l));
    if (!hasHunk) {
      throw new PatchValidationError(
        'Invalid unified diff: missing valid hunk header ("@@ -start,count +start,count @@").',
        "INVALID_PATCH"
      );
    }

    // Validate hunk body lines and recount hunk headers if LLM miscounted lines
    recountAndValidateHunkHeaders(section.lines);
  }

  return sections;
}

function recountAndValidateHunkHeaders(sectionLines: string[]): void {
  let idx = 0;
  while (idx < sectionLines.length) {
    const hunkHeaderIdx = idx;
    const match = sectionLines[hunkHeaderIdx].match(HUNK_HEADER_REGEX);
    if (!match) {
      idx++;
      continue;
    }

    const oldStart = Number(match[1]);
    const newStart = Number(match[3]);
    const expectedOld = match[2] !== undefined ? Number(match[2]) : 1;
    const expectedNew = match[4] !== undefined ? Number(match[4]) : 1;
    const trailingContext = sectionLines[hunkHeaderIdx].slice(match[0].length);

    let actualOld = 0;
    let actualNew = 0;
    idx++;

    while (
      idx < sectionLines.length &&
      !HUNK_HEADER_REGEX.test(sectionLines[idx])
    ) {
      const l = sectionLines[idx];
      if (l === "" && sectionLines.slice(idx).every((tail) => tail === "")) {
        break;
      }
      if (l.startsWith("\\ No newline at end of file")) {
        idx++;
        continue;
      }
      if (l.startsWith(" ")) {
        actualOld++;
        actualNew++;
      } else if (l.startsWith("-")) {
        actualOld++;
      } else if (l.startsWith("+")) {
        actualNew++;
      } else {
        throw new PatchValidationError(
          `Malformed hunk line in unified diff: "${l}"`,
          "INVALID_PATCH"
        );
      }
      idx++;
    }

    if (actualOld === 0 && actualNew === 0) {
      throw new PatchValidationError(
        "Invalid unified diff: empty hunk body.",
        "INVALID_PATCH"
      );
    }

    if (actualOld !== expectedOld || actualNew !== expectedNew) {
      sectionLines[hunkHeaderIdx] =
        `@@ -${oldStart},${actualOld} +${newStart},${actualNew} @@${trailingContext}`;
    }
  }
}

function validateDiffTargetAuthorization(
  sections: ParsedDiffSection[],
  expectedFilePath: string,
  allowedFilePaths?: string[]
): void {
  const allowedSet = new Set<string>([
    assertSafeDiffRelativePath(expectedFilePath.replace(/\\/g, "/")),
    ...(allowedFilePaths ?? []).map((p) =>
      assertSafeDiffRelativePath(p.replace(/\\/g, "/"))
    ),
  ]);

  for (const section of sections) {
    if (!allowedSet.has(section.newPath)) {
      throw new PatchValidationError(
        `Invalid unified diff: diff targets "${section.newPath}" instead of allowed "${expectedFilePath}".`,
        "INVALID_PATCH"
      );
    }
  }
}

function countTokens(lines: string[]): Map<string, number> {
  const map = new Map<string, number>();
  for (const line of lines) {
    for (const token of line.match(REDACTED_TOKEN_REGEX) ?? []) {
      map.set(token, (map.get(token) ?? 0) + 1);
    }
  }
  return map;
}

function validateRedactedTokensPreserved(
  sections: ParsedDiffSection[],
  ctx: RedactedPromptContext
): void {
  const allowedSnippetTokens = new Set(
    `${ctx.redactedSnippet}\n${ctx.topImports ?? ""}`.match(REDACTED_TOKEN_REGEX) ?? []
  );

  for (const section of sections) {
    const removedLines: string[] = [];
    const addedLines: string[] = [];
    const contextLines: string[] = [];

    for (const line of section.lines) {
      if (line.startsWith("--- ") || line.startsWith("+++ ") || line.startsWith("@@ ")) {
        continue;
      }
      if (line.startsWith("-")) {
        removedLines.push(line.slice(1));
      } else if (line.startsWith("+")) {
        addedLines.push(line.slice(1));
      } else if (line.startsWith(" ")) {
        contextLines.push(line.slice(1));
      }
    }

    // Reject partial/corrupted [REDACTED_ fragments or unknown placeholders in added/context lines
    for (const l of [...addedLines, ...contextLines]) {
      const tokens = l.match(REDACTED_TOKEN_REGEX) ?? [];
      for (const tok of tokens) {
        if (!allowedSnippetTokens.has(tok)) {
          throw new PatchValidationError(
            `Patch validation failed: unknown or introduced placeholder ${tok} in diff.`,
            "PLACEHOLDER_INTEGRITY_ERROR"
          );
        }
      }
      const withoutValid = l.replace(REDACTED_TOKEN_REGEX, "");
      if (withoutValid.includes("[REDACTED_")) {
        throw new PatchValidationError(
          "Patch validation failed: corrupted [REDACTED_*] placeholder detected in diff.",
          "PLACEHOLDER_INTEGRITY_ERROR"
        );
      }
    }

    // Validate exact token multiset equality between removed ('-') and added ('+') lines
    const removedCounts = countTokens(removedLines);
    const addedCounts = countTokens(addedLines);

    for (const [token, count] of removedCounts.entries()) {
      const addedCount = addedCounts.get(token) ?? 0;
      if (addedCount < count) {
        throw new PatchValidationError(
          `Patch validation failed: placeholder ${token} was deleted or altered by the diff.`,
          "PLACEHOLDER_INTEGRITY_ERROR"
        );
      }
      if (addedCount > count) {
        throw new PatchValidationError(
          `Patch validation failed: placeholder ${token} was duplicated by the diff.`,
          "PLACEHOLDER_INTEGRITY_ERROR"
        );
      }
    }

    for (const [token, addedCount] of addedCounts.entries()) {
      if ((removedCounts.get(token) ?? 0) !== addedCount) {
        throw new PatchValidationError(
          `Patch validation failed: placeholder ${token} was introduced or moved unexpectedly in added lines.`,
          "PLACEHOLDER_INTEGRITY_ERROR"
        );
      }
    }
  }
}

/**
 * Safely re-anchors unchanged context lines (' ' lines) containing [REDACTED_*] placeholders
 * against an isolated temporary workspace file without ever modifying +/- lines or persisting secrets.
 * Fails closed if the line does not redact identically or cannot be uniquely verified.
 */
export async function reanchorDiffContextForSandbox(
  isolatedWorkspaceRoot: string,
  unifiedDiff: string
): Promise<string> {
  const sections = parseDiffSections(unifiedDiff);
  const reanchoredSections: string[] = [];

  for (const section of sections) {
    const fileOnDisk = resolveCanonicalRepoFilePath(
      isolatedWorkspaceRoot,
      section.newPath
    );
    const rawContent = await readFile(fileOnDisk, "utf8");
    const usesCrlf = rawContent.includes("\r\n");
    const withDiskEol = (l: string): string =>
      usesCrlf && !l.endsWith("\r") ? `${l}\r` : l;
    const diskLines = rawContent.replace(/\r\n?/g, "\n").split("\n");

    const nextSectionLines: string[] = [section.lines[0], section.lines[1]];
    let idx = 2;

    while (idx < section.lines.length) {
      const line = section.lines[idx];
      const hunkMatch = line.match(HUNK_HEADER_REGEX);
      if (!hunkMatch) {
        nextSectionLines.push(line);
        idx++;
        continue;
      }

      nextSectionLines.push(line);
      let diskLineCursor = Math.max(1, Number(hunkMatch[1])) - 1;
      idx++;

      while (idx < section.lines.length && !HUNK_HEADER_REGEX.test(section.lines[idx])) {
        const hunkLine = section.lines[idx];
        if (hunkLine === "" && idx === section.lines.length - 1) {
          nextSectionLines.push(hunkLine);
          idx++;
          continue;
        }
        if (hunkLine.startsWith("\\ No newline")) {
          nextSectionLines.push(hunkLine);
          idx++;
          continue;
        }

        if (hunkLine.startsWith(" ")) {
          const content = hunkLine.slice(1);
          if (REDACTED_TOKEN_REGEX.test(content)) {
            REDACTED_TOKEN_REGEX.lastIndex = 0;
            const diskOriginal = diskLines[diskLineCursor];
            if (diskOriginal === undefined) {
              throw new PatchValidationError(
                `Cannot re-anchor redacted context line at line ${diskLineCursor + 1}: out of bounds.`,
                "PLACEHOLDER_INTEGRITY_ERROR"
              );
            }
            const redactedDiskLine = redactText(diskOriginal, {
              minEntropyLength: ISSUE_ENTROPY_MIN_LENGTH,
              entropyThreshold: HIGH_ENTROPY_THRESHOLD,
              highEntropyPlaceholder: "[REDACTED_HIGH_ENTROPY_SECRET]",
            }).redactedText;

            if (redactedDiskLine !== content) {
              throw new PatchValidationError(
                `Ambiguous or mismatched redacted context line at ${section.newPath}:${diskLineCursor + 1}.`,
                "PLACEHOLDER_INTEGRITY_ERROR"
              );
            }
            nextSectionLines.push(withDiskEol(` ${diskOriginal}`));
          } else {
            nextSectionLines.push(withDiskEol(hunkLine));
          }
          diskLineCursor++;
        } else if (hunkLine.startsWith("-")) {
          if (REDACTED_TOKEN_REGEX.test(hunkLine.slice(1))) {
            REDACTED_TOKEN_REGEX.lastIndex = 0;
            throw new PatchValidationError(
              "Refusing to restore secrets into deleted ('-') lines during sandbox re-anchoring.",
              "PLACEHOLDER_INTEGRITY_ERROR"
            );
          }
          nextSectionLines.push(withDiskEol(hunkLine));
          diskLineCursor++;
        } else if (hunkLine.startsWith("+")) {
          if (REDACTED_TOKEN_REGEX.test(hunkLine.slice(1))) {
            REDACTED_TOKEN_REGEX.lastIndex = 0;
            throw new PatchValidationError(
              "Refusing to restore secrets into added ('+') lines during sandbox re-anchoring.",
              "PLACEHOLDER_INTEGRITY_ERROR"
            );
          }
          nextSectionLines.push(withDiskEol(hunkLine));
        } else {
          nextSectionLines.push(hunkLine);
        }

        idx++;
      }
    }

    reanchoredSections.push(nextSectionLines.join("\n"));
  }

  return `${reanchoredSections.join("\n").replace(/\n+$/, "")}\n`;
}

async function dryRunGitApplyCheck(
  repoRoot: string,
  ctx: RedactedPromptContext,
  sections: ParsedDiffSection[],
  unifiedDiff: string
): Promise<void> {
  const tempDir = await mkdtemp(path.join(tmpdir(), "releaseshield-patch-check-"));
  try {
    for (const section of sections) {
      const sourceFile = resolveCanonicalRepoFilePath(repoRoot, section.newPath);
      const originalContent = await readFile(sourceFile, "utf8");

      let contentForCheck = originalContent;
      const expectedPrimary = assertSafeDiffRelativePath(
        ctx.filePath.replace(/\\/g, "/")
      );

      if (
        section.newPath === expectedPrimary &&
        ctx.redactedSnippet &&
        ctx.windowStartLine >= 1 &&
        ctx.windowEndLine >= ctx.windowStartLine
      ) {
        const fileLines = originalContent.replace(/\r\n?/g, "\n").split("\n");
        const redactedLines = ctx.redactedSnippet
          .replace(/\r\n?/g, "\n")
          .split("\n");
        const expectedWindowLen = ctx.windowEndLine - ctx.windowStartLine + 1;
        if (
          ctx.windowEndLine <= fileLines.length &&
          redactedLines.length === expectedWindowLen
        ) {
          fileLines.splice(
            ctx.windowStartLine - 1,
            expectedWindowLen,
            ...redactedLines
          );
          contentForCheck = fileLines.join("\n");
        }
      }

      const tempTargetFile = path.join(tempDir, section.newPath);
      await mkdir(path.dirname(tempTargetFile), { recursive: true });
      await writeFile(tempTargetFile, contentForCheck, "utf8");
    }

    const patchFile = path.join(tempDir, "proposal.patch");
    await writeFile(patchFile, unifiedDiff, "utf8");

    const hasZeroContextHunk = sections.some((s) =>
      s.lines.some((l) => HUNK_HEADER_REGEX.test(l)) &&
      !s.lines.some((l) => l.startsWith(" "))
    );

    const result = await spawnGitApplyCheck(tempDir, patchFile, {
      unidiffZero: hasZeroContextHunk,
    });
    if (result.exitCode !== 0) {
      const diag = result.stderr.trim() || result.stdout.trim();
      throw new PatchValidationError(
        `Patch dry-run failed (git apply --check): ${diag || `exit ${result.exitCode}`}`,
        "PATCH_DRY_RUN_FAILED"
      );
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

/**
 * Stage 2B: Parses the LLM JSON output, validates Git unified diff headers, paths,
 * symlink safety, [REDACTED_*] placeholder integrity, and verifies applicability via a
 * non-destructive `git apply --check` in an isolated temporary directory.
 */
export async function buildAndValidatePatch(
  ctx: RedactedPromptContext,
  llmOutput: {
    rawText: string;
    providerUsed: string;
    modelUsed?: string;
    isMock?: boolean;
    correlationId?: string;
  },
  repoRoot: string,
  options: BuildAndValidatePatchOptions = {}
): Promise<PatchProposal> {
  const parsed = parseLlmPatchResponse(llmOutput.rawText);
  const sections = parseDiffSections(parsed.unifiedDiff);
  const normalizedUnifiedDiff = `${sections
    .map((s) => s.lines.join("\n").trimEnd())
    .join("\n")}\n`;

  validateDiffTargetAuthorization(sections, ctx.filePath, options.allowedFilePaths);
  validateRedactedTokensPreserved(sections, ctx);
  await dryRunGitApplyCheck(repoRoot, ctx, sections, normalizedUnifiedDiff);

  const patches: FilePatchHunk[] = sections.map((s) => ({
    filePath: s.newPath,
    unifiedDiff: `${s.lines.join("\n").trimEnd()}\n`,
  }));

  return {
    issueId: ctx.issueId,
    ...(options.jobId ? { jobId: options.jobId } : {}),
    ...(options.attemptId ? { attemptId: options.attemptId } : {}),
    ...(options.correlationId ?? llmOutput.correlationId
      ? { correlationId: options.correlationId ?? llmOutput.correlationId }
      : {}),
    ...(parsed.summary ? { summary: parsed.summary } : {}),
    rationale: parsed.rationale,
    confidence: parsed.confidence,
    ...(parsed.riskLevel ? { riskLevel: parsed.riskLevel } : {}),
    patches,
    filePath: patches[0]?.filePath ?? ctx.filePath,
    unifiedDiff: normalizedUnifiedDiff,
    providerUsed: llmOutput.providerUsed,
    ...(llmOutput.modelUsed ? { modelUsed: llmOutput.modelUsed } : {}),
    ...(llmOutput.isMock !== undefined ? { isMock: llmOutput.isMock } : {}),
    ...(parsed.warnings ? { warnings: parsed.warnings } : {}),
    ...(parsed.assumptions ? { assumptions: parsed.assumptions } : {}),
    createdAt: new Date().toISOString(),
  };
}
