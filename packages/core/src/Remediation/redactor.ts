import { readFile } from "node:fs/promises";
import path from "node:path";
import type { RedactedPromptContext, ToolName } from "../types.js";

export const GITLEAKS_BLOCK_REASON =
  "Gitleaks secret findings must be rotated locally and are blocked from LLM calls.";

export const DEFAULT_WINDOW_PADDING = 15;
export const HIGH_ENTROPY_MIN_LENGTH = 20;
export const HIGH_ENTROPY_THRESHOLD = 4.5;

export interface RedactorOccurrenceShape {
  scanner?: string;
  ruleId?: string | null;
  rule_id?: string | null;
  filePath?: string;
  file_path?: string;
  startLine?: number | null;
  start_line?: number | null;
  endLine?: number | null;
  end_line?: number | null;
}

/**
 * Accepts either a unique finding from packages/core/results/deduplicated-findings.json
 * or a security.issues / DeduplicatedIssue record (with direct or occurrence location fields).
 */
export interface RedactorIssueInput extends RedactorOccurrenceShape {
  id?: string;
  issueId?: string;
  issueFingerprint?: string;
  fingerprint?: string;
  occurrences?: RedactorOccurrenceShape[];
}

export interface RedactionResult {
  redactedText: string;
  redactionsApplied: { type: string; count: number }[];
}

interface RedactionRule {
  type: string;
  pattern: RegExp;
  replace: (...args: string[]) => string;
}

/**
 * Deterministic ordered regex rules for credential & PII scrubbing prior to LLM calls.
 * Order ensures private keys, JWTs, and credential-bearing DB URIs are masked before generic patterns.
 */
const REGEX_REDACTION_RULES: RedactionRule[] = [
  {
    type: "private_key",
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[REDACTED_PRIVATE_KEY]",
  },
  {
    type: "jwt",
    pattern: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
    replace: () => "[REDACTED_JWT]",
  },
  {
    type: "aws_key",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: () => "[REDACTED_AWS_KEY]",
  },
  {
    type: "api_key",
    pattern: /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,})\b/g,
    replace: () => "[REDACTED_API_KEY]",
  },
  {
    type: "token",
    pattern: /\bBearer\s+(?!\[REDACTED_)[A-Za-z0-9._~+/-]{8,}=*/gi,
    replace: () => "Bearer [REDACTED_TOKEN]",
  },
  {
    type: "db_uri",
    pattern: /(?:[A-Za-z][A-Za-z0-9+.-]*)?:\/\/[^:\s"'`]+:[^@\s"'`]+@[^\s"'`]*/g,
    replace: () => "[REDACTED_DB_URI]",
  },
  {
    type: "email",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => "[REDACTED_EMAIL]",
  },
];

const QUOTED_LITERAL_PATTERN =
  /("([^"\\\r\n]|\\.)*"|'([^'\\\r\n]|\\.)*'|`([^`\\\r\n]|\\.)*`)/g;

/**
 * Computes Shannon entropy (bits per character) for a string.
 */
export function calculateEntropy(str: string): number {
  if (!str || str.length === 0) {
    return 0;
  }

  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }

  const len = str.length;
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

function shouldSkipEntropyCheck(value: string): boolean {
  const trimmed = value.trim();

  // Already redacted tag
  if (/\[REDACTED_[A-Z0-9_]+\]/.test(trimmed)) {
    return true;
  }

  // URLs (http, https, ws, wss, ftp, mailto, file, db schemes)
  if (/^(?:[a-z][a-z0-9+.-]*:\/\/|mailto:)/i.test(trimmed)) {
    return true;
  }

  // Relative, home, Windows drive, or structured POSIX file paths (avoid skipping Base64 secrets with '/')
  if (/^(?:\.\.?[\\/]|~[\\/]|[a-zA-Z]:[\\/])/.test(trimmed)) {
    return true;
  }
  if (/^\/(?:[a-z0-9._-]+\/)*[a-z0-9._-]+$/i.test(trimmed)) {
    return true;
  }
  if (
    /^(?:[a-z0-9._-]+\/)+[a-z0-9._-]+\.[a-z0-9]{1,8}$/i.test(trimmed) &&
    !/[+=]/.test(trimmed)
  ) {
    return true;
  }

  return false;
}

/**
 * Applies deterministic regex secret/PII scrubbing followed by a Shannon entropy
 * sweep on remaining quoted literals of length >= 20.
 */
export function redactText(input: string): RedactionResult {
  if (typeof input !== "string" || input.length === 0) {
    return { redactedText: input ?? "", redactionsApplied: [] };
  }

  let current = input;
  const counts = new Map<string, number>();

  for (const rule of REGEX_REDACTION_RULES) {
    let matchCount = 0;
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    current = current.replace(regex, (...args: unknown[]) => {
      matchCount++;
      const strArgs = args.filter((a): a is string => typeof a === "string");
      return rule.replace(...strArgs);
    });

    if (matchCount > 0) {
      counts.set(rule.type, (counts.get(rule.type) ?? 0) + matchCount);
    }
  }

  let highEntropyCount = 0;
  current = current.replace(QUOTED_LITERAL_PATTERN, (fullLiteral: string) => {
    const quote = fullLiteral[0];
    const inner = fullLiteral.slice(1, -1);

    if (inner.length < HIGH_ENTROPY_MIN_LENGTH || shouldSkipEntropyCheck(inner)) {
      return fullLiteral;
    }

    if (calculateEntropy(inner) >= HIGH_ENTROPY_THRESHOLD) {
      highEntropyCount++;
      return `${quote}[REDACTED_HIGH_ENTROPY]${quote}`;
    }

    return fullLiteral;
  });

  if (highEntropyCount > 0) {
    counts.set("high_entropy", (counts.get("high_entropy") ?? 0) + highEntropyCount);
  }

  const redactionsApplied = Array.from(counts.entries()).map(([type, count]) => ({
    type,
    count,
  }));

  return { redactedText: current, redactionsApplied };
}

function isValidScanner(value: unknown): value is ToolName {
  return value === "trivy" || value === "semgrep" || value === "gitleaks";
}

function resolveScanner(issue: RedactorIssueInput): ToolName {
  const raw = issue.scanner ?? issue.occurrences?.[0]?.scanner;
  const normalized = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (isValidScanner(normalized)) {
    return normalized;
  }
  throw new Error(
    `Invalid or missing scanner "${String(raw)}" on issue passed to buildRedactedContext.`
  );
}

function resolveIssueId(issue: RedactorIssueInput): string {
  const candidate =
    issue.issueId ?? issue.id ?? issue.issueFingerprint ?? issue.fingerprint;
  if (typeof candidate === "string" && candidate.trim().length > 0) {
    return candidate.trim();
  }
  return "unknown-issue";
}

function toPositiveIntOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value > 0
    ? value
    : null;
}

function resolvePrimaryFields(issue: RedactorIssueInput) {
  const occ = issue.occurrences?.[0];
  const scanner = resolveScanner(issue);
  const ruleId = issue.ruleId ?? issue.rule_id ?? occ?.ruleId ?? occ?.rule_id ?? null;
  const filePathRaw =
    issue.filePath ?? issue.file_path ?? occ?.filePath ?? occ?.file_path ?? "";
  const filePath = typeof filePathRaw === "string" ? filePathRaw.trim() : "";
  const startLine = toPositiveIntOrNull(
    issue.startLine ?? issue.start_line ?? occ?.startLine ?? occ?.start_line
  );
  const endLine = toPositiveIntOrNull(
    issue.endLine ?? issue.end_line ?? occ?.endLine ?? occ?.end_line
  );

  return {
    issueId: resolveIssueId(issue),
    scanner,
    ruleId: typeof ruleId === "string" && ruleId.trim().length > 0 ? ruleId.trim() : null,
    filePath,
    startLine,
    endLine,
  };
}

/**
 * Extracts a 1-indexed line-numbered source snippet around [startLine..endLine]
 * with +/- `padding` lines, clamping bounds safely to `1..lines.length`.
 */
export function sliceSourceWindow(
  fileContent: string,
  startLine: number,
  endLine: number,
  padding: number = DEFAULT_WINDOW_PADDING
): string {
  if (typeof fileContent !== "string" || fileContent.length === 0) {
    return "";
  }

  const lines = fileContent.replace(/\r\n?/g, "\n").split("\n");
  const totalLines = lines.length;
  if (totalLines === 0) {
    return "";
  }

  const safePadding =
    Number.isFinite(padding) && padding >= 0
      ? Math.floor(padding)
      : DEFAULT_WINDOW_PADDING;

  const rawStart = Number.isFinite(startLine) ? Math.floor(startLine) : 1;
  const rawEnd = Number.isFinite(endLine) ? Math.floor(endLine) : rawStart;

  const normalizedStart = Math.min(rawStart, rawEnd);
  const normalizedEnd = Math.max(rawStart, rawEnd);

  const clampedStart = Math.max(1, Math.min(totalLines, normalizedStart));
  const clampedEnd = Math.max(clampedStart, Math.min(totalLines, normalizedEnd));

  const fromLine = Math.max(1, clampedStart - safePadding);
  const toLine = Math.min(totalLines, clampedEnd + safePadding);

  const lineWidth = String(toLine).length;
  const output: string[] = [];
  for (let lineNum = fromLine; lineNum <= toLine; lineNum++) {
    output.push(`${String(lineNum).padStart(lineWidth, " ")} | ${lines[lineNum - 1]}`);
  }

  return output.join("\n");
}

function resolveSafeRepoFilePath(repoRoot: string, filePath: string): string {
  if (!repoRoot || !repoRoot.trim()) {
    throw new Error("Invalid repoRoot: non-empty path is required.");
  }
  if (!filePath || filePath === "unknown") {
    throw new Error("Invalid issue filePath: cannot slice context for unknown file.");
  }

  const resolvedRoot = path.resolve(repoRoot);
  const joinedPath = path.join(resolvedRoot, filePath);
  const resolvedTarget = path.resolve(joinedPath);
  const relative = path.relative(resolvedRoot, resolvedTarget);

  if (
    relative === "" ||
    relative.startsWith("..") ||
    path.isAbsolute(relative)
  ) {
    throw new Error(
      `Refusing to read path outside repository root: "${filePath}".`
    );
  }

  return resolvedTarget;
}

/**
 * Builds a bounded, secret-scrubbed prompt context from a deduplicated finding or
 * security.issues record. Immediately blocks all Gitleaks secret findings from LLM calls.
 */
export async function buildRedactedContext(
  issue: RedactorIssueInput,
  repoRoot: string
): Promise<RedactedPromptContext> {
  if (!issue || typeof issue !== "object") {
    throw new TypeError("Invalid issue input: expected an object.");
  }

  const { issueId, scanner, ruleId, filePath, startLine, endLine } =
    resolvePrimaryFields(issue);

  if (scanner === "gitleaks") {
    return {
      issueId,
      scanner,
      ruleId,
      filePath,
      startLine,
      endLine,
      blocked: true,
      blockReason: GITLEAKS_BLOCK_REASON,
      redactedSnippet: "",
      redactionsApplied: [],
    };
  }

  const targetFile = resolveSafeRepoFilePath(repoRoot, filePath);
  const fileContent = await readFile(targetFile, "utf8");

  const effectiveStart = startLine ?? 1;
  const effectiveEnd = endLine ?? effectiveStart;
  const rawWindow = sliceSourceWindow(
    fileContent,
    effectiveStart,
    effectiveEnd,
    DEFAULT_WINDOW_PADDING
  );

  const { redactedText, redactionsApplied } = redactText(rawWindow);

  return {
    issueId,
    scanner,
    ruleId,
    filePath,
    startLine,
    endLine,
    blocked: false,
    redactedSnippet: redactedText,
    redactionsApplied,
  };
}

export const DEFAULT_DEDUP_JSON_PATH =
  "./packages/core/results/deduplicated-findings.json";

export interface RedactedIssueSummary {
  issueId: string;
  scanner: string;
  filePath: string;
  blocked: boolean;
  blockReason?: string;
  redactionsApplied: { type: string; count: number }[];
  error?: string;
}

export interface RedactDeduplicatedOptions {
  /** Suppress console output when invoked from automated tests. */
  silent?: boolean;
}

function extractIssuesFromDedupPayload(parsed: unknown): RedactorIssueInput[] {
  if (Array.isArray(parsed)) {
    return parsed as RedactorIssueInput[];
  }
  if (parsed && typeof parsed === "object") {
    const obj = parsed as {
      uniqueFindings?: unknown;
      issues?: unknown;
    };
    if (Array.isArray(obj.uniqueFindings)) {
      return obj.uniqueFindings as RedactorIssueInput[];
    }
    if (Array.isArray(obj.issues)) {
      return obj.issues as RedactorIssueInput[];
    }
  }
  throw new Error(
    "Invalid deduplicated findings JSON: expected an array or { uniqueFindings / issues } object."
  );
}

/**
 * Reads deduplicated issues in read-only mode, runs buildRedactedContext() on each
 * unique issue, and returns/prints a safe metadata summary (no raw snippets or secrets).
 */
export async function redactDeduplicatedIssues(
  dedupJsonPath: string = DEFAULT_DEDUP_JSON_PATH,
  repoRoot: string = process.cwd(),
  options: RedactDeduplicatedOptions = {}
): Promise<RedactedIssueSummary[]> {
  const resolvedJsonPath = path.resolve(dedupJsonPath);
  const rawJson = await readFile(resolvedJsonPath, "utf8");
  const parsed: unknown = JSON.parse(rawJson);
  const issues = extractIssuesFromDedupPayload(parsed);

  const summaries: RedactedIssueSummary[] = [];

  for (const issue of issues) {
    const fields = resolvePrimaryFields(issue);
    try {
      const ctx = await buildRedactedContext(issue, repoRoot);
      summaries.push({
        issueId: ctx.issueId,
        scanner: ctx.scanner,
        filePath: ctx.filePath,
        blocked: ctx.blocked,
        ...(ctx.blockReason ? { blockReason: ctx.blockReason } : {}),
        redactionsApplied: ctx.redactionsApplied,
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to build redacted context";
      summaries.push({
        issueId: fields.issueId,
        scanner: fields.scanner,
        filePath: fields.filePath,
        blocked: true,
        redactionsApplied: [],
        error: message,
      });
    }
  }

  if (!options.silent) {
    console.log(JSON.stringify(summaries, null, 2));
  }

  return summaries;
}
