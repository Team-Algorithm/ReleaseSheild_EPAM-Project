import { mkdirSync, writeFileSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  normalizeTitle,
  type FindingEvidence,
  type NormalizedFinding,
  type NormalizedLocation,
  type NormalizedScanner,
  type NormalizedSeverity,
  type PackageMetadata,
} from "../Normalization/normalize.js";
import {
  sanitizePropertiesForScanner,
  sanitizeScannerEvidence,
} from "../Normalization/evidence-sanitizer.js";
import type { FingerprintedFinding } from "../Fingerprinting/types.js";
import { generateIssueFingerprint } from "../Fingerprinting/fingerprint.js";

export type { FingerprintedFinding } from "../Fingerprinting/types.js";

export const DEFAULT_DEDUPLICATED_OUTPUT_PATH =
  "./packages/core/results/deduplicated-findings.json";

/**
 * Represents one observed occurrence of an underlying security Issue.
 * Occurrence-specific attributes (line/column, observed severity, scan reference)
 * live here rather than in the stable issue identity.
 */
export interface IssueOccurrence {
  /** Repository identity (`repoId`) where this occurrence was observed. */
  repoId?: string;
  /** ReleaseShield issue fingerprint linking this occurrence to its parent Issue. */
  issueFingerprint?: string;
  scanner: NormalizedScanner;
  ruleId: string | null;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
  /** All normalized locations when a SARIF result references multiple locations. */
  locations?: NormalizedLocation[];
  severity: NormalizedSeverity;
  codeFingerprint: string | null;
  /** Secret-safe evidence (`null` when unavailable or stripped for secret safety). */
  evidence: FindingEvidence | null;
  /** Optional scan/execution reference (metadata only; never hashed). */
  scanRef?: string | null;
}

/** Backward-compatible alias for IssueOccurrence. */
export type IssueOccurrenceInput = IssueOccurrence;

/**
 * Represents a unique underlying security issue within a repository,
 * keyed by `(repoId, fingerprint)` (`issueFingerprint`).
 */
export interface Issue {
  repoId: string;
  fingerprint: string; // maps to security.issues.fingerprint
  title: string;
  /** Normalized slug title (populated when available). */
  normalizedTitle?: string;
  severity: NormalizedSeverity;
  /** Primary scanner observed on the representative occurrence. */
  scanner?: NormalizedScanner;
  /** Rule ID from the representative occurrence, or `null`. */
  ruleId?: string | null;
  /** Primary repository-relative POSIX file path. */
  filePath?: string;
  /** ReleaseShield code/dependency fingerprint from the representative occurrence, or `null`. */
  codeFingerprint?: string | null;
  /** Total number of preserved occurrences (`>= 1`). */
  occurrenceCount?: number;
  /** Number of duplicate occurrences merged into this issue (`occurrenceCount - 1`). */
  duplicateCount?: number;
  /** Safe structured metadata (package info, rule tags, fingerprint diagnostics). */
  metadata?: Record<string, unknown>;
  occurrences: IssueOccurrence[];
}

/** Backward-compatible alias for Issue. */
export type DeduplicatedIssue = Issue;

export interface DeduplicationResult {
  uniqueFindings: FingerprintedFinding[];
  duplicateFindings: FingerprintedFinding[];
  issues: DeduplicatedIssue[];
  totalInput: number;
  duplicatesRemoved: number;
}

/** Derived deduplication accounting metrics verifying occurrence preservation. */
export interface DeduplicationStatistics {
  totalFindings: number;
  uniqueIssues: number;
  totalOccurrences: number;
  duplicatesRemoved: number;
}

/**
 * Computes Phase 9 deduplication statistics from a `DeduplicationResult`
 * without altering the core `DeduplicationResult` shape.
 */
export function computeDeduplicationStatistics(
  result: DeduplicationResult
): DeduplicationStatistics {
  const totalFindings = result.totalInput;
  const uniqueIssues = result.issues.length;
  const totalOccurrences = result.issues.reduce(
    (sum, issue) => sum + issue.occurrences.length,
    0
  );
  const duplicatesRemoved = totalFindings - uniqueIssues;
  return {
    totalFindings,
    uniqueIssues,
    totalOccurrences,
    duplicatesRemoved,
  };
}

const SEVERITY_RANK: Record<NormalizedSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  unknown: 0,
};

/**
 * Normalizes a severity value to a valid lowercase NormalizedSeverity.
 * Falls back to "unknown" for unrecognized or missing values.
 */
export function normalizeSeverity(
  severity: string | null | undefined
): NormalizedSeverity {
  if (typeof severity !== "string") {
    return "unknown";
  }
  const lower = severity.trim().toLowerCase() as NormalizedSeverity;
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, lower)
    ? lower
    : "unknown";
}

function higherSeverity(
  a: NormalizedSeverity,
  b: NormalizedSeverity
): NormalizedSeverity {
  const normA = normalizeSeverity(a);
  const normB = normalizeSeverity(b);
  return SEVERITY_RANK[normB] > SEVERITY_RANK[normA] ? normB : normA;
}

/**
 * Builds an unambiguous, collision-safe repository-scoped composite key.
 * JSON tuple encoding prevents delimiter collisions even when repoId contains "::" or special characters.
 */
export function buildRepoScopedKey(repoId: string, fingerprint: string): string {
  return JSON.stringify([repoId, fingerprint]);
}

function resolveRepoId(repoId: string | null | undefined): string {
  if (typeof repoId !== "string") {
    return "unknown-repo";
  }
  const trimmed = repoId.trim();
  return trimmed.length > 0 ? trimmed : "unknown-repo";
}

function cloneLocations(
  locations: readonly NormalizedLocation[] | undefined
): NormalizedLocation[] | undefined {
  if (!Array.isArray(locations)) {
    return undefined;
  }
  return locations.map((loc) => ({ ...loc }));
}

function clonePackageMetadata(
  pkg: PackageMetadata | null | undefined
): PackageMetadata | null | undefined {
  if (pkg === undefined) return undefined;
  if (pkg === null) return null;
  return { ...pkg };
}

function cloneEvidence(
  evidence: FindingEvidence | null | undefined
): FindingEvidence | undefined {
  if (!evidence) {
    return undefined;
  }
  return {
    ...evidence,
    ...(evidence.tags ? { tags: [...evidence.tags] } : {}),
    ...(evidence.properties ? { properties: { ...evidence.properties } } : {}),
    ...(evidence.fingerprints
      ? { fingerprints: { ...evidence.fingerprints } }
      : {}),
  };
}

function cloneSafeEvidence(
  raw: FingerprintedFinding
): FindingEvidence | null | undefined {
  if (raw.evidence === undefined) {
    return undefined;
  }
  if (raw.evidence === null) {
    return null;
  }
  return sanitizeScannerEvidence(raw.scanner, raw.evidence, {
    ruleId: raw.ruleId,
    filePath: raw.filePath,
    normalizedTitle: raw.normalizedTitle,
    packageMetadata: raw.packageMetadata,
    ruleMetadata: raw.ruleMetadata,
  });
}

function cloneSafeSarifProperties(
  raw: FingerprintedFinding
): Record<string, unknown> | undefined {
  if (!raw.sarifProperties) {
    return undefined;
  }
  return sanitizePropertiesForScanner(raw.scanner, raw.sarifProperties);
}

const INVALID_FINGERPRINT_SENTINELS = new Set([
  "null",
  "undefined",
  "none",
  "n/a",
]);

function isMissingOrInvalidFingerprint(value: unknown): boolean {
  if (typeof value !== "string") {
    return true;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return true;
  }
  return INVALID_FINGERPRINT_SENTINELS.has(trimmed.toLowerCase());
}

function hasUsableFallbackIdentity(raw: FingerprintedFinding): boolean {
  const hasRuleId =
    typeof raw.ruleId === "string" && raw.ruleId.trim().length > 0;
  const hasKnownFilePath =
    typeof raw.filePath === "string" &&
    raw.filePath.trim().length > 0 &&
    raw.filePath.trim().toLowerCase() !== "unknown";
  const pkg = raw.packageMetadata;
  const hasPackageIdentity = Boolean(pkg?.purl?.trim() || pkg?.name?.trim());
  const hasCodeFingerprint = !isMissingOrInvalidFingerprint(raw.codeFingerprint);
  return (
    hasRuleId || hasKnownFilePath || hasPackageIdentity || hasCodeFingerprint
  );
}

function resolveIssueFingerprint(
  raw: FingerprintedFinding,
  index: number
): string {
  if (!isMissingOrInvalidFingerprint(raw.issueFingerprint)) {
    return raw.issueFingerprint.trim();
  }

  // Findings without a valid issueFingerprint AND without usable identifying
  // metadata must never silently collapse into a shared fallback bucket.
  if (!hasUsableFallbackIdentity(raw)) {
    return `unavailable:finding:${index}`;
  }

  const title =
    typeof raw.title === "string" && raw.title.trim().length > 0
      ? raw.title.trim()
      : "Untitled Finding";
  const normalizedSlug =
    typeof raw.normalizedTitle === "string" &&
    raw.normalizedTitle.trim().length > 0
      ? raw.normalizedTitle
      : normalizeTitle(title);

  const safeEvidence = cloneSafeEvidence(raw);
  const safeFinding: NormalizedFinding = {
    repoId: resolveRepoId(raw.repoId),
    scanner: raw.scanner,
    ruleId: raw.ruleId ?? null,
    title,
    normalizedTitle: normalizedSlug,
    severity: normalizeSeverity(raw.severity),
    filePath:
      typeof raw.filePath === "string" && raw.filePath.trim().length > 0
        ? raw.filePath
        : "unknown",
    startLine: raw.startLine ?? null,
    endLine: raw.endLine ?? null,
    startColumn: raw.startColumn ?? null,
    endColumn: raw.endColumn ?? null,
    ...(raw.locations ? { locations: cloneLocations(raw.locations) } : {}),
    codeFingerprint: raw.codeFingerprint ?? null,
    ...(raw.packageMetadata !== undefined
      ? { packageMetadata: clonePackageMetadata(raw.packageMetadata) }
      : {}),
    ...(raw.ruleMetadata ? { ruleMetadata: { ...raw.ruleMetadata } } : {}),
    ...(raw.sarifProperties
      ? { sarifProperties: { ...raw.sarifProperties } }
      : {}),
    evidence: {
      ...(safeEvidence ?? {}),
      message: safeEvidence?.message ?? title,
    },
  };

  return generateIssueFingerprint(safeFinding);
}

function buildSafeIssueMetadata(
  finding: FingerprintedFinding
): Record<string, unknown> | undefined {
  const metadata: Record<string, unknown> = {};

  if (finding.fingerprintVersion !== undefined) {
    metadata.fingerprintVersion = finding.fingerprintVersion;
  }
  if (finding.codeFingerprintStatus !== undefined) {
    metadata.codeFingerprintStatus = finding.codeFingerprintStatus;
  }
  if (finding.codeFingerprintSource !== undefined) {
    metadata.codeFingerprintSource = finding.codeFingerprintSource;
  }
  if (finding.issueFingerprintStatus !== undefined) {
    metadata.issueFingerprintStatus = finding.issueFingerprintStatus;
  }
  if (finding.fingerprintDiagnostics !== undefined) {
    metadata.fingerprintDiagnostics = { ...finding.fingerprintDiagnostics };
  }
  if (finding.packageMetadata !== undefined) {
    metadata.packageMetadata = clonePackageMetadata(finding.packageMetadata);
  }
  if (finding.ruleMetadata !== undefined) {
    metadata.ruleMetadata = finding.ruleMetadata
      ? {
          ...finding.ruleMetadata,
          ...(Array.isArray(finding.ruleMetadata.tags)
            ? { tags: [...finding.ruleMetadata.tags] }
            : {}),
        }
      : null;
  }

  return Object.keys(metadata).length > 0 ? metadata : undefined;
}

function toOccurrence(f: FingerprintedFinding): IssueOccurrenceInput {
  return {
    scanner: f.scanner,
    ruleId: f.ruleId ?? null,
    filePath: f.filePath,
    startLine: f.startLine ?? null,
    endLine: f.endLine ?? null,
    startColumn: f.startColumn ?? null,
    endColumn: f.endColumn ?? null,
    ...(Array.isArray(f.locations)
      ? { locations: cloneLocations(f.locations) }
      : {}),
    severity: normalizeSeverity(f.severity),
    codeFingerprint: f.codeFingerprint ?? null,
    evidence: cloneSafeEvidence(f) ?? null,
    ...(f.scanRef !== undefined ? { scanRef: f.scanRef } : {}),
  };
}

/**
 * Layer 1 (In-Memory): Repository-scoped exact deduplication & segregation.
 * Composite key: JSON tuple `[repoId, issueFingerprint]`.
 */
export function deduplicateWithStats(
  findings: readonly FingerprintedFinding[]
): DeduplicationResult {
  if (!Array.isArray(findings)) {
    throw new TypeError("Invalid findings input: expected an array.");
  }

  const issueMap = new Map<string, DeduplicatedIssue>();
  const uniqueFindings: FingerprintedFinding[] = [];
  const duplicateFindings: FingerprintedFinding[] = [];

  for (let index = 0; index < findings.length; index++) {
    const raw = findings[index];
    if (!raw || typeof raw !== "object") {
      throw new TypeError(
        "Invalid finding entry: expected each finding to be an object."
      );
    }

    const repoId = resolveRepoId(raw.repoId);
    const fp = resolveIssueFingerprint(raw, index);
    const severity = normalizeSeverity(raw.severity);
    const clonedLocations = cloneLocations(raw.locations);
    const clonedPkg = clonePackageMetadata(raw.packageMetadata);
    const clonedEvidence = cloneSafeEvidence(raw);
    const clonedSarifProps = cloneSafeSarifProperties(raw);

    const finding: FingerprintedFinding = {
      ...raw,
      repoId,
      severity,
      issueFingerprint: fp,
      ...(clonedLocations !== undefined ? { locations: clonedLocations } : {}),
      ...(clonedPkg !== undefined ? { packageMetadata: clonedPkg } : {}),
      ...(clonedSarifProps !== undefined
        ? { sarifProperties: clonedSarifProps }
        : raw.sarifProperties !== undefined
          ? { sarifProperties: undefined }
          : {}),
      ...(raw.evidence !== undefined ? { evidence: clonedEvidence } : {}),
    };

    const repoAwareKey = buildRepoScopedKey(repoId, fp);
    const existingIssue = issueMap.get(repoAwareKey);
    const occurrence = toOccurrence(finding);

    if (!existingIssue) {
      const normalizedSlug =
        typeof finding.normalizedTitle === "string" &&
        finding.normalizedTitle.trim().length > 0
          ? finding.normalizedTitle
          : normalizeTitle(finding.title);
      const safeMetadata = buildSafeIssueMetadata(finding);
      issueMap.set(repoAwareKey, {
        repoId,
        fingerprint: fp,
        title: finding.title,
        normalizedTitle: normalizedSlug,
        severity,
        scanner: finding.scanner,
        ruleId: finding.ruleId ?? null,
        filePath: finding.filePath,
        codeFingerprint: finding.codeFingerprint ?? null,
        occurrenceCount: 1,
        duplicateCount: 0,
        ...(safeMetadata ? { metadata: safeMetadata } : {}),
        occurrences: [occurrence],
      });
      uniqueFindings.push(finding);
    } else {
      existingIssue.severity = higherSeverity(existingIssue.severity, severity);
      existingIssue.occurrences.push(occurrence);
      existingIssue.occurrenceCount = existingIssue.occurrences.length;
      existingIssue.duplicateCount = existingIssue.occurrences.length - 1;
      duplicateFindings.push(finding);
    }
  }

  return {
    uniqueFindings,
    duplicateFindings,
    issues: Array.from(issueMap.values()),
    totalInput: findings.length,
    duplicatesRemoved: duplicateFindings.length,
  };
}

export function deduplicateFindings(
  findings: readonly FingerprintedFinding[]
): FingerprintedFinding[] {
  return deduplicateWithStats(findings).uniqueFindings;
}

function sanitizeUniqueFindingsForDisk(
  findings: readonly FingerprintedFinding[]
): FingerprintedFinding[] {
  return findings.map((f) => {
    const safeEvidence = cloneSafeEvidence(f);
    const safeSarifProps = cloneSafeSarifProperties(f);
    return {
      ...f,
      ...(safeSarifProps !== undefined
        ? { sarifProperties: safeSarifProps }
        : f.sarifProperties !== undefined
          ? { sarifProperties: undefined }
          : {}),
      ...(f.evidence !== undefined ? { evidence: safeEvidence } : {}),
    };
  });
}

export async function writeDeduplicatedFindings(
  outputPath: string = DEFAULT_DEDUPLICATED_OUTPUT_PATH,
  result: DeduplicationResult | readonly FingerprintedFinding[]
): Promise<string> {
  const resolved = path.resolve(outputPath);
  await mkdir(path.dirname(resolved), { recursive: true });
  const rawUniqueFindings: readonly FingerprintedFinding[] = Array.isArray(result)
    ? result
    : (result as DeduplicationResult).uniqueFindings;
  const uniqueFindings = sanitizeUniqueFindingsForDisk(rawUniqueFindings);
  await writeFile(
    resolved,
    `${JSON.stringify(uniqueFindings, null, 2)}\n`,
    "utf8"
  );
  return outputPath;
}

export function writeDeduplicatedFindingsSync(
  outputPath: string = DEFAULT_DEDUPLICATED_OUTPUT_PATH,
  result: DeduplicationResult | readonly FingerprintedFinding[]
): string {
  const resolved = path.resolve(outputPath);
  mkdirSync(path.dirname(resolved), { recursive: true });
  const rawUniqueFindings: readonly FingerprintedFinding[] = Array.isArray(result)
    ? result
    : (result as DeduplicationResult).uniqueFindings;
  const uniqueFindings = sanitizeUniqueFindingsForDisk(rawUniqueFindings);
  writeFileSync(
    resolved,
    `${JSON.stringify(uniqueFindings, null, 2)}\n`,
    "utf8"
  );
  return outputPath;
}
