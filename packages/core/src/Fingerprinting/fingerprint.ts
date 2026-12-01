import type { NormalizedFinding } from "../Normalization/normalize.js";
import {
  extractPackageName,
  normalizeFingerprintValue,
  sha256Json,
} from "./canonicalize.js";
import type {
  FingerprintedFinding,
  SafeFingerprintedFinding,
} from "./types.js";

export type { FingerprintedFinding, SafeFingerprintedFinding } from "./types.js";

/**
 * Generates a deterministic code-level SHA-256 fingerprint (Schema "rs-code-v1").
 * Explicitly discards raw SARIF partialFingerprints / commit SHAs.
 */
export function generateCodeFingerprint(
  finding: NormalizedFinding
): string | null {
  const normalizedFilePath = normalizeFingerprintValue(finding.filePath);

  if (!normalizedFilePath || normalizedFilePath === "unknown") {
    return null;
  }

  if (finding.scanner === "trivy") {
    const normalizedPackageName = extractPackageName(finding.evidence?.message);
    if (normalizedPackageName) {
      return sha256Json([
        "rs-code-v1",
        "package",
        normalizedFilePath,
        normalizedPackageName,
      ]);
    }

    // Fallback for Trivy IaC / Dockerfile / config findings where Package: is absent.
    const normalizedNormalizedTitle = normalizeFingerprintValue(
      finding.normalizedTitle || finding.title
    );
    return sha256Json([
      "rs-code-v1",
      "iac-resource",
      normalizedFilePath,
      normalizedNormalizedTitle,
    ]);
  }

  // Explicitly discard raw SARIF partialFingerprints / commit SHAs for Semgrep & Gitleaks.
  return null;
}

/**
 * Generates a deterministic issue-level SHA-256 fingerprint (Schema "rs-issue-v1")
 * that survives routine line shifts and never hashes raw secrets or commit metadata.
 */
export function generateIssueFingerprint(
  finding: NormalizedFinding,
  codeFingerprint?: string | null
): string {
  const resolvedCodeFingerprint =
    codeFingerprint === undefined
      ? generateCodeFingerprint(finding)
      : codeFingerprint;

  const trimmedRuleId = finding.ruleId?.trim() ?? "";
  const hasKnownRule =
    trimmedRuleId.length > 0 && trimmedRuleId.toLowerCase() !== "unknown-rule";
  const canonicalRuleId = hasKnownRule
    ? trimmedRuleId.toUpperCase()
    : "UNKNOWN-RULE";

  const normalizedFilePath = normalizeFingerprintValue(finding.filePath);
  const normalizedNormalizedTitle = normalizeFingerprintValue(
    finding.normalizedTitle || finding.title
  );

  if (finding.scanner === "trivy") {
    return sha256Json([
      "rs-issue-v1",
      "trivy",
      canonicalRuleId,
      resolvedCodeFingerprint,
      !hasKnownRule ? normalizedNormalizedTitle : null,
    ]);
  }

  if (finding.scanner === "semgrep") {
    return sha256Json([
      "rs-issue-v1",
      "semgrep",
      canonicalRuleId,
      normalizedFilePath,
      normalizedNormalizedTitle,
    ]);
  }

  if (finding.scanner === "gitleaks") {
    return sha256Json([
      "rs-issue-v1",
      "gitleaks",
      canonicalRuleId,
      normalizedFilePath,
      normalizedNormalizedTitle,
    ]);
  }

  return sha256Json([
    "rs-issue-v1",
    finding.scanner,
    canonicalRuleId,
    normalizedFilePath,
    normalizedNormalizedTitle,
  ]);
}

/**
 * Strips raw evidence (including potential secrets) while preserving location coordinates
 * required by Phase 3 Deduplication and Database occurrence persistence.
 */
export function toSafeFingerprintedFinding(
  finding: FingerprintedFinding
): SafeFingerprintedFinding {
  return {
    repoId: finding.repoId,
    scanner: finding.scanner,
    ruleId: finding.ruleId,
    title: finding.title,
    normalizedTitle: finding.normalizedTitle,
    severity: finding.severity,
    filePath: finding.filePath,
    startLine: finding.startLine,
    endLine: finding.endLine,
    startColumn: finding.startColumn,
    endColumn: finding.endColumn,
    codeFingerprint: finding.codeFingerprint,
    issueFingerprint: finding.issueFingerprint,
  };
}

/**
 * Enriches a normalized finding with deterministic codeFingerprint and issueFingerprint values.
 */
export function fingerprintFinding(
  finding: NormalizedFinding
): FingerprintedFinding {
  const codeFingerprint = generateCodeFingerprint(finding);

  return {
    ...finding,
    codeFingerprint,
    issueFingerprint: generateIssueFingerprint(finding, codeFingerprint),
  };
}
