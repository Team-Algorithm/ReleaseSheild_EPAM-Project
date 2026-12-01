import type { NormalizedFinding } from "../Normalization/normalize.js";
import {
  sanitizePropertiesForScanner,
  sanitizeScannerEvidence,
} from "../Normalization/evidence-sanitizer.js";
import { ScanAstCache } from "./ast/ast-cache.js";
import {
  FINGERPRINT_SCHEMA_VERSION,
  hashIssuePayload,
  normalizeIdentifierForFingerprint,
  normalizePathForFingerprint,
  normalizeRuleIdForFingerprint,
} from "./canonicalize.js";
import { fingerprintSemgrepFinding } from "./strategies/semgrep.js";
import { fingerprintTrivyFinding } from "./strategies/trivy.js";
import {
  fingerprintGitleaksFinding,
  sanitizeGitleaksEvidence,
} from "./strategies/gitleaks.js";
import type {
  CodeFingerprintSource,
  FingerprintOptions,
  FingerprintStatus,
  FingerprintedFinding,
  SafeFingerprintedFinding,
} from "./types.js";

export type { FingerprintedFinding, SafeFingerprintedFinding } from "./types.js";

/**
 * Generates a deterministic code-level SHA-256 fingerprint (domain `"rs-code-v2"`).
 * Explicitly discards raw SARIF `scannerFingerprints` / `partialFingerprints` / commit SHAs.
 */
export function generateCodeFingerprint(
  finding: NormalizedFinding,
  options?: FingerprintOptions
): string | null {
  if (finding.scanner === "semgrep") {
    return fingerprintSemgrepFinding(finding, options).codeFingerprint;
  }

  if (finding.scanner === "trivy") {
    return fingerprintTrivyFinding(finding).codeFingerprint;
  }

  if (finding.scanner === "gitleaks") {
    return fingerprintGitleaksFinding(finding).codeFingerprint;
  }

  // Raw SARIF partialFingerprints / commit SHAs are never used as codeFingerprint.
  return null;
}

/**
 * Generates a deterministic issue-level SHA-256 fingerprint (domain `"rs-issue-v2"`)
 * that survives routine line shifts, excludes severity/timestamps, and never hashes raw secrets or commit metadata.
 */
export function generateIssueFingerprint(
  finding: NormalizedFinding,
  codeFingerprint?: string | null,
  options?: FingerprintOptions
): string {
  if (finding.scanner === "semgrep" && codeFingerprint === undefined) {
    return fingerprintSemgrepFinding(finding, options).issueFingerprint;
  }

  if (finding.scanner === "trivy" && codeFingerprint === undefined) {
    return fingerprintTrivyFinding(finding).issueFingerprint;
  }

  if (finding.scanner === "gitleaks") {
    return fingerprintGitleaksFinding(finding).issueFingerprint;
  }

  const resolvedCodeFingerprint =
    codeFingerprint === undefined
      ? generateCodeFingerprint(finding, options)
      : codeFingerprint;

  const canonicalRuleId = normalizeRuleIdForFingerprint(finding.ruleId);
  const hasKnownRule = canonicalRuleId !== "UNKNOWN-RULE";
  const filePath = normalizePathForFingerprint(finding.filePath);
  const titleSlug = normalizeIdentifierForFingerprint(
    finding.normalizedTitle || finding.title
  );

  if (finding.scanner === "trivy") {
    return hashIssuePayload({
      scanner: "trivy",
      ruleId: canonicalRuleId,
      filePath,
      codeFingerprint: resolvedCodeFingerprint,
      fallbackTitle: !hasKnownRule || !resolvedCodeFingerprint ? titleSlug : null,
    });
  }

  if (finding.scanner === "semgrep" && resolvedCodeFingerprint) {
    return hashIssuePayload({
      scanner: "semgrep",
      ruleId: canonicalRuleId,
      filePath,
      codeFingerprint: resolvedCodeFingerprint,
      fallbackTitle: !hasKnownRule ? titleSlug : null,
    });
  }

  return hashIssuePayload({
    scanner: finding.scanner,
    ruleId: canonicalRuleId,
    filePath,
    title: titleSlug,
  });
}

function resolveCodeFingerprintMeta(
  _finding: NormalizedFinding,
  codeFingerprint: string | null
): { status: FingerprintStatus; source: CodeFingerprintSource } {
  if (!codeFingerprint) {
    return { status: "unavailable", source: "unavailable" };
  }
  return { status: "generated", source: "ast" };
}

/**
 * Strips raw evidence (including potential secrets) while preserving location coordinates
 * and fingerprint metadata required by Phase 3 Deduplication and Database occurrence persistence.
 */
export function toSafeFingerprintedFinding(
  finding: FingerprintedFinding
): SafeFingerprintedFinding {
  const { evidence: _omittedEvidence, ...safeRest } = finding;
  return safeRest;
}

/**
 * Enriches a normalized finding with deterministic `rs-v2` codeFingerprint and issueFingerprint values,
 * using explicit fingerprinting context (`repoRoot`, `astCache`) when available.
 * Does not mutate the input `NormalizedFinding`.
 */
export function fingerprintFindingWithOptions(
  finding: NormalizedFinding,
  options: FingerprintOptions = {}
): FingerprintedFinding {
  const scanRefMeta =
    options.scanRef !== undefined ? { scanRef: options.scanRef } : {};
  const sanitizedEvidence = sanitizeScannerEvidence(
    finding.scanner,
    finding.evidence,
    {
      ruleId: finding.ruleId,
      filePath: finding.filePath,
      normalizedTitle: finding.normalizedTitle,
      packageMetadata: finding.packageMetadata,
      ruleMetadata: finding.ruleMetadata,
    }
  );
  const sanitizedSarifProps = finding.sarifProperties
    ? sanitizePropertiesForScanner(finding.scanner, finding.sarifProperties)
    : undefined;
  const sarifPropsField = sanitizedSarifProps
    ? { sarifProperties: sanitizedSarifProps }
    : finding.sarifProperties !== undefined
      ? { sarifProperties: undefined }
      : {};

  if (finding.scanner === "semgrep") {
    const semgrepResult = fingerprintSemgrepFinding(finding, options);
    return {
      ...finding,
      ...sarifPropsField,
      ...scanRefMeta,
      evidence: sanitizedEvidence,
      codeFingerprint: semgrepResult.codeFingerprint,
      issueFingerprint: semgrepResult.issueFingerprint,
      fingerprintVersion: FINGERPRINT_SCHEMA_VERSION,
      codeFingerprintStatus: semgrepResult.codeFingerprintStatus,
      codeFingerprintSource: semgrepResult.codeFingerprintSource,
      issueFingerprintStatus: semgrepResult.issueFingerprintStatus,
      fingerprintDiagnostics: semgrepResult.diagnostics,
    };
  }

  if (finding.scanner === "trivy") {
    const trivyResult = fingerprintTrivyFinding(finding);
    return {
      ...finding,
      ...sarifPropsField,
      ...scanRefMeta,
      evidence: sanitizedEvidence,
      codeFingerprint: trivyResult.codeFingerprint,
      issueFingerprint: trivyResult.issueFingerprint,
      fingerprintVersion: FINGERPRINT_SCHEMA_VERSION,
      codeFingerprintStatus: trivyResult.codeFingerprintStatus,
      codeFingerprintSource: trivyResult.codeFingerprintSource,
      issueFingerprintStatus: trivyResult.issueFingerprintStatus,
      ...(Object.keys(trivyResult.diagnostics).length > 0
        ? { fingerprintDiagnostics: trivyResult.diagnostics }
        : {}),
    };
  }

  if (finding.scanner === "gitleaks") {
    const gitleaksResult = fingerprintGitleaksFinding(finding);
    return {
      ...finding,
      ...sarifPropsField,
      ...scanRefMeta,
      evidence: sanitizeGitleaksEvidence(finding),
      codeFingerprint: gitleaksResult.codeFingerprint,
      issueFingerprint: gitleaksResult.issueFingerprint,
      fingerprintVersion: FINGERPRINT_SCHEMA_VERSION,
      codeFingerprintStatus: gitleaksResult.codeFingerprintStatus,
      codeFingerprintSource: gitleaksResult.codeFingerprintSource,
      issueFingerprintStatus: gitleaksResult.issueFingerprintStatus,
      fingerprintDiagnostics: gitleaksResult.diagnostics,
    };
  }

  const codeFingerprint = generateCodeFingerprint(finding, options);
  const issueFingerprint = generateIssueFingerprint(
    finding,
    codeFingerprint,
    options
  );
  const codeMeta = resolveCodeFingerprintMeta(finding, codeFingerprint);

  return {
    ...finding,
    ...sarifPropsField,
    ...scanRefMeta,
    evidence: sanitizedEvidence,
    codeFingerprint,
    issueFingerprint,
    fingerprintVersion: FINGERPRINT_SCHEMA_VERSION,
    codeFingerprintStatus: codeMeta.status,
    codeFingerprintSource: codeMeta.source,
    issueFingerprintStatus: "generated",
  };
}

/**
 * Enriches a normalized finding with deterministic `rs-v2` codeFingerprint and issueFingerprint values.
 * Single-parameter signature preserves `.map(fingerprintFinding)` compatibility.
 */
export function fingerprintFinding(
  finding: NormalizedFinding
): FingerprintedFinding {
  return fingerprintFindingWithOptions(finding);
}

/**
 * Fingerprints a batch of normalized findings using a scan-scoped `ScanAstCache`
 * so repeated findings in the same source file share parsed ASTs without global mutable state.
 */
export function fingerprintFindings(
  findings: readonly NormalizedFinding[],
  options: FingerprintOptions = {}
): FingerprintedFinding[] {
  const astCache = options.astCache ?? new ScanAstCache();
  const resolvedOptions: FingerprintOptions = {
    ...options,
    astCache,
  };
  return findings.map((finding) =>
    fingerprintFindingWithOptions(finding, resolvedOptions)
  );
}
