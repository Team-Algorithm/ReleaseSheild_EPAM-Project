import { sanitizeScannerEvidence } from "../../Normalization/evidence-sanitizer.js";
import type {
  FindingEvidence,
  NormalizedFinding,
} from "../../Normalization/normalize.js";
import {
  hashIssuePayload,
  normalizeIdentifierForFingerprint,
  normalizePathForFingerprint,
  normalizeRuleIdForFingerprint,
} from "../canonicalize.js";
import type {
  CodeFingerprintSource,
  FingerprintDiagnostics,
  FingerprintStatus,
} from "../types.js";

export interface GitleaksFingerprintResult {
  codeFingerprint: null;
  issueFingerprint: string;
  codeFingerprintStatus: "unavailable";
  codeFingerprintSource: Extract<CodeFingerprintSource, "unavailable">;
  issueFingerprintStatus: Exclude<FingerprintStatus, "unavailable">;
  diagnostics: FingerprintDiagnostics;
}

/**
 * Produces a secret-safe copy of Gitleaks `evidence` for fingerprinted output:
 * - Unconditionally strips `snippet` (raw matched secret).
 * - Enforces the strict benign message allowlist (`SAFE_GITLEAKS_MESSAGE_RE`) or
 *   replaces unsafe/free-form messages with a safe generated summary.
 * - Filters `fingerprints` (`commitSha`, `date`) and `properties` (`tags`, `severity`,
 *   `security-severity`, `precision`) strictly, rejecting nested arbitrary objects.
 */
export function sanitizeGitleaksEvidence(
  finding: NormalizedFinding
): FindingEvidence | null {
  return sanitizeScannerEvidence("gitleaks", finding.evidence, {
    ruleId: finding.ruleId,
    filePath: finding.filePath,
    normalizedTitle: finding.normalizedTitle,
    ruleMetadata: finding.ruleMetadata,
  });
}

/**
 * Dedicated secret-safe Gitleaks fingerprinting strategy.
 *
 * Security & identity policy:
 * - Never hashes raw secret values, `evidence.snippet`, `evidence.message`, commit messages,
 *   author/email metadata, or unverified `partialFingerprints`.
 * - `codeFingerprint` is intentionally `null` (`status: "unavailable"`, `source: "unavailable"`,
 *   `fallbackReason: "secret-safety-policy"`) because Gitleaks does not provide an AST or
 *   secret-safe structural code identifier.
 * - `issueFingerprint` (`rs-issue-v2`) uses only `(scanner: "gitleaks", ruleId, filePath, title)`.
 * - Limitation: Multiple distinct secrets matching the same rule in the same file share an
 *   `issueFingerprint` safely and are preserved as separate `occurrences[]` during deduplication.
 */
export function fingerprintGitleaksFinding(
  finding: NormalizedFinding
): GitleaksFingerprintResult {
  const canonicalRuleId = normalizeRuleIdForFingerprint(finding.ruleId);
  const hasKnownRule = canonicalRuleId !== "UNKNOWN-RULE";
  const filePath = normalizePathForFingerprint(finding.filePath);
  const hasKnownPath = Boolean(filePath && filePath !== "unknown");

  const safeTitleSource =
    finding.normalizedTitle ||
    finding.title ||
    (hasKnownRule ? canonicalRuleId : "gitleaks-secret-finding");
  const titleSlug = normalizeIdentifierForFingerprint(safeTitleSource);

  const issueFingerprint = hashIssuePayload({
    scanner: "gitleaks",
    ruleId: canonicalRuleId,
    filePath,
    title: titleSlug,
  });

  let fallbackReason = "secret-safety-policy";
  let issueFingerprintStatus: Exclude<FingerprintStatus, "unavailable"> =
    "generated";

  if (!hasKnownRule && !hasKnownPath) {
    fallbackReason = "secret-safety-policy;missing-rule-and-file-metadata";
    issueFingerprintStatus = "fallback";
  } else if (!hasKnownRule) {
    fallbackReason = "secret-safety-policy;missing-rule-id";
    issueFingerprintStatus = "fallback";
  } else if (!hasKnownPath) {
    fallbackReason = "secret-safety-policy;missing-file-path";
    issueFingerprintStatus = "fallback";
  }

  return {
    codeFingerprint: null,
    issueFingerprint,
    codeFingerprintStatus: "unavailable",
    codeFingerprintSource: "unavailable",
    issueFingerprintStatus,
    diagnostics: {
      fallbackReason,
    },
  };
}
