import type { NormalizedFinding } from "../Normalization/normalize.js";

/**
 * Normalized finding enriched with deterministic code-level and issue-level SHA-256 fingerprints.
 */
export interface FingerprintedFinding extends NormalizedFinding {
  codeFingerprint: string | null;
  issueFingerprint: string;
}

/**
 * Secret-safe subset persisted to fingerprinted-findings.json and passed to Phase 3 Deduplication.
 * Excludes raw evidence (which may contain leaked secrets from Gitleaks) while retaining line/column coordinates.
 */
export type SafeFingerprintedFinding = Omit<FingerprintedFinding, "evidence">;
