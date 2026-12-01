import {
  sanitizeScannerEvidence,
  type EvidenceSanitizationContext,
} from "../Normalization/evidence-sanitizer.js";
import type {
  FindingEvidence,
  NormalizedScanner,
} from "../Normalization/normalize.js";

/**
 * Applies the strict scanner-specific allowlist and recursive secret-safe
 * evidence sanitizer before persisting to PostgreSQL or database-ready JSON.
 */
export function sanitizeEvidenceForDb(
  scanner: NormalizedScanner,
  evidence: FindingEvidence | null | undefined,
  context: EvidenceSanitizationContext = {}
): FindingEvidence | null {
  return sanitizeScannerEvidence(scanner, evidence, context);
}
