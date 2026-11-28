import type { FindingEvidence, NormalizedScanner } from "../Normalization/normalize.js";

/**
 * Strips raw secret material (such as Gitleaks snippet) before sending
 * finding evidence to Supabase PostgreSQL.
 */
export function sanitizeEvidenceForDb(
  scanner: NormalizedScanner,
  evidence: FindingEvidence | null | undefined
): FindingEvidence | null {
  if (!evidence) {
    return null;
  }

  if (scanner !== "gitleaks") {
    return evidence;
  }

  const { snippet: _omittedSecret, ...safeEvidence } = evidence;
  return safeEvidence;
}
