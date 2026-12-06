import { buildOccurrenceFingerprint } from "../deduplicateTool.js";
import type { FingerprintInput } from "../types.js";

/**
 * Generates the single-tool occurrence fingerprint for Gitleaks findings
 * from raw `rule_id`, `file_path`, `start_line`, `end_line`, `start_col`, and `end_col`.
 */
export function generateGitleaksFingerprint(input: FingerprintInput): string {
  return buildOccurrenceFingerprint(input);
}
