export const VERSION = "0.1.0";
export const APP_NAME = "ReleaseShield AI";

export * from "./types.js";
export * from "./sarif/index.js";
export * from "./Scanner/tools.js";
export * from "./Scanner/semgrep.js";
export * from "./Scanner/trivy.js";
export * from "./Scanner/gitleaks.js";
export * from "./findings.js";
export * from "./scan.js";
export * from "./Normalization/normalize.js";
export * from "./Fingerprinting/canonicalize.js";
export {
  fingerprintFinding,
  generateCodeFingerprint,
  generateIssueFingerprint,
  toSafeFingerprintedFinding,
  type SafeFingerprintedFinding,
} from "./Fingerprinting/fingerprint.js";
export * from "./Deduplication/deduplicate.js";
export * from "./Database/types.js";
export * from "./Database/evidence-sanitizer.js";
export * from "./Database/supabase-client.js";
export * from "./Database/repository-resolver.js";
export * from "./Database/authentication.js";
export * from "./Database/supabase-persistence.js";
