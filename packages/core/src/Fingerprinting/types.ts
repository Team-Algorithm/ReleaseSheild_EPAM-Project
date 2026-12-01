import type {
  FindingEvidence,
  NormalizedFinding,
} from "../Normalization/normalize.js";
import type { ScanAstCache } from "./ast/ast-cache.js";

/** Version identifier for ReleaseShield fingerprint schemas. */
export type FingerprintVersion = "rs-v1" | "rs-v2";

/** Generation outcome status for code or issue fingerprints. */
export type FingerprintStatus = "generated" | "fallback" | "unavailable";

/** Mechanism used to derive `codeFingerprint`. */
export type CodeFingerprintSource =
  | "ast"
  | "package-metadata"
  | "iac-metadata"
  | "fallback-metadata"
  | "unavailable";

/** Non-sensitive diagnostics explaining AST node selection or fallback behavior. */
export interface FingerprintDiagnostics {
  /** Language detected for AST analysis (e.g. `"javascript"`), when applicable. */
  language?: string;
  /** Selected primary AST node type (e.g. `"CallExpression"`). */
  astNodeType?: string;
  /** Enclosing AST context node type (e.g. `"FunctionDeclaration"`), if included. */
  astContextType?: string;
  /** Deterministic reason AST or structured code identity fell back or was unavailable. */
  fallbackReason?: string;
  /** Whether a per-scan AST cache hit was used for this file. */
  astCacheHit?: boolean;
}

/**
 * Normalized finding enriched with deterministic code-level and issue-level SHA-256 fingerprints.
 * `evidence` is optional/nullable so both full and secret-sanitized findings conform to one contract.
 */
export interface FingerprintedFinding
  extends Omit<NormalizedFinding, "evidence"> {
  /** ReleaseShield code/dependency identity (`rs-code-v2` SHA-256 hex), or `null`. */
  codeFingerprint: string | null;
  /** ReleaseShield underlying issue identity (`rs-issue-v2` SHA-256 hex). */
  issueFingerprint: string;
  /** Secret-safe finding evidence (`undefined` or `null` when omitted/stripped). */
  evidence?: FindingEvidence | null;
  /** Fingerprint algorithm schema version used (e.g. `"rs-v2"`). */
  fingerprintVersion?: FingerprintVersion;
  /** Outcome status of `codeFingerprint` generation. */
  codeFingerprintStatus?: FingerprintStatus;
  /** Strategy/mechanism used to derive `codeFingerprint`. */
  codeFingerprintSource?: CodeFingerprintSource;
  /** Outcome status of `issueFingerprint` generation. */
  issueFingerprintStatus?: Exclude<FingerprintStatus, "unavailable">;
  /** Optional non-sensitive diagnostics about AST selection or fallback behavior. */
  fingerprintDiagnostics?: FingerprintDiagnostics;
  /** Optional scan/execution reference attached only to occurrence metadata (never hashed). */
  scanRef?: string | null;
}

/**
 * Secret-safe subset persisted when evidence must be completely omitted.
 * Excludes `evidence` (which may contain leaked secrets from Gitleaks) while retaining line/column coordinates.
 */
export type SafeFingerprintedFinding = Omit<FingerprintedFinding, "evidence">;

/**
 * Options controlling contextual fingerprinting (such as repository root for AST parsing).
 */
export interface FingerprintOptions {
  /** Root directory of the scanned repository for safe AST source-file retrieval. */
  repoRoot?: string;
  /** Optional scan/execution reference attached only to occurrence metadata (never hashed). */
  scanRef?: string | null;
  /** Optional scan-scoped AST cache reused across findings in the same scan. */
  astCache?: ScanAstCache;
}
