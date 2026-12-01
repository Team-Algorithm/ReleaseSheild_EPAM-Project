import type {
  DeduplicatedIssue,
  FingerprintedFinding,
} from "../Deduplication/deduplicate.js";
import type { FingerprintVersion } from "../Fingerprinting/types.js";
import type {
  FindingEvidence,
  NormalizedLocation,
  NormalizedScanner,
  NormalizedSeverity,
} from "../Normalization/normalize.js";
import type { ToolName, ToolResult } from "../types.js";

export const DEFAULT_DATABASE_READY_OUTPUT_PATH =
  "./packages/core/results/database-ready-findings.json";

export interface DatabaseReadySummary {
  totalFindings: number;
  uniqueIssues: number;
  totalOccurrences: number;
  duplicatesRemoved: number;
}

export interface DatabaseReadyIssue {
  /** ReleaseShield issue fingerprint (`rs-issue-v2` SHA-256 hex). */
  issueFingerprint: string;
  /** Repository identity (`repoId`). */
  repoId: string;
  /** ReleaseShield code/dependency fingerprint (`rs-code-v2` SHA-256 hex), or `null`. */
  codeFingerprint: string | null;
  /** Primary scanner that reported the issue. */
  scanner: NormalizedScanner;
  /** Scanner rule or vulnerability ID, or `null`. */
  ruleId: string | null;
  /** Human-readable issue title. */
  title: string;
  /** Deterministic hyphenated lowercase title slug. */
  normalizedTitle: string;
  /** Highest severity observed across all occurrences. */
  severity: NormalizedSeverity;
  /** Primary repository-relative POSIX file path, or `"unknown"`. */
  filePath: string;
  /** Number of duplicate occurrences merged (`occurrenceCount - 1`). */
  duplicateCount: number;
  /** Total number of observed occurrences (`>= 1`). */
  occurrenceCount: number;
  /** Secret-safe evidence from the representative occurrence, or `null`. */
  evidence: FindingEvidence | null;
  /** Safe structured metadata (package info, rule tags, fingerprint diagnostics). */
  metadata: Record<string, unknown>;
}

export interface DatabaseReadyOccurrence {
  /** Repository identity (`repoId`). */
  repoId: string;
  /** Parent issue fingerprint (`issueFingerprint`). */
  issueFingerprint: string;
  /** Code/dependency fingerprint (`codeFingerprint`), or `null`. */
  codeFingerprint: string | null;
  scanner: NormalizedScanner;
  ruleId: string | null;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
  /** All normalized locations for multi-location SARIF findings. */
  locations: NormalizedLocation[];
  severity: NormalizedSeverity;
  /** Secret-safe evidence (`null` when unavailable or stripped for secret safety). */
  evidence: FindingEvidence | null;
  /** Optional scan/execution reference (metadata only; never hashed). */
  scanRef: string | null;
}

export interface DatabaseReadyOutput {
  /** Contract schema version for database ingestion. */
  schemaVersion: "rs-db-v1";
  /** Fingerprint algorithm version used to generate issue/code identities. */
  fingerprintVersion: FingerprintVersion;
  /** ISO-8601 timestamp when artifact was generated (metadata only). */
  generatedAt: string;
  /** Primary repository identifier for this scan. */
  repoId: string;
  /** Aggregate counts across issues and occurrences. */
  summary: DatabaseReadySummary;
  /** Deduplicated unique issues keyed by `(repoId, issueFingerprint)`. */
  issues: DatabaseReadyIssue[];
  /** All preserved occurrences across all unique issues. */
  occurrences: DatabaseReadyOccurrence[];
}

export interface SupabaseConfig {
  supabaseUrl: string;
  supabaseAnonKey: string;
  commitSha: string;
  branchName: string;
}

export interface PersistDeduplicatedInput {
  deduplicatedFilePath: string;
  targetPath: string;
  toolsRequested: ToolName[];
  toolResults: ToolResult[];
  /** Optional pre-parsed issues; if omitted, read directly from deduplicatedFilePath */
  issuesOverride?: DeduplicatedIssue[];
  organizationName?: string;
  userName?: string;
}

export interface PersistenceResult {
  persisted: boolean;
  skipped?: boolean;
  scanId?: string;
  issuesUpserted: number;
  occurrencesInserted: number;
  error?: string;
}

export interface PersistenceAdapter {
  persistFromDeduplicatedFile(
    input: PersistDeduplicatedInput
  ): Promise<PersistenceResult>;
}

export type DeduplicatedJsonShape =
  | FingerprintedFinding[]
  | {
      issues?: DeduplicatedIssue[];
      uniqueFindings?: FingerprintedFinding[];
    };
