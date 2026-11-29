import type { DeduplicatedIssue, FingerprintedFinding } from "../Deduplication/deduplicate.js";
import type { ToolName, ToolResult } from "../types.js";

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
