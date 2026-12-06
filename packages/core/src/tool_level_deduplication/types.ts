import type { Severity, ToolName } from "../types.js";

export type FindingStatus = "unresolved" | "resolved" | "ignored";

export interface DeduplicatedOccurrence {
  file_path: string;
  start_line: number;
  end_line: number;
  start_col: number;
  end_col: number;
  status: FindingStatus;
  severity: Severity;
  repo_name: string;
  tool_name: ToolName;
  title: string;
  description: string;
  help_uri: string;
  code_fingerprint: string;
  fingerprint: string;
}

export interface DeduplicatedIssue {
  rule_id: string;
  tool_name: ToolName;
  repo_name: string;
  severity: Severity;
  title: string;
  description: string;
  help_uri: string;
  occurrence_count: number;
  occurrences: DeduplicatedOccurrence[];
}

export interface ToolDeduplicationResult {
  tool: ToolName;
  repo_name: string;
  issue_count: number;
  total_occurrences: number;
  issues: DeduplicatedIssue[];
}

export interface ToolLevelDeduplicatedOutput {
  repo_name: string;
  tools: ToolName[];
  issue_count: number;
  total_occurrences: number;
  issues: DeduplicatedIssue[];
}

export interface FingerprintInput {
  rule_id: string;
  file_path: string;
  start_line: number;
  end_line: number;
  start_col: number;
  end_col: number;
}
