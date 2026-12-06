import type { ToolName } from "../types.js";
import type { FindingStatus } from "../tool_level_deduplication/types.js";

export type NormalizedSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface NormalizedOccurrence {
  file_path: string;
  start_line: number;
  end_line: number;
  start_col: number;
  end_col: number;
  status: FindingStatus;
  severity: NormalizedSeverity;
  repo_name: string;
  tool_name: ToolName;
  title: string;
  description: string;
  help_uri: string;
  raw_rule_id: string;
  normalized_rule_id: string;
  code_fingerprint: string;
  fingerprint: string;
}

export interface NormalizedIssue {
  raw_rule_id: string;
  normalized_rule_id: string;
  tool_name: ToolName;
  repo_name: string;
  severity: NormalizedSeverity;
  title: string;
  description: string;
  help_uri: string;
  occurrence_count: number;
  occurrences: NormalizedOccurrence[];
}

export interface NormalizedDeduplicatedOutput {
  repo_name: string;
  tools: ToolName[];
  issue_count: number;
  total_occurrences: number;
  issues: NormalizedIssue[];
}
