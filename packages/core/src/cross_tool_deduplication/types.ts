import type { ToolName } from "../types.js";
import type { FindingStatus } from "../tool_level_deduplication/types.js";
import type { NormalizedSeverity } from "../normalization/types.js";

export interface CstAnnotatedOccurrence {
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
  cst_node_type: string | null;
  cst_hash: string | null;
  author_name?: string | null;
  author_email?: string | null;
  cross_scan_fingerprint?: string;
}

export interface CrossToolOccurrence {
  file_path: string;
  start_line: number;
  end_line: number;
  start_col: number;
  end_col: number;
  status: FindingStatus;
  severity: NormalizedSeverity;
  repo_name: string;
  tools: ToolName[];
  title: string;
  description: string;
  help_uri: string;
  raw_rule_ids: string[];
  normalized_rule_id: string;
  code_fingerprint: string;
  fingerprint: string;
  cst_node_type: string | null;
  cst_hash: string | null;
  author_name?: string | null;
  author_email?: string | null;
  cross_scan_fingerprint?: string;
}

export interface CrossToolIssue {
  normalized_rule_id: string;
  raw_rule_ids: string[];
  tools: ToolName[];
  repo_name: string;
  severity: NormalizedSeverity;
  title: string;
  description: string;
  help_uri: string;
  occurrence_count: number;
  occurrences: CrossToolOccurrence[];
}

export interface CrossToolDeduplicatedOutput {
  repo_name: string;
  tools: ToolName[];
  issue_count: number;
  total_occurrences: number;
  merged_cross_tool_count: number;
  issues: CrossToolIssue[];
}
