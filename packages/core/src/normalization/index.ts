import * as fs from "node:fs/promises";
import * as path from "node:path";
import { resolveCoreSrcDir } from "../resolveSrcDir.js";
import type { ToolLevelDeduplicatedOutput } from "../tool_level_deduplication/types.js";
import { normalizeIssue } from "./normalizeFields.js";
import type { NormalizedDeduplicatedOutput, NormalizedIssue } from "./types.js";

const DEFAULT_BASE_DIR = resolveCoreSrcDir(import.meta.url);

export type {
  NormalizedSeverity,
  NormalizedOccurrence,
  NormalizedIssue,
  NormalizedDeduplicatedOutput,
} from "./types.js";

export {
  normalizeFilePath,
  normalizeSeverity,
  normalizeRuleId,
  normalizeIssue,
} from "./normalizeFields.js";

export interface RunNormalizationOptions {
  repoName?: string;
  targetPath?: string;
  baseDir?: string;
}

/**
 * Stage 3 coordinator:
 * Takes Stage 2 `tool_level_deduplicated_result`, normalizes all fields
 * (`rule_id` -> `normalized_rule_id`, `file_path`, `severity`, `location`,
 * and updated `fingerprint`), and dynamically writes
 * `normalized_deduplicated_result.json` inside `normalization/`.
 */
export async function runNormalization(
  toolLevelOutput: ToolLevelDeduplicatedOutput,
  options: RunNormalizationOptions = {}
): Promise<NormalizedDeduplicatedOutput> {
  const baseDir = options.baseDir ?? DEFAULT_BASE_DIR;
  const repoName = options.repoName ?? toolLevelOutput.repo_name;

  const normalizedIssues: NormalizedIssue[] = toolLevelOutput.issues.map(
    (issue) => normalizeIssue(issue, options.targetPath)
  );

  const totalOccurrences = normalizedIssues.reduce(
    (sum, issue) => sum + issue.occurrence_count,
    0
  );

  const output: NormalizedDeduplicatedOutput = {
    repo_name: repoName,
    tools: toolLevelOutput.tools,
    issue_count: normalizedIssues.length,
    total_occurrences: totalOccurrences,
    issues: normalizedIssues,
  };

  const outputPath = path.join(baseDir, "normalized_deduplicated_result.json");
  await fs.mkdir(baseDir, { recursive: true });
  await fs.writeFile(outputPath, JSON.stringify(output, null, 2), "utf-8");

  return output;
}
