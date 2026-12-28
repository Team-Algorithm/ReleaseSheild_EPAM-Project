import * as fs from "node:fs/promises";
import * as path from "node:path";
import { resolveCoreSrcDir } from "../resolveSrcDir.js";
import type { NormalizedDeduplicatedOutput } from "../normalization/types.js";
import { attachCstToIssues } from "./cst_generator.js";
import { mergeCrossToolDuplicates } from "./matcher.js";
import { enrichCrossToolOutput } from "../enrichment/index.js";
import type { CrossToolDeduplicatedOutput } from "./types.js";

const DEFAULT_BASE_DIR = resolveCoreSrcDir(import.meta.url);

export type {
  CstAnnotatedOccurrence,
  CrossToolOccurrence,
  CrossToolIssue,
  CrossToolDeduplicatedOutput,
} from "./types.js";

export {
  generateCstForOccurrence,
  attachCstToIssues,
  type CstResult,
  type CstAnnotatedIssue,
} from "./cst_generator.js";

export { mergeCrossToolDuplicates } from "./matcher.js";

export interface RunCrossToolDeduplicationOptions {
  repoName?: string;
  targetPath?: string;
  baseDir?: string;
  branchName?: string;
}

/**
 * Stage 4 coordinator:
 * 1. Generates and attaches Tree-sitter/AST CST hashes to every occurrence.
 * 2. Merges cross-tool duplicates sharing non-null CST, code_fingerprint,
 *    and normalized_rule_id.
 * 3. Dynamically writes `deduplicated_unique_issue_and_occurrences.json`
 *    inside `cross_tool_deduplication/`.
 */
export async function runCrossToolDeduplication(
  normalizedOutput: NormalizedDeduplicatedOutput,
  options: RunCrossToolDeduplicationOptions = {}
): Promise<CrossToolDeduplicatedOutput> {
  const baseDir = options.baseDir ?? DEFAULT_BASE_DIR;
  const repoName = options.repoName ?? normalizedOutput.repo_name;

  const annotatedIssues = await attachCstToIssues(
    normalizedOutput,
    options.targetPath
  );

  const merged = mergeCrossToolDuplicates(
    annotatedIssues,
    repoName,
    normalizedOutput.tools
  );

  const output = await enrichCrossToolOutput(merged, {
    targetPath: options.targetPath,
    branchName: options.branchName,
  });

  const outputPath = path.join(
    baseDir,
    "deduplicated_unique_issue_and_occurrences.json"
  );
  await fs.mkdir(baseDir, { recursive: true });
  await fs.writeFile(outputPath, JSON.stringify(output, null, 2), "utf-8");

  return output;
}
