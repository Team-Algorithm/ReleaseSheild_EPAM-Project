import * as fs from "node:fs/promises";
import * as path from "node:path";
import type { SarifLog, ToolName } from "../types.js";
import { resolveCoreSrcDir } from "../resolveSrcDir.js";
import { deduplicateTrivyResults } from "./trivy/index.js";
import { deduplicateSemgrepResults } from "./semgrep/index.js";
import { deduplicateGitleaksResults } from "./gitleaks/index.js";
import type {
  DeduplicatedIssue,
  ToolDeduplicationResult,
  ToolLevelDeduplicatedOutput,
} from "./types.js";

const DEFAULT_BASE_DIR = resolveCoreSrcDir(import.meta.url);

export type {
  FindingStatus,
  DeduplicatedOccurrence,
  DeduplicatedIssue,
  ToolDeduplicationResult,
  ToolLevelDeduplicatedOutput,
  FingerprintInput,
} from "./types.js";

export {
  generateCodeFingerprint,
  buildOccurrenceFingerprint,
  deduplicateToolSarif,
} from "./deduplicateTool.js";
export { deduplicateTrivyResults } from "./trivy/index.js";
export { deduplicateSemgrepResults } from "./semgrep/index.js";
export { deduplicateGitleaksResults } from "./gitleaks/index.js";
export { generateTrivyFingerprint } from "./trivy/fingerprint_generator.js";
export { generateSemgrepFingerprint } from "./semgrep/fingerprint_generator.js";
export { generateGitleaksFingerprint } from "./gitleaks/fingerprint_generator.js";

export interface RunToolDeduplicationOptions {
  repoName: string;
  baseDir?: string;
}

const TOOL_DEDUPLICATORS: Record<
  ToolName,
  (
    sarifLog: SarifLog,
    options: { repoName: string; outputPath?: string }
  ) => Promise<ToolDeduplicationResult>
> = {
  trivy: deduplicateTrivyResults,
  semgrep: deduplicateSemgrepResults,
  gitleaks: deduplicateGitleaksResults,
};

/**
 * Stage 2 coordinator:
 * 1. Runs single-tool deduplication for each tool's SARIF log (writing each
 *    tool's `partially_deduplicated_result.json` inside its folder).
 * 2. Combines all tools' unique issues (single or multiple occurrences) into
 *    `tool_level_deduplicated_result.json`.
 */
export async function runToolResultDeduplication(
  toolSarifLogs: Partial<Record<ToolName, SarifLog>>,
  options: RunToolDeduplicationOptions
): Promise<ToolLevelDeduplicatedOutput> {
  const baseDir = options.baseDir ?? DEFAULT_BASE_DIR;
  const toolEntries = (Object.entries(toolSarifLogs) as [ToolName, SarifLog | undefined][]).filter(
    (entry): entry is [ToolName, SarifLog] => Boolean(entry[1])
  );

  const perToolResults = await Promise.all(
    toolEntries.map(([tool, sarifLog]) =>
      TOOL_DEDUPLICATORS[tool](sarifLog, {
        repoName: options.repoName,
        ...(options.baseDir
          ? {
              outputPath: path.join(
                baseDir,
                tool,
                "partially_deduplicated_result.json"
              ),
            }
          : {}),
      })
    )
  );

  const combinedIssues: DeduplicatedIssue[] = perToolResults.flatMap(
    (res) => res.issues
  );
  const totalOccurrences = combinedIssues.reduce(
    (sum, issue) => sum + issue.occurrence_count,
    0
  );

  const combinedOutput: ToolLevelDeduplicatedOutput = {
    repo_name: options.repoName,
    tools: toolEntries.map(([tool]) => tool),
    issue_count: combinedIssues.length,
    total_occurrences: totalOccurrences,
    issues: combinedIssues,
  };

  const combinedPath = path.join(baseDir, "tool_level_deduplicated_result.json");
  await fs.mkdir(baseDir, { recursive: true });
  await fs.writeFile(
    combinedPath,
    JSON.stringify(combinedOutput, null, 2),
    "utf-8"
  );

  return combinedOutput;
}
