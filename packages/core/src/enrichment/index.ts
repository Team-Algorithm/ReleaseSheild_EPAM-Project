import type { CrossToolDeduplicatedOutput } from "../cross_tool_deduplication/types.js";
import { computeCrossScanFingerprint } from "./crossScanFingerprint.js";
import { getLatestAuthorForRange, resolveGitBranch } from "./gitBlame.js";

export {
  getLatestAuthorForRange,
  parseLatestAuthorFromPorcelain,
  resolveGitBranch,
  type GitBlameAuthor,
} from "./gitBlame.js";

export {
  computeCrossScanFingerprint,
  type CrossScanFingerprintInput,
} from "./crossScanFingerprint.js";

export interface EnrichOutputOptions {
  targetPath?: string;
  branchName?: string;
}

/**
 * Enriches every deduplicated occurrence with:
 * - `author_name` & `author_email` via `git blame -w` (latest author in range)
 * - `cross_scan_fingerprint` (AST/fallback + file_path + normalized_rule_id + branch)
 */
export async function enrichCrossToolOutput(
  output: CrossToolDeduplicatedOutput,
  options: EnrichOutputOptions = {}
): Promise<CrossToolDeduplicatedOutput> {
  const branchName =
    options.branchName ?? (await resolveGitBranch(options.targetPath));

  for (const issue of output.issues) {
    for (const occ of issue.occurrences) {
      const author = options.targetPath
        ? await getLatestAuthorForRange(
            options.targetPath,
            occ.file_path,
            occ.start_line,
            occ.end_line
          )
        : { author_name: null, author_email: null };

      occ.author_name = author.author_name;
      occ.author_email = author.author_email;
      occ.cross_scan_fingerprint = computeCrossScanFingerprint({
        cstHash: occ.cst_hash,
        codeFingerprint: occ.code_fingerprint,
        fingerprint: occ.fingerprint,
        filePath: occ.file_path,
        normalizedRuleId: occ.normalized_rule_id,
        branchName,
      });
    }
  }

  return output;
}
