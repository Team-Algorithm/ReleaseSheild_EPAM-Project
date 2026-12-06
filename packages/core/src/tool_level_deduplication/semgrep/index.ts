import * as path from "node:path";
import type { SarifLog } from "../../types.js";
import { resolveCoreSrcDir } from "../../resolveSrcDir.js";
import { deduplicateToolSarif, type DeduplicateToolOptions } from "../deduplicateTool.js";
import type { ToolDeduplicationResult } from "../types.js";
import { generateSemgrepFingerprint } from "./fingerprint_generator.js";

const DEFAULT_OUTPUT_PATH = path.join(
  resolveCoreSrcDir(import.meta.url),
  "partially_deduplicated_result.json"
);

/**
 * Runs Stage 2 single-tool deduplication for Semgrep and writes
 * `partially_deduplicated_result.json` inside the `semgrep/` folder.
 */
export async function deduplicateSemgrepResults(
  sarifLog: SarifLog,
  options: DeduplicateToolOptions
): Promise<ToolDeduplicationResult> {
  return deduplicateToolSarif(
    "semgrep",
    sarifLog,
    {
      ...options,
      outputPath: options.outputPath ?? DEFAULT_OUTPUT_PATH,
    },
    generateSemgrepFingerprint
  );
}
