import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import type {
  SarifLog,
  SarifResult,
  SarifRule,
  Severity,
  ToolName,
} from "../types.js";
import { sarifLevelToSeverity } from "../sarif/findings.js";
import type {
  DeduplicatedIssue,
  DeduplicatedOccurrence,
  FingerprintInput,
  ToolDeduplicationResult,
} from "./types.js";

export interface DeduplicateToolOptions {
  repoName: string;
  outputPath?: string;
}

export type FingerprintGeneratorFn = (input: FingerprintInput) => string;

/**
 * Generates a deterministic SHA-256 hash from an occurrence's syntax/code snippet.
 */
export function generateCodeFingerprint(
  snippetText: string | undefined,
  fallbackText: string
): string {
  const payload = (snippetText ?? "").trim() || fallbackText.trim();
  return createHash("sha256").update(payload, "utf-8").digest("hex");
}

/**
 * Generates a deterministic SHA-256 fingerprint from raw rule_id and location fields.
 */
export function buildOccurrenceFingerprint(input: FingerprintInput): string {
  const payload = [
    input.rule_id,
    input.file_path,
    input.start_line,
    input.end_line,
    input.start_col,
    input.end_col,
  ].join("|");
  return createHash("sha256").update(payload, "utf-8").digest("hex");
}

function buildRuleLookup(rules: SarifRule[] = []): Map<string, SarifRule> {
  const map = new Map<string, SarifRule>();
  for (const rule of rules) {
    map.set(rule.id, rule);
  }
  return map;
}

function resolveRule(
  result: SarifResult,
  rules: SarifRule[],
  ruleMap: Map<string, SarifRule>
): SarifRule | undefined {
  if (result.ruleId && ruleMap.has(result.ruleId)) {
    return ruleMap.get(result.ruleId);
  }
  if (typeof result.ruleIndex === "number" && rules[result.ruleIndex]) {
    return rules[result.ruleIndex];
  }
  return undefined;
}

function getRuleHelpUri(rule: SarifRule | undefined): string {
  if (!rule) return "";
  const record = rule as SarifRule & { helpUri?: string };
  return record.helpUri ?? "";
}

function extractOccurrence(
  tool: ToolName,
  repoName: string,
  result: SarifResult,
  rules: SarifRule[],
  ruleMap: Map<string, SarifRule>,
  generateFingerprint: FingerprintGeneratorFn
): { ruleId: string; occurrence: DeduplicatedOccurrence } {
  const rule = resolveRule(result, rules, ruleMap);
  const ruleId = result.ruleId ?? rule?.id ?? "unknown-rule";

  const secSev =
    result.properties?.["security-severity"] ??
    rule?.properties?.["security-severity"];
  const level = result.level ?? rule?.defaultConfiguration?.level;
  const severity: Severity = sarifLevelToSeverity(level, secSev);

  const physLoc = result.locations?.[0]?.physicalLocation;
  const filePath = physLoc?.artifactLocation?.uri ?? "unknown";
  const region = physLoc?.region;
  const startLine = region?.startLine ?? 0;
  const endLine = region?.endLine ?? startLine;
  const startCol = region?.startColumn ?? 0;
  const endCol = region?.endColumn ?? startCol;

  const title =
    rule?.shortDescription?.text ??
    rule?.name ??
    result.message?.text ??
    ruleId;
  const description =
    result.message?.text ??
    rule?.fullDescription?.text ??
    rule?.shortDescription?.text ??
    "";
  const helpUri = getRuleHelpUri(rule);

  const codeFingerprint = generateCodeFingerprint(
    region?.snippet?.text,
    `${filePath}:${startLine}:${startCol}:${description}`
  );

  const fingerprint = generateFingerprint({
    rule_id: ruleId,
    file_path: filePath,
    start_line: startLine,
    end_line: endLine,
    start_col: startCol,
    end_col: endCol,
  });

  return {
    ruleId,
    occurrence: {
      file_path: filePath,
      start_line: startLine,
      end_line: endLine,
      start_col: startCol,
      end_col: endCol,
      status: "unresolved",
      severity,
      repo_name: repoName,
      tool_name: tool,
      title,
      description,
      help_uri: helpUri,
      code_fingerprint: codeFingerprint,
      fingerprint,
    },
  };
}

/**
 * Runs Stage 2 single-tool deduplication for a given scanner's SARIF log:
 * 1. Groups findings by `rule_id`.
 * 2. Generates `code_fingerprint` and `fingerprint` for every occurrence.
 * 3. Merges exact duplicate occurrences (same `fingerprint` within a `rule_id`).
 * 4. Combines remaining occurrences into 1 Issue with `occurrences[]`.
 * 5. Optionally writes `partially_deduplicated_result.json` to disk.
 */
export async function deduplicateToolSarif(
  tool: ToolName,
  sarifLog: SarifLog,
  options: DeduplicateToolOptions,
  generateFingerprint: FingerprintGeneratorFn = buildOccurrenceFingerprint
): Promise<ToolDeduplicationResult> {
  const groupedByRule = new Map<string, DeduplicatedOccurrence[]>();

  for (const run of sarifLog.runs ?? []) {
    const rules = run.tool?.driver?.rules ?? [];
    const ruleMap = buildRuleLookup(rules);

    for (const result of run.results ?? []) {
      const { ruleId, occurrence } = extractOccurrence(
        tool,
        options.repoName,
        result,
        rules,
        ruleMap,
        generateFingerprint
      );

      const list = groupedByRule.get(ruleId);
      if (list) {
        list.push(occurrence);
      } else {
        groupedByRule.set(ruleId, [occurrence]);
      }
    }
  }

  const issues: DeduplicatedIssue[] = [];

  for (const [ruleId, rawOccurrences] of groupedByRule.entries()) {
    // Unique issue (1 occurrence) vs non-unique (>1 occurrences):
    // Both already have `fingerprint` generated; for >1 occurrences,
    // merge exact fingerprint matches into one and keep distinct ones.
    const uniqueOccurrences: DeduplicatedOccurrence[] = [];
    const seenFingerprints = new Set<string>();

    for (const occ of rawOccurrences) {
      if (!seenFingerprints.has(occ.fingerprint)) {
        seenFingerprints.add(occ.fingerprint);
        uniqueOccurrences.push(occ);
      }
    }

    const first = uniqueOccurrences[0];
    issues.push({
      rule_id: ruleId,
      tool_name: tool,
      repo_name: options.repoName,
      severity: first.severity,
      title: first.title,
      description: first.description,
      help_uri: first.help_uri,
      occurrence_count: uniqueOccurrences.length,
      occurrences: uniqueOccurrences,
    });
  }

  const totalOccurrences = issues.reduce(
    (sum, issue) => sum + issue.occurrence_count,
    0
  );

  const output: ToolDeduplicationResult = {
    tool,
    repo_name: options.repoName,
    issue_count: issues.length,
    total_occurrences: totalOccurrences,
    issues,
  };

  if (options.outputPath) {
    await fs.mkdir(path.dirname(options.outputPath), { recursive: true });
    await fs.writeFile(
      options.outputPath,
      JSON.stringify(output, null, 2),
      "utf-8"
    );
  }

  return output;
}
