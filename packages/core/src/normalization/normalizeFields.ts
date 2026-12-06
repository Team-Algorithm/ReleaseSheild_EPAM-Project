import * as fsSync from "node:fs";
import * as path from "node:path";
import type { Severity, ToolName } from "../types.js";
import { resolveCoreSrcDir } from "../resolveSrcDir.js";
import { buildOccurrenceFingerprint } from "../tool_level_deduplication/deduplicateTool.js";
import type {
  DeduplicatedIssue,
  DeduplicatedOccurrence,
} from "../tool_level_deduplication/types.js";
import type {
  NormalizedIssue,
  NormalizedOccurrence,
  NormalizedSeverity,
} from "./types.js";

interface RuleNormalizationConfig {
  exactRules: Record<string, Record<string, string>>;
  patternRules: Array<{ pattern: string; normalizedId: string }>;
}

const CONFIG_PATH = path.join(
  resolveCoreSrcDir(import.meta.url),
  "rule-normalization.json"
);
let cachedConfig: RuleNormalizationConfig | undefined;

function loadNormalizationConfig(): RuleNormalizationConfig {
  if (!cachedConfig) {
    const raw = fsSync.readFileSync(CONFIG_PATH, "utf-8");
    cachedConfig = JSON.parse(raw) as RuleNormalizationConfig;
  }
  return cachedConfig;
}

/**
 * Normalizes a file path to a clean repo-relative POSIX path.
 */
export function normalizeFilePath(
  filePath: string,
  targetPath?: string
): string {
  let normalized = filePath.replaceAll("\\", "/").trim();
  if (!normalized || normalized === "unknown") {
    return "unknown";
  }

  if (targetPath) {
    const posixTarget = path
      .resolve(targetPath)
      .replaceAll("\\", "/")
      .replace(/\/+$/, "");
    if (normalized.toLowerCase().startsWith(`${posixTarget.toLowerCase()}/`)) {
      normalized = normalized.slice(posixTarget.length + 1);
    }
  }

  // Strip %SRCROOT% or leading ./
  normalized = normalized.replace(/^%SRCROOT%\//i, "").replace(/^\.\//, "");
  return normalized;
}

/**
 * Normalizes severity into a consistent 5-level scale.
 */
export function normalizeSeverity(severity: Severity | string): NormalizedSeverity {
  const lower = String(severity).toLowerCase().trim();
  if (lower === "critical") return "critical";
  if (lower === "high" || lower === "error") return "high";
  if (lower === "medium" || lower === "warning") return "medium";
  if (lower === "low" || lower === "note") return "low";
  if (lower === "info" || lower === "none") return "info";
  return "medium";
}

/**
 * Normalizes a tool-specific rule ID into a canonical `normalized_rule_id`
 * using the rule-normalization config, CVE/GHSA preservation, CWE extraction,
 * and deterministic fallback slugging.
 */
export function normalizeRuleId(
  toolName: ToolName,
  rawRuleId: string,
  title = "",
  description = ""
): string {
  const config = loadNormalizationConfig();
  const trimmed = rawRuleId.trim();
  const lowerId = trimmed.toLowerCase();

  // 1. Exact rule mapping per tool
  const toolExactMap = config.exactRules[toolName];
  if (toolExactMap && toolExactMap[trimmed]) {
    return toolExactMap[trimmed];
  }
  if (toolExactMap && toolExactMap[lowerId]) {
    return toolExactMap[lowerId];
  }

  // 2. Preserve Trivy / advisory CVE & GHSA identifiers so distinct CVEs never collapse
  const cveMatch = trimmed.match(/^(CVE-\d{4}-\d+|GHSA-[a-z0-9-]+)$/i);
  if (cveMatch) {
    return `PKG_VULN:${cveMatch[1].toUpperCase()}`;
  }

  // 3. Pattern-based cross-tool canonicalization
  for (const entry of config.patternRules) {
    const regex = new RegExp(entry.pattern, "i");
    if (regex.test(trimmed)) {
      return entry.normalizedId;
    }
  }

  // 4. Extract explicit CWE if present in ruleId, title, or description
  const cweMatch = `${trimmed} ${title} ${description}`.match(/\b(CWE-\d+)\b/i);
  if (cweMatch) {
    const cwe = cweMatch[1].toUpperCase();
    const shortRule = lowerId.split(".").pop() ?? lowerId;
    return `${cwe}_${shortRule.replace(/[^a-z0-9]+/g, "_").toUpperCase()}`;
  }

  // 5. Deterministic canonical fallback (preserves distinct controls)
  const leaf = lowerId.includes(".") ? lowerId.split(".").pop() ?? lowerId : lowerId;
  return leaf.replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").toUpperCase() || "UNKNOWN_RULE";
}

function normalizeOccurrence(
  occ: DeduplicatedOccurrence,
  normalizedRuleId: string,
  targetPath?: string
): NormalizedOccurrence {
  const filePath = normalizeFilePath(occ.file_path, targetPath);
  const startLine = Math.max(0, occ.start_line);
  const endLine = Math.max(startLine, occ.end_line);
  const startCol = Math.max(0, occ.start_col);
  const endCol = Math.max(startCol, occ.end_col);
  const severity = normalizeSeverity(occ.severity);

  const fingerprint = buildOccurrenceFingerprint({
    rule_id: normalizedRuleId,
    file_path: filePath,
    start_line: startLine,
    end_line: endLine,
    start_col: startCol,
    end_col: endCol,
  });

  return {
    file_path: filePath,
    start_line: startLine,
    end_line: endLine,
    start_col: startCol,
    end_col: endCol,
    status: occ.status,
    severity,
    repo_name: occ.repo_name,
    tool_name: occ.tool_name,
    title: occ.title.trim(),
    description: occ.description.trim(),
    help_uri: occ.help_uri.trim(),
    raw_rule_id: "",
    normalized_rule_id: normalizedRuleId,
    code_fingerprint: occ.code_fingerprint,
    fingerprint,
  };
}

/**
 * Normalizes a single Stage 2 DeduplicatedIssue into a Stage 3 NormalizedIssue.
 */
export function normalizeIssue(
  issue: DeduplicatedIssue,
  targetPath?: string
): NormalizedIssue {
  const normalizedRuleId = normalizeRuleId(
    issue.tool_name,
    issue.rule_id,
    issue.title,
    issue.description
  );

  const occurrences = issue.occurrences.map((occ) => ({
    ...normalizeOccurrence(occ, normalizedRuleId, targetPath),
    raw_rule_id: issue.rule_id,
  }));

  return {
    raw_rule_id: issue.rule_id,
    normalized_rule_id: normalizedRuleId,
    tool_name: issue.tool_name,
    repo_name: issue.repo_name,
    severity: normalizeSeverity(issue.severity),
    title: issue.title.trim(),
    description: issue.description.trim(),
    help_uri: issue.help_uri.trim(),
    occurrence_count: occurrences.length,
    occurrences,
  };
}
