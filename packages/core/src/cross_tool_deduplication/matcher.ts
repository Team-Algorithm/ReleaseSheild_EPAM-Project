import type { ToolName } from "../types.js";
import type { NormalizedSeverity } from "../normalization/types.js";
import type { CstAnnotatedIssue } from "./cst_generator.js";
import type {
  CrossToolDeduplicatedOutput,
  CrossToolIssue,
  CrossToolOccurrence,
  CstAnnotatedOccurrence,
} from "./types.js";

const SEVERITY_RANK: Record<NormalizedSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function pickHigherSeverity(
  a: NormalizedSeverity,
  b: NormalizedSeverity
): NormalizedSeverity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

function toCrossToolOccurrence(occ: CstAnnotatedOccurrence): CrossToolOccurrence {
  return {
    file_path: occ.file_path,
    start_line: occ.start_line,
    end_line: occ.end_line,
    start_col: occ.start_col,
    end_col: occ.end_col,
    status: occ.status,
    severity: occ.severity,
    repo_name: occ.repo_name,
    tools: [occ.tool_name],
    title: occ.title,
    description: occ.description,
    help_uri: occ.help_uri,
    raw_rule_ids: [occ.raw_rule_id],
    normalized_rule_id: occ.normalized_rule_id,
    code_fingerprint: occ.code_fingerprint,
    fingerprint: occ.fingerprint,
    cst_node_type: occ.cst_node_type,
    cst_hash: occ.cst_hash,
  };
}

/**
 * Matches and merges cross-tool duplicate occurrences when:
 * 1. `cst_hash !== null` (never merges on null CST)
 * 2. `same cst_hash && same code_fingerprint && same normalized_rule_id`
 * 3. Occurrences originate from different tools (`!existing.tools.includes(occ.tool_name)`).
 */
export function mergeCrossToolDuplicates(
  annotatedIssues: CstAnnotatedIssue[],
  repoName: string,
  tools: ToolName[]
): CrossToolDeduplicatedOutput {
  const dedupedOccurrences: CrossToolOccurrence[] = [];
  // Key: `${cst_hash}|${code_fingerprint}|${normalized_rule_id}`
  const matchIndex = new Map<string, CrossToolOccurrence[]>();
  let mergedCrossToolCount = 0;

  for (const issue of annotatedIssues) {
    for (const occ of issue.occurrences) {
      if (occ.cst_hash !== null) {
        const key = `${occ.cst_hash}|${occ.code_fingerprint}|${occ.normalized_rule_id}`;
        const candidates = matchIndex.get(key) ?? [];
        const crossToolMatch = candidates.find(
          (candidate) => !candidate.tools.includes(occ.tool_name)
        );

        if (crossToolMatch) {
          crossToolMatch.tools.push(occ.tool_name);
          if (!crossToolMatch.raw_rule_ids.includes(occ.raw_rule_id)) {
            crossToolMatch.raw_rule_ids.push(occ.raw_rule_id);
          }
          crossToolMatch.severity = pickHigherSeverity(
            crossToolMatch.severity,
            occ.severity
          );
          if (!crossToolMatch.help_uri && occ.help_uri) {
            crossToolMatch.help_uri = occ.help_uri;
          }
          if (occ.description.length > crossToolMatch.description.length) {
            crossToolMatch.description = occ.description;
          }
          mergedCrossToolCount += 1;
          continue;
        }

        const created = toCrossToolOccurrence(occ);
        dedupedOccurrences.push(created);
        candidates.push(created);
        matchIndex.set(key, candidates);
      } else {
        // Never merge when cst_hash is null
        dedupedOccurrences.push(toCrossToolOccurrence(occ));
      }
    }
  }

  // Group final occurrences by normalized_rule_id into CrossToolIssue[]
  const issuesByRule = new Map<string, CrossToolOccurrence[]>();
  for (const occ of dedupedOccurrences) {
    const group = issuesByRule.get(occ.normalized_rule_id);
    if (group) {
      group.push(occ);
    } else {
      issuesByRule.set(occ.normalized_rule_id, [occ]);
    }
  }

  const finalIssues: CrossToolIssue[] = [];
  for (const [normalizedRuleId, occurrences] of issuesByRule.entries()) {
    const toolsSet = new Set<ToolName>();
    const rawRuleIdsSet = new Set<string>();
    let highestSeverity: NormalizedSeverity = occurrences[0].severity;
    let title = occurrences[0].title;
    let description = occurrences[0].description;
    let helpUri = occurrences[0].help_uri;

    for (const occ of occurrences) {
      for (const t of occ.tools) toolsSet.add(t);
      for (const r of occ.raw_rule_ids) rawRuleIdsSet.add(r);
      highestSeverity = pickHigherSeverity(highestSeverity, occ.severity);
      if (!helpUri && occ.help_uri) helpUri = occ.help_uri;
      if (!title && occ.title) title = occ.title;
      if (occ.description.length > description.length) {
        description = occ.description;
      }
    }

    finalIssues.push({
      normalized_rule_id: normalizedRuleId,
      raw_rule_ids: Array.from(rawRuleIdsSet),
      tools: Array.from(toolsSet),
      repo_name: repoName,
      severity: highestSeverity,
      title,
      description,
      help_uri: helpUri,
      occurrence_count: occurrences.length,
      occurrences,
    });
  }

  const totalOccurrences = finalIssues.reduce(
    (sum, issue) => sum + issue.occurrence_count,
    0
  );

  return {
    repo_name: repoName,
    tools,
    issue_count: finalIssues.length,
    total_occurrences: totalOccurrences,
    merged_cross_tool_count: mergedCrossToolCount,
    issues: finalIssues,
  };
}
