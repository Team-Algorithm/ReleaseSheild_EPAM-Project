import type { SarifLog, SarifResult, SarifRule, SarifRun } from "../types.js";

/**
 * Strips unused SARIF metadata (such as rules with 0 findings and invocation
 * notifications) so only `results[]` and the matching `rules[]` entries that
 * produced findings are persisted.
 */
export function stripUnusedSarifData(sarif: SarifLog): SarifLog {
  const strippedRuns: SarifRun[] = (sarif.runs ?? []).map((run) => {
    const results = run.results ?? [];
    const originalRules = run.tool?.driver?.rules ?? [];

    const matchedRuleIds = new Set<string>();
    for (const result of results) {
      if (result.ruleId) {
        matchedRuleIds.add(result.ruleId);
      } else if (
        typeof result.ruleIndex === "number" &&
        originalRules[result.ruleIndex]
      ) {
        matchedRuleIds.add(originalRules[result.ruleIndex].id);
      }
    }

    const filteredRules: SarifRule[] = [];
    const newRuleIndexById = new Map<string, number>();

    for (const rule of originalRules) {
      if (matchedRuleIds.has(rule.id) && !newRuleIndexById.has(rule.id)) {
        newRuleIndexById.set(rule.id, filteredRules.length);
        filteredRules.push(rule);
      }
    }

    const strippedResults: SarifResult[] = results.map((result) => {
      const resolvedRuleId =
        result.ruleId ??
        (typeof result.ruleIndex === "number"
          ? originalRules[result.ruleIndex]?.id
          : undefined);

      const nextResult: SarifResult = { ...result };

      if (resolvedRuleId) {
        nextResult.ruleId = resolvedRuleId;
        const newIndex = newRuleIndexById.get(resolvedRuleId);
        if (newIndex !== undefined) {
          nextResult.ruleIndex = newIndex;
        } else {
          delete nextResult.ruleIndex;
        }
      } else {
        delete nextResult.ruleIndex;
      }

      return nextResult;
    });

    const driver = {
      ...run.tool.driver,
      ...(run.tool?.driver?.rules !== undefined ? { rules: filteredRules } : {}),
    };

    return {
      tool: {
        driver,
      },
      results: strippedResults,
    };
  });

  return {
    version: sarif.version,
    ...(sarif.$schema ? { $schema: sarif.$schema } : {}),
    runs: strippedRuns,
  };
}
