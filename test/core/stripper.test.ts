import { describe, it, expect } from "vitest";
import { stripUnusedSarifData } from "../../packages/core/src/sarif/stripper.js";
import { assertValidSarif } from "../../packages/core/src/sarif/validator.js";
import type { SarifLog } from "../../packages/core/src/types.js";

describe("Stage 1: stripUnusedSarifData", () => {
  it("keeps only rules that produced findings and drops unused rules and invocations", () => {
    const rawSarif: SarifLog = {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          invocations: [
            {
              executionSuccessful: true,
            },
          ],
          tool: {
            driver: {
              name: "Semgrep OSS",
              rules: [
                { id: "unused-rule-1", shortDescription: { text: "Unused 1" } },
                { id: "matched-rule", shortDescription: { text: "Matched" } },
                { id: "unused-rule-2", shortDescription: { text: "Unused 2" } },
              ],
            },
          },
          results: [
            {
              ruleId: "matched-rule",
              ruleIndex: 1,
              level: "error",
              message: { text: "Real finding" },
            },
          ],
        },
      ],
    };

    const stripped = stripUnusedSarifData(rawSarif);

    expect(() => assertValidSarif(stripped)).not.toThrow();
    expect(stripped.runs[0].invocations).toBeUndefined();
    expect(stripped.runs[0].tool.driver.rules).toHaveLength(1);
    expect(stripped.runs[0].tool.driver.rules?.[0].id).toBe("matched-rule");
    expect(stripped.runs[0].results).toHaveLength(1);
    expect(stripped.runs[0].results?.[0].ruleIndex).toBe(0);
  });

  it("resolves ruleId from ruleIndex when ruleId is omitted", () => {
    const rawSarif: SarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Trivy",
              rules: [
                { id: "CVE-0000-0001" },
                { id: "CVE-2024-45590", shortDescription: { text: "Body parser DoS" } },
              ],
            },
          },
          results: [
            {
              ruleIndex: 1,
              level: "error",
              message: { text: "Found via ruleIndex" },
            },
          ],
        },
      ],
    };

    const stripped = stripUnusedSarifData(rawSarif);

    expect(() => assertValidSarif(stripped)).not.toThrow();
    expect(stripped.runs[0].tool.driver.rules?.map((r) => r.id)).toEqual(["CVE-2024-45590"]);
    expect(stripped.runs[0].results?.[0].ruleId).toBe("CVE-2024-45590");
    expect(stripped.runs[0].results?.[0].ruleIndex).toBe(0);
  });

  it("produces empty rules and results when there are no findings", () => {
    const rawSarif: SarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "gitleaks",
              rules: [{ id: "aws-access-token" }, { id: "generic-api-key" }],
            },
          },
          results: [],
        },
      ],
    };

    const stripped = stripUnusedSarifData(rawSarif);

    expect(() => assertValidSarif(stripped)).not.toThrow();
    expect(stripped.runs[0].tool.driver.rules).toEqual([]);
    expect(stripped.runs[0].results).toEqual([]);
  });
});
