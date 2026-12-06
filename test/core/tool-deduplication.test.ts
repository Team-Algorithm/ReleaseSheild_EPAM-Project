import { describe, it, expect, beforeEach, afterEach } from "vitest";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { runToolResultDeduplication } from "../../packages/core/src/tool_result_deduplication/index.js";
import type { SarifLog } from "../../packages/core/src/types.js";

describe("Stage 2: tool_result_deduplication", () => {
  const tmpDir = path.join(process.cwd(), ".tmp-test-dedup-stage2");

  beforeEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
    await fs.mkdir(tmpDir, { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("deduplicates exact matches, groups same-rule occurrences, and combines all tools", async () => {
    const semgrepLog: SarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Semgrep OSS",
              rules: [
                {
                  id: "js.eval-detected",
                  shortDescription: { text: "Eval detected" },
                  defaultConfiguration: { level: "error" },
                },
                {
                  id: "js.open-redirect",
                  shortDescription: { text: "Open redirect" },
                  defaultConfiguration: { level: "warning" },
                },
              ],
            },
          },
          results: [
            // Exact duplicate of js.eval-detected at same file/line/col -> should merge to 1 occurrence
            {
              ruleId: "js.eval-detected",
              message: { text: "Avoid eval()" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "app/routes/index.js" },
                    region: {
                      startLine: 10,
                      endLine: 10,
                      startColumn: 5,
                      endColumn: 20,
                      snippet: { text: "eval(req.body.x)" },
                    },
                  },
                },
              ],
            },
            {
              ruleId: "js.eval-detected",
              message: { text: "Avoid eval()" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "app/routes/index.js" },
                    region: {
                      startLine: 10,
                      endLine: 10,
                      startColumn: 5,
                      endColumn: 20,
                      snippet: { text: "eval(req.body.x)" },
                    },
                  },
                },
              ],
            },
            // Same ruleId, different line -> should stay under same Issue (occurrence_count: 2)
            {
              ruleId: "js.eval-detected",
              message: { text: "Avoid eval()" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "app/routes/index.js" },
                    region: {
                      startLine: 25,
                      endLine: 25,
                      startColumn: 5,
                      endColumn: 20,
                      snippet: { text: "eval(req.body.y)" },
                    },
                  },
                },
              ],
            },
            // Unique 1-occurrence issue -> should still get fingerprint & code_fingerprint
            {
              ruleId: "js.open-redirect",
              message: { text: "Unvalidated redirect" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "app/routes/auth.js" },
                    region: {
                      startLine: 42,
                      endLine: 42,
                      startColumn: 9,
                      endColumn: 35,
                      snippet: { text: "res.redirect(req.query.next)" },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const gitleaksLog: SarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "gitleaks",
              rules: [
                {
                  id: "generic-api-key",
                  shortDescription: { text: "Generic API Key" },
                  defaultConfiguration: { level: "error" },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "generic-api-key",
              message: { text: "Generic API Key detected" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "config/keys.ts" },
                    region: {
                      startLine: 3,
                      endLine: 3,
                      startColumn: 15,
                      endColumn: 40,
                      snippet: { text: "const KEY = 'secret123'" },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const combined = await runToolResultDeduplication(
      { semgrep: semgrepLog, gitleaks: gitleaksLog },
      { repoName: "NodeGoat", baseDir: tmpDir }
    );

    expect(combined.repo_name).toBe("NodeGoat");
    expect(combined.tools).toEqual(["semgrep", "gitleaks"]);
    expect(combined.issue_count).toBe(3);
    expect(combined.total_occurrences).toBe(4);

    const evalIssue = combined.issues.find((i) => i.rule_id === "js.eval-detected");
    expect(evalIssue).toBeDefined();
    expect(evalIssue?.occurrence_count).toBe(2);
    expect(evalIssue?.occurrences[0].status).toBe("unresolved");
    expect(evalIssue?.occurrences[0].fingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(evalIssue?.occurrences[0].code_fingerprint).toMatch(/^[a-f0-9]{64}$/);

    const redirectIssue = combined.issues.find((i) => i.rule_id === "js.open-redirect");
    expect(redirectIssue).toBeDefined();
    expect(redirectIssue?.occurrence_count).toBe(1);
    expect(redirectIssue?.occurrences[0].fingerprint).toMatch(/^[a-f0-9]{64}$/);

    // Verify per-tool partially_deduplicated_result.json and combined file exist
    const semgrepPartial = JSON.parse(
      await fs.readFile(
        path.join(tmpDir, "semgrep", "partially_deduplicated_result.json"),
        "utf-8"
      )
    );
    expect(semgrepPartial.issue_count).toBe(2);
    expect(semgrepPartial.total_occurrences).toBe(3);

    const gitleaksPartial = JSON.parse(
      await fs.readFile(
        path.join(tmpDir, "gitleaks", "partially_deduplicated_result.json"),
        "utf-8"
      )
    );
    expect(gitleaksPartial.issue_count).toBe(1);

    const combinedOnDisk = JSON.parse(
      await fs.readFile(
        path.join(tmpDir, "tool_level_deduplicated_result.json"),
        "utf-8"
      )
    );
    expect(combinedOnDisk.issue_count).toBe(3);
    expect(combinedOnDisk.total_occurrences).toBe(4);
  });
});
