import { describe, it, expect, beforeEach, afterEach } from "vitest";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { runCrossToolDeduplication } from "../../packages/core/src/cross_tool_deduplication/index.js";
import type { NormalizedDeduplicatedOutput } from "../../packages/core/src/normalization/types.js";

describe("Stage 4: cross_tool_deduplication", () => {
  const tmpDir = path.join(process.cwd(), ".tmp-test-cross-tool-stage4");
  const repoDir = path.join(tmpDir, "repo");
  const outDir = path.join(tmpDir, "out");

  beforeEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
    await fs.mkdir(repoDir, { recursive: true });
    await fs.mkdir(outDir, { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("merges cross-tool duplicates with non-null CST, same code_fingerprint, and same normalized_rule_id", async () => {
    await fs.writeFile(
      path.join(repoDir, "keys.ts"),
      `const API_KEY = "AIzaSyDummySecretKey123";\n`,
      "utf-8"
    );

    const stage3Input: NormalizedDeduplicatedOutput = {
      repo_name: "TestRepo",
      tools: ["semgrep", "gitleaks"],
      issue_count: 2,
      total_occurrences: 2,
      issues: [
        {
          raw_rule_id: "generic.secrets.security.detected-generic-secret.detected-generic-secret",
          normalized_rule_id: "SECRET_GENERIC_API_KEY",
          tool_name: "semgrep",
          repo_name: "TestRepo",
          severity: "high",
          title: "Detected generic secret",
          description: "Generic secret found by Semgrep",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "keys.ts",
              start_line: 1,
              end_line: 1,
              start_col: 17,
              end_col: 41,
              status: "unresolved",
              severity: "high",
              repo_name: "TestRepo",
              tool_name: "semgrep",
              title: "Detected generic secret",
              description: "Generic secret found by Semgrep",
              help_uri: "",
              raw_rule_id: "generic.secrets.security.detected-generic-secret.detected-generic-secret",
              normalized_rule_id: "SECRET_GENERIC_API_KEY",
              code_fingerprint: "same_code_fp",
              fingerprint: "fp_semgrep",
            },
          ],
        },
        {
          raw_rule_id: "generic-api-key",
          normalized_rule_id: "SECRET_GENERIC_API_KEY",
          tool_name: "gitleaks",
          repo_name: "TestRepo",
          severity: "high",
          title: "Generic API Key",
          description: "Generic API Key detected by Gitleaks",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "keys.ts",
              start_line: 1,
              end_line: 1,
              start_col: 17,
              end_col: 41,
              status: "unresolved",
              severity: "high",
              repo_name: "TestRepo",
              tool_name: "gitleaks",
              title: "Generic API Key",
              description: "Generic API Key detected by Gitleaks",
              help_uri: "",
              raw_rule_id: "generic-api-key",
              normalized_rule_id: "SECRET_GENERIC_API_KEY",
              code_fingerprint: "same_code_fp",
              fingerprint: "fp_gitleaks",
            },
          ],
        },
      ],
    };

    const result = await runCrossToolDeduplication(stage3Input, {
      repoName: "TestRepo",
      targetPath: repoDir,
      baseDir: outDir,
    });

    expect(result.merged_cross_tool_count).toBe(1);
    expect(result.issue_count).toBe(1);
    expect(result.total_occurrences).toBe(1);
    expect(result.issues[0].tools).toEqual(["semgrep", "gitleaks"]);
    expect(result.issues[0].occurrences[0].tools).toEqual(["semgrep", "gitleaks"]);
    expect(result.issues[0].occurrences[0].cst_hash).toMatch(/^[a-f0-9]{64}$/);

    const onDisk = JSON.parse(
      await fs.readFile(
        path.join(outDir, "deduplicated_unique_issue_and_occurrences.json"),
        "utf-8"
      )
    );
    expect(onDisk.total_occurrences).toBe(1);
  });

  it("never merges when cst_hash is null, normalized_rule_id differs, or code_fingerprint differs", async () => {
    await fs.writeFile(
      path.join(repoDir, "app.js"),
      `const preTax = eval(req.body.preTax);\n`,
      "utf-8"
    );

    const stage3Input: NormalizedDeduplicatedOutput = {
      repo_name: "TestRepo",
      tools: ["semgrep", "gitleaks"],
      issue_count: 3,
      total_occurrences: 4,
      issues: [
        // 1. Different normalized_rule_id on same CST & code_fingerprint -> MUST NOT merge
        {
          raw_rule_id: "eval-detected",
          normalized_rule_id: "CWE-95_EVAL_INJECTION",
          tool_name: "semgrep",
          repo_name: "TestRepo",
          severity: "high",
          title: "Eval detected",
          description: "Eval injection",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "app.js",
              start_line: 1,
              end_line: 1,
              start_col: 16,
              end_col: 36,
              status: "unresolved",
              severity: "high",
              repo_name: "TestRepo",
              tool_name: "semgrep",
              title: "Eval detected",
              description: "Eval injection",
              help_uri: "",
              raw_rule_id: "eval-detected",
              normalized_rule_id: "CWE-95_EVAL_INJECTION",
              code_fingerprint: "same_eval_fp",
              fingerprint: "fp1",
            },
          ],
        },
        {
          raw_rule_id: "code-string-concat",
          normalized_rule_id: "CWE-95_CODE_STRING_CONCAT",
          tool_name: "gitleaks",
          repo_name: "TestRepo",
          severity: "medium",
          title: "String concat",
          description: "Concat into eval",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "app.js",
              start_line: 1,
              end_line: 1,
              start_col: 16,
              end_col: 36,
              status: "unresolved",
              severity: "medium",
              repo_name: "TestRepo",
              tool_name: "gitleaks",
              title: "String concat",
              description: "Concat into eval",
              help_uri: "",
              raw_rule_id: "code-string-concat",
              normalized_rule_id: "CWE-95_CODE_STRING_CONCAT",
              code_fingerprint: "same_eval_fp",
              fingerprint: "fp2",
            },
          ],
        },
        // 2. Missing/unparseable file (cst_hash === null) -> MUST NOT merge even if everything else matches
        {
          raw_rule_id: "generic-api-key",
          normalized_rule_id: "SECRET_GENERIC_API_KEY",
          tool_name: "semgrep",
          repo_name: "TestRepo",
          severity: "high",
          title: "Secret",
          description: "Secret in missing file",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "missing.env",
              start_line: 1,
              end_line: 1,
              start_col: 1,
              end_col: 10,
              status: "unresolved",
              severity: "high",
              repo_name: "TestRepo",
              tool_name: "semgrep",
              title: "Secret",
              description: "Secret in missing file",
              help_uri: "",
              raw_rule_id: "generic-api-key",
              normalized_rule_id: "SECRET_GENERIC_API_KEY",
              code_fingerprint: "same_null_fp",
              fingerprint: "fp3",
            },
          ],
        },
        {
          raw_rule_id: "generic-api-key",
          normalized_rule_id: "SECRET_GENERIC_API_KEY",
          tool_name: "gitleaks",
          repo_name: "TestRepo",
          severity: "high",
          title: "Secret",
          description: "Secret in missing file",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "missing.env",
              start_line: 1,
              end_line: 1,
              start_col: 1,
              end_col: 10,
              status: "unresolved",
              severity: "high",
              repo_name: "TestRepo",
              tool_name: "gitleaks",
              title: "Secret",
              description: "Secret in missing file",
              help_uri: "",
              raw_rule_id: "generic-api-key",
              normalized_rule_id: "SECRET_GENERIC_API_KEY",
              code_fingerprint: "same_null_fp",
              fingerprint: "fp4",
            },
          ],
        },
      ],
    };

    const result = await runCrossToolDeduplication(stage3Input, {
      repoName: "TestRepo",
      targetPath: repoDir,
      baseDir: outDir,
    });

    expect(result.merged_cross_tool_count).toBe(0);
    expect(result.total_occurrences).toBe(4);
  });
});
