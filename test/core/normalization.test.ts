import { describe, it, expect, beforeEach, afterEach } from "vitest";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import {
  normalizeFilePath,
  normalizeRuleId,
  normalizeSeverity,
  runNormalization,
} from "../../packages/core/src/normalization/index.js";
import type { ToolLevelDeduplicatedOutput } from "../../packages/core/src/tool_level_deduplication/types.js";

describe("Stage 3: normalization", () => {
  const tmpDir = path.join(process.cwd(), ".tmp-test-normalization-stage3");

  beforeEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
    await fs.mkdir(tmpDir, { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("normalizes Windows paths and strips targetPath prefix", () => {
    const repoRoot = path.resolve("./my-repo");
    const absWinPath = `${repoRoot}\\app\\routes\\index.js`;
    expect(normalizeFilePath(absWinPath, repoRoot)).toBe("app/routes/index.js");
    expect(normalizeFilePath("%SRCROOT%/config/keys.ts")).toBe("config/keys.ts");
  });

  it("converges overlapping Gitleaks and Semgrep secret rules while keeping CVEs and distinct controls separate", () => {
    const gitleaksNorm = normalizeRuleId("gitleaks", "generic-api-key");
    const semgrepNorm = normalizeRuleId(
      "semgrep",
      "generic.secrets.security.detected-generic-secret.detected-generic-secret"
    );
    expect(gitleaksNorm).toBe("SECRET_GENERIC_API_KEY");
    expect(semgrepNorm).toBe("SECRET_GENERIC_API_KEY");

    expect(normalizeRuleId("trivy", "CVE-2024-45590")).toBe("PKG_VULN:CVE-2024-45590");
    expect(normalizeRuleId("trivy", "GHSA-4ffr-jq9g-5ffx")).toBe("PKG_VULN:GHSA-4FFR-JQ9G-5FFX");

    // Distinct Docker controls must stay separate
    expect(
      normalizeRuleId("semgrep", "yaml.docker-compose.security.no-new-privileges.no-new-privileges")
    ).not.toBe(
      normalizeRuleId("semgrep", "yaml.docker-compose.security.writable-filesystem-service.writable-filesystem-service")
    );
  });

  it("normalizes severities consistently", () => {
    expect(normalizeSeverity("error")).toBe("high");
    expect(normalizeSeverity("warning")).toBe("medium");
    expect(normalizeSeverity("note")).toBe("low");
    expect(normalizeSeverity("high")).toBe("high");
  });

  it("normalizes Stage 2 output and dynamically writes normalized_deduplicated_result.json", async () => {
    const stage2Input: ToolLevelDeduplicatedOutput = {
      repo_name: "NodeGoat",
      tools: ["semgrep", "gitleaks", "trivy"],
      issue_count: 3,
      total_occurrences: 3,
      issues: [
        {
          rule_id: "generic-api-key",
          tool_name: "gitleaks",
          repo_name: "NodeGoat",
          severity: "high",
          title: "Generic API Key",
          description: "Hardcoded API key",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "config\\keys.ts",
              start_line: 3,
              end_line: 3,
              start_col: 15,
              end_col: 40,
              status: "unresolved",
              severity: "high",
              repo_name: "NodeGoat",
              tool_name: "gitleaks",
              title: "Generic API Key",
              description: "Hardcoded API key",
              help_uri: "",
              code_fingerprint: "abc123",
              fingerprint: "oldfp1",
            },
          ],
        },
        {
          rule_id: "generic.secrets.security.detected-generic-secret.detected-generic-secret",
          tool_name: "semgrep",
          repo_name: "NodeGoat",
          severity: "high",
          title: "Detected generic secret",
          description: "Generic secret found",
          help_uri: "",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "./config/keys.ts",
              start_line: 3,
              end_line: 3,
              start_col: 15,
              end_col: 40,
              status: "unresolved",
              severity: "high",
              repo_name: "NodeGoat",
              tool_name: "semgrep",
              title: "Detected generic secret",
              description: "Generic secret found",
              help_uri: "",
              code_fingerprint: "abc123",
              fingerprint: "oldfp2",
            },
          ],
        },
        {
          rule_id: "CVE-2024-45590",
          tool_name: "trivy",
          repo_name: "NodeGoat",
          severity: "high",
          title: "body-parser DoS",
          description: "Denial of Service",
          help_uri: "https://avd.aquasec.com/nvd/cve-2024-45590",
          occurrence_count: 1,
          occurrences: [
            {
              file_path: "package-lock.json",
              start_line: 120,
              end_line: 120,
              start_col: 1,
              end_col: 1,
              status: "unresolved",
              severity: "high",
              repo_name: "NodeGoat",
              tool_name: "trivy",
              title: "body-parser DoS",
              description: "Denial of Service",
              help_uri: "https://avd.aquasec.com/nvd/cve-2024-45590",
              code_fingerprint: "cve123",
              fingerprint: "oldfp3",
            },
          ],
        },
      ],
    };

    const normalized = await runNormalization(stage2Input, { baseDir: tmpDir });

    expect(normalized.issue_count).toBe(3);
    expect(normalized.total_occurrences).toBe(3);

    const gitleaksOcc = normalized.issues[0].occurrences[0];
    const semgrepOcc = normalized.issues[1].occurrences[0];
    expect(gitleaksOcc.normalized_rule_id).toBe("SECRET_GENERIC_API_KEY");
    expect(semgrepOcc.normalized_rule_id).toBe("SECRET_GENERIC_API_KEY");
    expect(gitleaksOcc.file_path).toBe("config/keys.ts");
    expect(semgrepOcc.file_path).toBe("config/keys.ts");
    // Updated normalized fingerprints match when rule, path, and location match
    expect(gitleaksOcc.fingerprint).toBe(semgrepOcc.fingerprint);

    const trivyIssue = normalized.issues[2];
    expect(trivyIssue.normalized_rule_id).toBe("PKG_VULN:CVE-2024-45590");

    const onDisk = JSON.parse(
      await fs.readFile(path.join(tmpDir, "normalized_deduplicated_result.json"), "utf-8")
    );
    expect(onDisk.issue_count).toBe(3);
  });
});
