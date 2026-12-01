import { describe, it, expect } from "vitest";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  normalizeAndSaveSarif,
  normalizeAndSaveSarifSync,
  normalizeScanner,
  normalizeSarif,
  normalizeSarifFile,
  normalizeSarifFileSync,
  normalizeTitle,
  toRepoRelativePath,
  type NormalizableSarifLog,
} from "../../packages/core/src/Normalization/normalize.js";

const SAMPLE_RESULT_SARIF: NormalizableSarifLog = {
  $schema: "https://json.schemastore.org/sarif-2.1.0.json",
  version: "2.1.0",
  runs: [
    {
      tool: {
        driver: {
          name: "Trivy",
          fullName: "Trivy Vulnerability Scanner",
          rules: [],
        },
      },
      results: [],
      originalUriBaseIds: {
        ROOTPATH: {
          uri: "file:///C:/Users/HP/Desktop/emosense-companion/",
        },
      },
    },
    {
      tool: {
        driver: {
          name: "Semgrep OSS",
          rules: [
            {
              id: "generic.secrets.security.detected-jwt-token.detected-jwt-token",
              name: "generic.secrets.security.detected-jwt-token.detected-jwt-token",
              defaultConfiguration: { level: "error" },
              shortDescription: {
                text: "Semgrep Finding: generic.secrets.security.detected-jwt-token.detected-jwt-token",
              },
              properties: {
                tags: ["CWE-321", "security"],
              },
            },
            {
              id: "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
              defaultConfiguration: { level: "warning" },
              shortDescription: {
                text: "Semgrep Finding: yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
              },
            },
          ],
        },
      },
      results: [
        {
          ruleId:
            "generic.secrets.security.detected-jwt-token.detected-jwt-token",
          fingerprints: { "matchBasedId/v1": "requires login" },
          message: { text: "JWT token detected" },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: "C:\\Users\\HP\\Desktop\\emosense-companion\\.env",
                },
                region: {
                  startLine: 2,
                  endLine: 2,
                  startColumn: 32,
                  endColumn: 197,
                  snippet: {
                    text: 'VITE_SUPABASE_PUBLISHABLE_KEY="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sample"',
                  },
                },
              },
            },
          ],
        },
        {
          ruleId:
            "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
          message: {
            text: "GitHub Actions step uses a mutable tag or branch reference.",
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: "C:\\Users\\HP\\Desktop\\emosense-companion\\.github\\workflows\\quality.yml",
                },
                region: {
                  startLine: 16,
                  endLine: 16,
                  startColumn: 9,
                  endColumn: 34,
                  snippet: { text: "      - uses: actions/checkout@v4" },
                },
              },
            },
          ],
        },
      ],
    },
    {
      tool: {
        driver: {
          name: "gitleaks",
          rules: [
            {
              id: "jwt",
              shortDescription: {
                text: "Uncovered a JSON Web Token, which may lead to unauthorized access to web applications and sensitive user data.",
              },
            },
          ],
        },
      },
      results: [
        {
          ruleId: "jwt",
          partialFingerprints: { commitSha: "" },
          message: {
            text: "jwt has detected secret for file C:/Users/HP/Desktop/emosense-companion/.env.",
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: "C:/Users/HP/Desktop/emosense-companion/.env",
                },
                region: {
                  startLine: 2,
                  endLine: 2,
                  startColumn: 33,
                  endColumn: 241,
                  snippet: {
                    text: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sample",
                  },
                },
              },
            },
          ],
        },
      ],
    },
  ],
};

describe("SARIF Normalization (PostgreSQL Sprint 2 Schema)", () => {
  it("normalizes scanner driver names to DB enum values", () => {
    expect(normalizeScanner("Semgrep OSS")).toBe("semgrep");
    expect(normalizeScanner("Trivy")).toBe("trivy");
    expect(normalizeScanner("gitleaks")).toBe("gitleaks");
    expect(() => normalizeScanner("unknown-tool")).toThrow(
      /Unsupported scanner driver/
    );
  });

  it("normalizes titles and strips repo root for repository-relative CODEOWNERS paths", () => {
    expect(
      normalizeTitle(
        "Semgrep Finding: generic.secrets.security.detected-jwt-token.detected-jwt-token"
      )
    ).toBe(
      "semgrep-finding-generic-secrets-security-detected-jwt-token-detected-jwt-token"
    );

    expect(
      toRepoRelativePath(
        "C:\\Users\\HP\\Desktop\\emosense-companion\\.github\\workflows\\quality.yml",
        ["C:/Users/HP/Desktop/emosense-companion"],
        "emosense-companion"
      )
    ).toBe(".github/workflows/quality.yml");
  });

  it("normalizes multi-run result.sarif into DB-aligned issues and issue_occurrences fields", () => {
    const findings = normalizeSarif(SAMPLE_RESULT_SARIF);

    expect(findings).toHaveLength(3);
    // Updated for Phase 3: includes locations[], scannerFingerprints, packageMetadata, and ruleMetadata
    expect(findings[0]).toEqual({
      repoId: "emosense-companion",
      scanner: "semgrep",
      ruleId:
        "generic.secrets.security.detected-jwt-token.detected-jwt-token",
      title:
        "Semgrep Finding: generic.secrets.security.detected-jwt-token.detected-jwt-token",
      normalizedTitle:
        "semgrep-finding-generic-secrets-security-detected-jwt-token-detected-jwt-token",
      severity: "high",
      filePath: ".env",
      startLine: 2,
      endLine: 2,
      startColumn: 32,
      endColumn: 197,
      codeFingerprint: null,
      locations: [
        {
          filePath: ".env",
          startLine: 2,
          endLine: 2,
          startColumn: 32,
          endColumn: 197,
        },
      ],
      scannerFingerprints: {
        fingerprints: { "matchBasedId/v1": "requires login" },
        partialFingerprints: {},
      },
      packageMetadata: null,
      ruleMetadata: {
        id: "generic.secrets.security.detected-jwt-token.detected-jwt-token",
        name: "generic.secrets.security.detected-jwt-token.detected-jwt-token",
        shortDescription:
          "Semgrep Finding: generic.secrets.security.detected-jwt-token.detected-jwt-token",
        tags: ["CWE-321", "security"],
      },
      evidence: {
        message:
          "Semgrep Finding: generic.secrets.security.detected-jwt-token.detected-jwt-token",
        driverName: "Semgrep OSS",
        normalizedTitle:
          "semgrep-finding-generic-secrets-security-detected-jwt-token-detected-jwt-token",
        tags: ["CWE-321", "security"],
        fingerprints: { "matchBasedId/v1": "requires login" },
      },
    });
    expect(findings[0].evidence.snippet).toBeUndefined();
    expect(JSON.stringify(findings[0])).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sample");

    expect(findings[1]).toMatchObject({
      repoId: "emosense-companion",
      scanner: "semgrep",
      severity: "medium",
      filePath: ".github/workflows/quality.yml",
      startLine: 16,
      endLine: 16,
      startColumn: 9,
      endColumn: 34,
    });

    expect(findings[2]).toMatchObject({
      repoId: "emosense-companion",
      scanner: "gitleaks",
      ruleId: "jwt",
      severity: "high",
      filePath: ".env",
      startLine: 2,
      endLine: 2,
      startColumn: 33,
      endColumn: 241,
      codeFingerprint: null,
    });
    expect(findings[2].evidence.snippet).toBeUndefined();
  });

  it("enforces positive integer line/column constraints and maps CVSS/unknown severities", () => {
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Trivy",
              rules: [
                {
                  id: "CVE-2024-9999",
                  properties: { "security-severity": "9.8" },
                },
                {
                  id: "TRIVY-UNKNOWN",
                },
              ],
            },
          },
          results: [
            {
              ruleId: "CVE-2024-9999",
              message: { text: "Critical vulnerability" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "package.json" },
                    region: { startLine: 0, endLine: -1, startColumn: 0 },
                  },
                },
              ],
            },
            {
              ruleId: "TRIVY-UNKNOWN",
              message: { text: "Unclassified issue" },
              partialFingerprints: { primaryLocationLineHash: "abc123hash" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "./Dockerfile" },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const findings = normalizeSarif(sarif, { repoId: "NodeGoat" });
    expect(findings[0].severity).toBe("critical");
    expect(findings[0].startLine).toBeNull();
    expect(findings[0].endLine).toBeNull();
    expect(findings[0].startColumn).toBeNull();
    expect(findings[1].severity).toBe("unknown");
    expect(findings[1].filePath).toBe("Dockerfile");
    // Phase 3 contract: raw SARIF partialFingerprints are kept in scannerFingerprints, not copied to codeFingerprint
    expect(findings[1].codeFingerprint).toBeNull();
    expect(findings[1].scannerFingerprints).toEqual({
      fingerprints: {},
      partialFingerprints: { primaryLocationLineHash: "abc123hash" },
    });
  });

  it("reads and normalizes a result.sarif file from disk (sync and async)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sarif-norm-"));
    const sarifPath = join(dir, "result.sarif");

    try {
      writeFileSync(sarifPath, JSON.stringify(SAMPLE_RESULT_SARIF), "utf8");
      const syncFindings = normalizeSarifFileSync(sarifPath);
      const asyncFindings = await normalizeSarifFile(sarifPath);
      expect(syncFindings).toHaveLength(3);
      expect(asyncFindings).toEqual(syncFindings);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes normalized-findings.json from result.sarif (sync and async)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sarif-norm-out-"));
    const sarifPath = join(dir, "result.sarif");
    const syncOutPath = join(dir, "normalized-sync.json");
    const asyncOutPath = join(dir, "normalized-async.json");

    try {
      writeFileSync(sarifPath, JSON.stringify(SAMPLE_RESULT_SARIF), "utf8");

      const syncRes = normalizeAndSaveSarifSync(sarifPath, syncOutPath);
      const asyncRes = await normalizeAndSaveSarif(sarifPath, asyncOutPath);

      expect(existsSync(syncOutPath)).toBe(true);
      expect(existsSync(asyncOutPath)).toBe(true);
      expect(syncRes.findings).toHaveLength(3);
      expect(asyncRes.findings).toEqual(syncRes.findings);
      expect(JSON.parse(readFileSync(asyncOutPath, "utf8"))).toEqual(
        syncRes.findings
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("throws on invalid SARIF payload without runs", () => {
    expect(() => normalizeSarif({} as NormalizableSarifLog)).toThrow(
      /Invalid SARIF payload/
    );
  });

  it("keeps scanner-provided fingerprints separate from ReleaseShield codeFingerprint", () => {
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep OSS", rules: [{ id: "js.eval" }] } },
          results: [
            {
              ruleId: "js.eval",
              message: { text: "Avoid eval" },
              fingerprints: { "matchBasedId/v1": "semgrep-hash-1" },
              partialFingerprints: { primaryLocationLineHash: "line-hash-99" },
              locations: [
                { physicalLocation: { artifactLocation: { uri: "src/app.js" }, region: { startLine: 5 } } },
              ],
            },
          ],
        },
      ],
    };

    const [finding] = normalizeSarif(sarif, { repoId: "demo-repo" });
    expect(finding.codeFingerprint).toBeNull();
    expect(finding.scannerFingerprints).toEqual({
      fingerprints: { "matchBasedId/v1": "semgrep-hash-1" },
      partialFingerprints: { primaryLocationLineHash: "line-hash-99" },
    });
  });

  it("sanitizes Gitleaks secrets and sensitive metadata before normalized-findings.json is written", () => {
    const dir = mkdtempSync(join(tmpdir(), "sarif-gitleaks-safe-"));
    const sarifPath = join(dir, "result.sarif");
    const outPath = join(dir, "normalized-findings.json");
    const fakeSecret = ["ghp", "FakeSyntheticSecret9876543210"].join("_");

    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "gitleaks", rules: [{ id: "github-pat" }] } },
          results: [
            {
              ruleId: "github-pat",
              message: {
                text: `github-pat detected secret ${fakeSecret} in .env`,
              },
              partialFingerprints: {
                commitSha: "deadbeef1234",
                date: "2026-11-01T00:00:00Z",
                email: "dev@example.com",
                author: "Example Dev",
                commitMessage: `Add key ${fakeSecret}`,
              },
              properties: {
                Secret: fakeSecret,
                Match: fakeSecret,
                tags: ["secret"],
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: ".env" },
                    region: {
                      startLine: 3,
                      snippet: { text: fakeSecret },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    try {
      writeFileSync(sarifPath, JSON.stringify(sarif), "utf8");
      const { findings } = normalizeAndSaveSarifSync(sarifPath, outPath, {
        repoId: "demo-repo",
      });
      const persistedText = readFileSync(outPath, "utf8");

      expect(persistedText).not.toContain(fakeSecret);
      expect(persistedText).not.toContain("dev@example.com");
      expect(persistedText).not.toContain("Example Dev");
      expect(persistedText).not.toContain("Add key");
      expect(findings[0].evidence.snippet).toBeUndefined();
      expect(findings[0].evidence.message).toBe(
        "github-pat detected a potential secret in .env"
      );
      expect(findings[0].scannerFingerprints).toEqual({
        fingerprints: {},
        partialFingerprints: {
          commitSha: "deadbeef1234",
          date: "2026-11-01T00:00:00Z",
        },
      });
      expect(findings[0].sarifProperties).toEqual({ tags: ["secret"] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks arbitrary non-regex Gitleaks secrets across title, message, locationMessage, nested properties, and fingerprints", () => {
    const unknownFormatSecret = "unusual_synthetic_vendor_secret_xyz987";
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "gitleaks", rules: [] } },
          results: [
            {
              // No ruleId: verifies title does not fall back to unsanitized message.text
              message: {
                text: `Detected credential ${unknownFormatSecret} inside config`,
              },
              partialFingerprints: {
                commitSha: unknownFormatSecret,
                date: `not-a-date-${unknownFormatSecret}`,
                author: unknownFormatSecret,
              },
              properties: {
                tags: [`secret=${unknownFormatSecret}`, "safe-tag"],
                details: { nestedSecret: unknownFormatSecret },
              },
              locations: [
                {
                  message: { text: `Primary leak: ${unknownFormatSecret}` },
                  physicalLocation: {
                    artifactLocation: { uri: "src/config.js" },
                    region: {
                      startLine: 10,
                      snippet: { text: unknownFormatSecret },
                    },
                  },
                },
                {
                  message: { text: `Secondary leak: ${unknownFormatSecret}` },
                  physicalLocation: {
                    artifactLocation: { uri: "src/backup.js" },
                    region: {
                      startLine: 20,
                      snippet: { text: unknownFormatSecret },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const [finding] = normalizeSarif(sarif, { repoId: "demo-repo" });
    const serialized = JSON.stringify(finding);

    expect(serialized).not.toContain(unknownFormatSecret);
    expect(finding.title).toBe("Gitleaks Secret Finding");
    expect(finding.locations?.[0].locationMessage).toBeUndefined();
    expect(finding.locations?.[1].locationMessage).toBeUndefined();
    expect(finding.scannerFingerprints).toEqual({
      fingerprints: {},
      partialFingerprints: {},
    });
    expect(finding.sarifProperties).toEqual({ tags: ["safe-tag"] });
  });

  it("normalizes Unix and Windows URIs while preserving exact path case", () => {
    expect(
      toRepoRelativePath(
        "file:///Users/dev/MyRepo/src/AuthService.js",
        ["/Users/dev/MyRepo"],
        "MyRepo"
      )
    ).toBe("src/AuthService.js");

    expect(
      toRepoRelativePath(
        "file:///C:/Users/Dev/MyRepo/src/AuthService.js",
        ["C:/Users/Dev/MyRepo"],
        "MyRepo"
      )
    ).toBe("src/AuthService.js");

    expect(
      toRepoRelativePath(
        "src\\utils\\..\\Components\\Header.jsx",
        [],
        "MyRepo"
      )
    ).toBe("src/Components/Header.jsx");
  });

  it("rejects path traversal, UNC paths, drive-relative paths, and external absolute paths", () => {
    expect(toRepoRelativePath("../etc/passwd", ["/repo"], "repo")).toBe("unknown");
    expect(
      toRepoRelativePath("src/../../outside.js", ["/repo"], "repo")
    ).toBe("unknown");
    expect(
      toRepoRelativePath("%2e%2e/%2e%2e/secret.js", ["/repo"], "repo")
    ).toBe("unknown");
    expect(
      toRepoRelativePath("%2e%2e%5csecret.js", ["/repo"], "repo")
    ).toBe("unknown");
    expect(toRepoRelativePath("/etc/passwd", ["/repo"], "repo")).toBe("unknown");
    expect(
      toRepoRelativePath("\\\\fileserver\\share\\secret.js", ["/repo"], "repo")
    ).toBe("unknown");
    expect(toRepoRelativePath("C:secret.js", ["C:/repo"], "repo")).toBe("unknown");
    expect(
      toRepoRelativePath("C:\\Windows\\System32\\cmd.exe", ["C:/repo"], "repo")
    ).toBe("unknown");
  });

  it("rejects symlinks (including chained dangling symlinks) escaping repoRoot while allowing safe in-repo symlinks", () => {
    const baseDir = mkdtempSync(join(tmpdir(), "sarif-symlink-"));
    const repoDir = join(baseDir, "repo");
    const outsideDir = join(baseDir, "outside");

    try {
      mkdirSync(join(repoDir, "src"), { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const safeTarget = join(repoDir, "src", "real.js");
      const outsideTarget = join(outsideDir, "secret.js");
      writeFileSync(safeTarget, "const a = 1;\n", "utf8");
      writeFileSync(outsideTarget, "const s = 2;\n", "utf8");

      symlinkSync(outsideTarget, join(repoDir, "src", "escape.js"));
      symlinkSync(join(outsideDir, "missing.js"), join(repoDir, "src", "dangling-escape.js"));
      symlinkSync(join(repoDir, "src", "dangling-escape.js"), join(repoDir, "src", "chained-dangling.js"));
      symlinkSync(safeTarget, join(repoDir, "src", "safe-alias.js"));

      expect(
        toRepoRelativePath("src/escape.js", [repoDir], "repo", { repoRoot: repoDir })
      ).toBe("unknown");
      expect(
        toRepoRelativePath("src/dangling-escape.js", [repoDir], "repo", { repoRoot: repoDir })
      ).toBe("unknown");
      expect(
        toRepoRelativePath("src/chained-dangling.js", [repoDir], "repo", { repoRoot: repoDir })
      ).toBe("unknown");
      expect(
        toRepoRelativePath("src/safe-alias.js", [repoDir], "repo", { repoRoot: repoDir })
      ).toBe("src/safe-alias.js");
    } finally {
      rmSync(baseDir, { recursive: true, force: true });
    }
  });

  it("preserves all SARIF locations for multi-location findings", () => {
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep", rules: [{ id: "taint-flow" }] } },
          results: [
            {
              ruleId: "taint-flow",
              message: { text: "Tainted data flow" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/routes.js" },
                    region: { startLine: 10, endLine: 10, startColumn: 3, endColumn: 20 },
                  },
                  message: { text: "Source" },
                },
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/db.js" },
                    region: { startLine: 42, endLine: 43, startColumn: 5, endColumn: 18 },
                  },
                  message: { text: "Sink" },
                },
              ],
            },
          ],
        },
      ],
    };

    const [finding] = normalizeSarif(sarif, { repoId: "app" });
    expect(finding.filePath).toBe("src/routes.js");
    expect(finding.locations).toEqual([
      {
        filePath: "src/routes.js",
        startLine: 10,
        endLine: 10,
        startColumn: 3,
        endColumn: 20,
        locationMessage: "Source",
      },
      {
        filePath: "src/db.js",
        startLine: 42,
        endLine: 43,
        startColumn: 5,
        endColumn: 18,
        locationMessage: "Sink",
      },
    ]);
  });

  it("extracts Trivy package metadata from structured SARIF properties before message fallback", () => {
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Trivy",
              rules: [{ id: "CVE-2024-1111" }, { id: "CVE-2024-2222" }],
            },
          },
          results: [
            {
              ruleId: "CVE-2024-1111",
              // Deliberately differs from structured properties to prove structured data wins
              message: { text: "Package: wrong-from-message\nInstalled Version: 0.0.1" },
              properties: {
                PkgName: "express",
                PkgType: "npm",
                InstalledVersion: "4.18.2",
                FixedVersion: "4.19.2",
                purl: "pkg:npm/express@4.18.2",
              },
              locations: [
                { physicalLocation: { artifactLocation: { uri: "package-lock.json" } } },
              ],
            },
            {
              ruleId: "CVE-2024-2222",
              message: { text: "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21" },
              locations: [
                { physicalLocation: { artifactLocation: { uri: "package-lock.json" } } },
              ],
            },
          ],
        },
      ],
    };

    const findings = normalizeSarif(sarif, { repoId: "app" });
    expect(findings[0].packageMetadata).toEqual({
      name: "express",
      ecosystem: "npm",
      installedVersion: "4.18.2",
      fixedVersion: "4.19.2",
      purl: "pkg:npm/express@4.18.2",
    });
    expect(findings[1].packageMetadata).toEqual({
      name: "lodash",
      ecosystem: null,
      installedVersion: "4.17.20",
      fixedVersion: "4.17.21",
      purl: null,
    });
  });

  it("handles missing and malformed metadata gracefully without crashing", () => {
    const sarif: NormalizableSarifLog = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Trivy", rules: [] } },
          results: [
            {
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "%E0%A4%A" },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const [finding] = normalizeSarif(sarif);
    expect(finding.repoId).toBe("unknown-repo");
    expect(finding.ruleId).toBeNull();
    expect(finding.title).toBe("Untitled Finding");
    expect(finding.severity).toBe("unknown");
    expect(finding.startLine).toBeNull();
    expect(finding.packageMetadata).toBeNull();
    expect(finding.ruleMetadata).toBeNull();
    expect(finding.codeFingerprint).toBeNull();
  });
});
