import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import * as fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { SupabaseClient } from "@supabase/supabase-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildDatabaseReadyOutput,
  deduplicateWithStats,
  defaultPersistenceAdapter,
  runScan,
  sanitizeEvidenceForDb,
  ScanAstCache,
  SupabasePersistenceAdapter,
  type DatabaseReadyOutput,
  type FingerprintedFinding,
  type ToolRunner,
  type ToolRunOptions,
  type ToolRunOutput,
} from "../../packages/core/src/index.js";
import * as toolsModule from "../../packages/core/src/Scanner/tools.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "rs-phase10-pipeline-"));
  tempDirs.push(dir);
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(dir, relPath);
    mkdirSync(path.dirname(absPath), { recursive: true });
    writeFileSync(absPath, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function mockToolRunnersFromMap(sarifByTool: Partial<Record<string, unknown>>) {
  return vi.spyOn(toolsModule, "getToolRunner").mockImplementation((toolName) => ({
    name: toolName,
    isAvailable: async () => true,
    buildArgs: () => [],
    run: async (opts: ToolRunOptions): Promise<ToolRunOutput> => {
      await fs.mkdir(path.dirname(opts.outputPath), { recursive: true });
      const payload = sarifByTool[toolName] ?? {
        version: "2.1.0",
        $schema:
          "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        runs: [],
      };
      await fs.writeFile(opts.outputPath, JSON.stringify(payload), "utf8");
      return {
        tool: toolName,
        status: "done",
        durationSec: 0.1,
        counts: { high: 1, medium: 0, low: 0 },
      };
    },
  } as unknown as ToolRunner));
}

function makeFullSemgrepSarif() {
  return {
    version: "2.1.0",
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "Semgrep OSS",
            rules: [
              {
                id: "js.eval-injection",
                name: "Eval Injection",
                shortDescription: { text: "Unsafe eval call" },
                properties: {
                  tags: ["security", "CWE-95"],
                  precision: "high",
                },
              },
            ],
          },
        },
        results: [
          {
            ruleId: "js.eval-injection",
            level: "error",
            message: { text: "Avoid eval with user input (first)" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/app.js" },
                  region: {
                    startLine: 2,
                    endLine: 2,
                    startColumn: 17,
                    endColumn: 28,
                    snippet: { text: "eval(input)" },
                  },
                },
              },
            ],
          },
          {
            ruleId: "js.eval-injection",
            level: "warning",
            message: { text: "Avoid eval with user input (second)" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/app.js" },
                  region: {
                    startLine: 3,
                    endLine: 3,
                    startColumn: 18,
                    endColumn: 29,
                    snippet: { text: "eval(input)" },
                  },
                },
              },
            ],
          },
          {
            ruleId: "js.eval-injection",
            level: "error",
            message: { text: "Missing file fallback test" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/missing.js" },
                  region: { startLine: 1, startColumn: 1, endColumn: 10 },
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

function makeFullTrivySarif() {
  return {
    version: "2.1.0",
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "Trivy",
            rules: [{ id: "CVE-2021-23337", name: "Command Injection in lodash" }],
          },
        },
        results: [
          {
            ruleId: "CVE-2021-23337",
            level: "error",
            message: {
              text: "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21\nVulnerability CVE-2021-23337",
            },
            properties: {
              PkgName: "lodash",
              InstalledVersion: "4.17.20",
              FixedVersion: "4.17.21",
              PkgID: "pkg:npm/lodash@4.17.20",
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "package-lock.json" },
                  region: { startLine: 10, startColumn: 1, endColumn: 5 },
                },
              },
            ],
          },
          {
            ruleId: "CVE-2021-23337",
            level: "warning",
            message: {
              text: "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21\nVulnerability CVE-2021-23337",
            },
            properties: {
              PkgName: "lodash",
              InstalledVersion: "4.17.20",
              FixedVersion: "4.17.21",
              PkgID: "pkg:npm/lodash@4.17.20",
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "package-lock.json" },
                  region: { startLine: 45, startColumn: 1, endColumn: 5 },
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

function makeFullGitleaksSarif(rawSecret: string) {
  return {
    version: "2.1.0",
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "Gitleaks",
            rules: [{ id: "github-pat", name: "GitHub Personal Access Token" }],
          },
        },
        results: [
          {
            ruleId: "github-pat",
            level: "error",
            message: { text: `Found secret ${rawSecret}` },
            partialFingerprints: {
              commitSha: "abcdef1234567",
              author: "Alice Example",
              authorEmail: "alice@example.com",
            },
            properties: {
              secretTag: rawSecret,
              "security-severity": "9.8",
              tags: ["secret"],
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: ".env" },
                  region: {
                    startLine: 2,
                    snippet: { text: rawSecret },
                  },
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

describe("Phase 10 — End-to-End Pipeline Integration", () => {
  it("propagates repoRoot, shared ScanAstCache, supplied scanRef, preserves safe evidence, sanitizes Gitleaks, and emits rs-db-v1 database-ready-findings.json", async () => {
    const rawSecret = "ghp_SUPERSECRETTOKENVALUEPHASE10999";
    const repoDir = createTempRepo({
      "src/app.js": [
        "function handle(input) {",
        "  const first = eval(input);",
        "  const second = eval(input);",
        "  return first + second;",
        "}",
      ].join("\n"),
      "package-lock.json": '{"name":"demo","dependencies":{"lodash":{"version":"4.17.20"}}}',
      ".env": `TOKEN=${rawSecret}\n`,
    });
    const outDir = createTempRepo({});
    const sarifOut = path.join(outDir, "result.sarif");
    const staleDbPath = path.join(outDir, "database-ready-findings.json");
    writeFileSync(staleDbPath, '{"stale":true}\n', "utf8");

    mockToolRunnersFromMap({
      semgrep: makeFullSemgrepSarif(),
      trivy: makeFullTrivySarif(),
      gitleaks: makeFullGitleaksSarif(rawSecret),
    });

    const getOrParseSpy = vi.spyOn(ScanAstCache.prototype, "getOrParse");
    const persistSpy = vi
      .spyOn(defaultPersistenceAdapter, "persistFromDeduplicatedFile")
      .mockResolvedValue({
        persisted: true,
        scanId: "db-scan-uuid-1",
        issuesUpserted: 5,
        occurrencesInserted: 6,
      });

    const summary = await runScan(["semgrep", "trivy", "gitleaks"], undefined, {
      targetPath: repoDir,
      outputPath: sarifOut,
      scanRef: "ci-run-42",
      organizationName: "acme-org",
      userName: "alice",
      sarifFiles: {
        semgrep: path.join(outDir, "semgrep.sarif"),
        trivy: path.join(outDir, "trivy.sarif"),
        gitleaks: path.join(outDir, "gitleaks.sarif"),
      },
    });

    // 1. Existing summary contract & persistence invocation
    expect(summary.savedPath).toBe(sarifOut);
    expect(summary.deduplication).toEqual({
      totalInput: 6,
      uniqueIssues: 5,
      duplicatesRemoved: 1,
    });
    expect(summary.persistence?.scanId).toBe("db-scan-uuid-1");
    expect(persistSpy).toHaveBeenCalledTimes(1);

    // 2. One shared ScanAstCache used for all Semgrep findings in the scan
    expect(getOrParseSpy).toHaveBeenCalledTimes(2); // 2 findings in src/app.js; src/missing.js misses before parse
    const firstCacheInstance = getOrParseSpy.mock.contexts[0];
    expect(getOrParseSpy.mock.contexts[1]).toBe(firstCacheInstance);

    // 3. Check fingerprinted-findings.json (strict evidence-stripped contract) + Semgrep AST + cache hit + missing-file fallback
    const fpPath = path.join(outDir, "fingerprinted-findings.json");
    const fpList = JSON.parse(readFileSync(fpPath, "utf8")) as FingerprintedFinding[];
    expect(fpList).toHaveLength(6);

    const semgrepFirst = fpList.find(
      (f) => f.scanner === "semgrep" && f.filePath === "src/app.js" && f.startLine === 2
    )!;
    const semgrepSecond = fpList.find(
      (f) => f.scanner === "semgrep" && f.filePath === "src/app.js" && f.startLine === 3
    )!;
    const semgrepMissing = fpList.find(
      (f) => f.scanner === "semgrep" && f.filePath === "src/missing.js"
    )!;

    expect(semgrepFirst.codeFingerprintStatus).toBe("generated");
    expect(semgrepFirst.codeFingerprintSource).toBe("ast");
    expect(semgrepFirst.codeFingerprint).toBeTruthy();
    expect(semgrepSecond.fingerprintDiagnostics?.astCacheHit).toBe(true);
    expect(semgrepFirst.issueFingerprint).not.toBe(semgrepSecond.issueFingerprint);
    expect(semgrepMissing.codeFingerprint).toBeNull();
    expect(semgrepMissing.codeFingerprintStatus).toBe("unavailable");
    expect(semgrepMissing.issueFingerprintStatus).toBe("fallback");

    // 4. deduplicated-findings.json remains a backward-compatible array of unique findings
    const dedupPath = path.join(outDir, "deduplicated-findings.json");
    const dedupArray = JSON.parse(readFileSync(dedupPath, "utf8")) as FingerprintedFinding[];
    expect(Array.isArray(dedupArray)).toBe(true);
    expect(dedupArray).toHaveLength(5);

    // 5. database-ready-findings.json follows rs-db-v1 strictly
    expect(existsSync(staleDbPath)).toBe(true);
    const dbReady = JSON.parse(readFileSync(staleDbPath, "utf8")) as DatabaseReadyOutput;
    expect(dbReady.schemaVersion).toBe("rs-db-v1");
    expect(dbReady.fingerprintVersion).toBe("rs-v2");
    expect(Number.isNaN(Date.parse(dbReady.generatedAt))).toBe(false);
    expect(dbReady.repoId).toBe(path.basename(repoDir));
    expect(dbReady.summary).toEqual({
      totalFindings: 6,
      uniqueIssues: 5,
      totalOccurrences: 6,
      duplicatesRemoved: 1,
    });
    expect(dbReady.issues).toHaveLength(5);
    expect(dbReady.occurrences).toHaveLength(6);

    // Every occurrence has parent repoId + issueFingerprint, array locations[], and supplied scanRef
    const issueMap = new Map(dbReady.issues.map((i) => [i.issueFingerprint, i]));
    for (const occ of dbReady.occurrences) {
      expect(occ.scanRef).toBe("ci-run-42");
      expect(Array.isArray(occ.locations)).toBe(true);
      const parent = issueMap.get(occ.issueFingerprint);
      expect(parent).toBeDefined();
      expect(occ.repoId).toBe(parent!.repoId);
    }

    // Safe Semgrep & Trivy evidence + metadata preserved in database-ready output
    const trivyDbIssue = dbReady.issues.find((i) => i.scanner === "trivy")!;
    expect(trivyDbIssue.occurrenceCount).toBe(2);
    expect(trivyDbIssue.duplicateCount).toBe(1);
    expect(trivyDbIssue.severity).toBe("high");
    expect(trivyDbIssue.evidence?.message).toContain("lodash");
    expect((trivyDbIssue.metadata.packageMetadata as { name?: string })?.name).toBe(
      "lodash"
    );

    const semgrepDbIssue = dbReady.issues.find(
      (i) => i.scanner === "semgrep" && i.filePath === "src/app.js"
    )!;
    expect(semgrepDbIssue.evidence?.snippet).toBeUndefined();
    expect(semgrepDbIssue.evidence?.message).toBe("Unsafe eval call");
    expect(semgrepDbIssue.metadata.fingerprintVersion).toBe("rs-v2");
    expect(semgrepDbIssue.metadata.ruleMetadata).toBeDefined();

    // Persistence adapter received all occurrences directly via issuesOverride
    const persistCall = persistSpy.mock.calls[0][0];
    const totalPassedOccurrences = persistCall.issuesOverride!.reduce(
      (sum, iss) => sum + iss.occurrences.length,
      0
    );
    expect(totalPassedOccurrences).toBe(6);

    // Raw secret never appears anywhere on disk or in persistence payload
    const allDiskArtifacts = [
      readFileSync(path.join(outDir, "normalized-findings.json"), "utf8"),
      readFileSync(fpPath, "utf8"),
      readFileSync(dedupPath, "utf8"),
      readFileSync(staleDbPath, "utf8"),
      JSON.stringify(persistCall.issuesOverride),
    ].join("\n");
    expect(allDiskArtifacts).not.toContain(rawSecret);
    expect(allDiskArtifacts).not.toContain("alice@example.com");
    expect(allDiskArtifacts).not.toContain("Alice Example");
    expect(allDiskArtifacts).not.toContain("secretTag");
  });

  it("generates one shared scanRef when omitted and excludes scanRef from all fingerprints", async () => {
    const repoDir = createTempRepo({
      "src/app.js": "function f(x) { return eval(x); }\n",
    });
    const outA = createTempRepo({});
    const outB = createTempRepo({});

    mockToolRunnersFromMap({
      semgrep: {
        version: "2.1.0",
        $schema:
          "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        runs: [
          {
            tool: { driver: { name: "Semgrep", rules: [{ id: "js.eval" }] } },
            results: [
              {
                ruleId: "js.eval",
                level: "error",
                message: { text: "eval" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "src/app.js" },
                      region: { startLine: 1, startColumn: 24, endColumn: 31 },
                    },
                  },
                ],
              },
            ],
          },
          {
            tool: { driver: { name: "Semgrep", rules: [{ id: "js.other" }] } },
            results: [
              {
                ruleId: "js.other",
                level: "warning",
                message: { text: "eval 2" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "src/app.js" },
                      region: { startLine: 1, startColumn: 24, endColumn: 31 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
    });

    await runScan(["semgrep"], undefined, {
      targetPath: repoDir,
      outputPath: path.join(outA, "result.sarif"),
      skipDatabasePersistence: true,
      sarifFiles: {
        semgrep: path.join(outA, "semgrep.sarif"),
        trivy: path.join(outA, "trivy.sarif"),
        gitleaks: path.join(outA, "gitleaks.sarif"),
      },
    });
    await runScan(["semgrep"], undefined, {
      targetPath: repoDir,
      outputPath: path.join(outB, "result.sarif"),
      skipDatabasePersistence: true,
      scanRef: "explicit-scan-ref-999",
      sarifFiles: {
        semgrep: path.join(outB, "semgrep.sarif"),
        trivy: path.join(outB, "trivy.sarif"),
        gitleaks: path.join(outB, "gitleaks.sarif"),
      },
    });

    const dbA = JSON.parse(
      readFileSync(path.join(outA, "database-ready-findings.json"), "utf8")
    ) as DatabaseReadyOutput;
    const dbB = JSON.parse(
      readFileSync(path.join(outB, "database-ready-findings.json"), "utf8")
    ) as DatabaseReadyOutput;

    expect(dbA.occurrences).toHaveLength(2);
    expect(dbA.occurrences[0].scanRef).toMatch(/^scan-/);
    expect(dbA.occurrences[0].scanRef).toBe(dbA.occurrences[1].scanRef);
    expect(dbB.occurrences[0].scanRef).toBe("explicit-scan-ref-999");

    // Different scanRef values produce identical codeFingerprint and issueFingerprint
    expect(dbA.issues.map((i) => i.issueFingerprint)).toEqual(
      dbB.issues.map((i) => i.issueFingerprint)
    );
    expect(dbA.issues.map((i) => i.codeFingerprint)).toEqual(
      dbB.issues.map((i) => i.codeFingerprint)
    );
  });

  it("removes stale database-ready-findings.json when a subsequent scan fails to merge SARIF", async () => {
    const outDir = createTempRepo({});
    const sarifOut = path.join(outDir, "result.sarif");
    const staleDbPath = path.join(outDir, "database-ready-findings.json");
    writeFileSync(staleDbPath, '{"stale":true}\n', "utf8");

    const invalidSarifPath = path.join(outDir, "semgrep.sarif");
    vi.spyOn(toolsModule, "getToolRunner").mockImplementation((toolName) => ({
      name: toolName,
      isAvailable: async () => true,
      buildArgs: () => [],
      run: async (opts: ToolRunOptions): Promise<ToolRunOutput> => {
        await fs.writeFile(opts.outputPath, "not-json", "utf8");
        return {
          tool: toolName,
          status: "done",
          durationSec: 0.1,
          counts: { high: 0, medium: 0, low: 0 },
        };
      },
    } as unknown as ToolRunner));

    await runScan(["semgrep"], undefined, {
      targetPath: outDir,
      outputPath: sarifOut,
      skipDatabasePersistence: true,
      sarifFiles: {
        semgrep: invalidSarifPath,
        trivy: path.join(outDir, "trivy.sarif"),
        gitleaks: path.join(outDir, "gitleaks.sarif"),
      },
    });

    expect(existsSync(staleDbPath)).toBe(false);
  });

  it("hardens sanitizeEvidenceForDb against nested/malformed Gitleaks payloads and forwards all occurrences to Supabase", async () => {
    const rawSecret = "ghp_NESTEDSECRET9876543210";
    const malformedEvidence = {
      message: `Secret leaked: ${rawSecret}`,
      snippet: rawSecret,
      rawDump: { secret: rawSecret },
      fingerprints: {
        commitSha: "abcdef1234567",
        date: "2026-01-15T10:20:30Z",
        authorEmail: "secret-leaker@example.com",
        invalidCommit: "not-a-sha!",
      },
      properties: {
        tags: ["secret", 123] as unknown as string[],
        severity: "critical",
        "security-severity": "9.9",
        nestedUnsafe: { rawSecret },
      },
    } as unknown as Parameters<typeof sanitizeEvidenceForDb>[1];

    const sanitized = sanitizeEvidenceForDb("gitleaks", malformedEvidence);
    expect(sanitized).not.toBeNull();
    expect(JSON.stringify(sanitized)).not.toContain(rawSecret);
    expect(JSON.stringify(sanitized)).not.toContain("secret-leaker@example.com");
    expect(JSON.stringify(sanitized)).not.toContain("rawDump");
    expect(JSON.stringify(sanitized)).not.toContain("nestedUnsafe");
    expect(sanitized!.fingerprints).toEqual({
      commitSha: "abcdef1234567",
      date: "2026-01-15T10:20:30Z",
    });
    expect(sanitized!.properties).toEqual({
      tags: ["secret"],
      severity: "critical",
      "security-severity": "9.9",
    });
    expect(sanitizeEvidenceForDb("gitleaks", ["invalid"] as unknown as null)).toBeNull();

    // Verify buildDatabaseReadyOutput non-mutation and locations fallback []
    const manualFinding: FingerprintedFinding = {
      repoId: "repo-manual",
      scanner: "semgrep",
      ruleId: "r-1",
      title: "Manual",
      normalizedTitle: "manual",
      severity: "low",
      filePath: "src/manual.js",
      startLine: 5,
      endLine: 5,
      startColumn: 1,
      endColumn: 10,
      codeFingerprint: "cf-1",
      issueFingerprint: "if-1",
      evidence: { message: "msg", tags: ["a"] },
    };
    const manualSnapshot = JSON.stringify(manualFinding);
    const dedup = deduplicateWithStats([manualFinding]);
    const dbOut = buildDatabaseReadyOutput(dedup, { repoId: "repo-manual" });
    dbOut.occurrences[0].locations.push({
      filePath: "x",
      startLine: 1,
      endLine: 1,
      startColumn: 1,
      endColumn: 2,
    });
    expect(JSON.stringify(manualFinding)).toBe(manualSnapshot);

    // Verify SupabasePersistenceAdapter inserts all occurrences without leaking secrets
    const insertedOccurrences: Record<string, unknown>[][] = [];
    const mockSupabase = {
      schema: () => ({
        from: (table: string) => {
          if (table === "scans") {
            return {
              insert: () => ({
                select: () => ({
                  single: async () => ({ data: { id: "scan-row-1" }, error: null }),
                }),
              }),
              update: () => ({ eq: async () => ({ error: null }) }),
            };
          }
          if (table === "issues") {
            return {
              select: () => ({
                eq: () => ({
                  eq: () => ({
                    maybeSingle: async () => ({ data: null, error: null }),
                  }),
                }),
              }),
              insert: () => ({
                select: () => ({
                  single: async () => ({ data: { id: "issue-row-1" }, error: null }),
                }),
              }),
            };
          }
          if (table === "issue_occurrences") {
            return {
              insert: async (rows: Record<string, unknown>[]) => {
                insertedOccurrences.push(rows);
                return { error: null };
              },
            };
          }
          return {};
        },
      }),
    } as unknown as SupabaseClient;

    vi.spyOn(
      await import("../../packages/core/src/Database/authentication.js"),
      "authenticateAndResolveContext"
    ).mockResolvedValue({
      allowed: true,
      organizationId: "org-1",
      repositoryId: "repo-row-1",
      userId: "user-row-1",
    });

    const adapter = new SupabasePersistenceAdapter(() => ({
      client: mockSupabase,
      isDummy: false,
    }));

    const dedupGitleaks = deduplicateWithStats([
      {
        ...manualFinding,
        scanner: "gitleaks",
        ruleId: "github-pat",
        filePath: ".env",
        issueFingerprint: "if-gitleaks-1",
        codeFingerprint: null,
        evidence: malformedEvidence,
      },
      {
        ...manualFinding,
        scanner: "gitleaks",
        ruleId: "github-pat",
        filePath: ".env",
        startLine: 9,
        issueFingerprint: "if-gitleaks-1",
        codeFingerprint: null,
        evidence: malformedEvidence,
      },
    ]);

    const persistRes = await adapter.persistFromDeduplicatedFile({
      deduplicatedFilePath: path.join(createTempRepo({}), "unused.json"),
      targetPath: ".",
      organizationName: "org",
      userName: "user",
      toolsRequested: ["gitleaks"],
      toolResults: [
        {
          tool: "gitleaks",
          status: "done",
          durationSec: 0.1,
          counts: { high: 2, medium: 0, low: 0 },
        },
      ],
      issuesOverride: dedupGitleaks.issues,
    });

    expect(persistRes.persisted).toBe(true);
    expect(persistRes.issuesUpserted).toBe(1);
    expect(persistRes.occurrencesInserted).toBe(2);
    expect(insertedOccurrences[0]).toHaveLength(2);
    expect(JSON.stringify(insertedOccurrences)).not.toContain(rawSecret);
  });
});
