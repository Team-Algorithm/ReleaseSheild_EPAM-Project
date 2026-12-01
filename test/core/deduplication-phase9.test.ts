import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeDeduplicationStatistics,
  deduplicateWithStats,
  fingerprintFinding,
  fingerprintFindingWithOptions,
  writeDeduplicatedFindings,
  type DatabaseReadyIssue,
  type DatabaseReadyOccurrence,
  type FingerprintedFinding,
  type NormalizedFinding,
} from "../../packages/core/src/index.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "rs-phase9-dedup-"));
  tempDirs.push(dir);
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(dir, relPath);
    mkdirSync(path.dirname(absPath), { recursive: true });
    writeFileSync(absPath, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeNormalized(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  const title = overrides.title ?? "SQL Injection";
  return {
    repoId: "repo-alpha",
    scanner: "semgrep",
    ruleId: "javascript.lang.security.audit.eval",
    title,
    normalizedTitle: "sql-injection",
    severity: "high",
    filePath: "src/app.js",
    startLine: 2,
    endLine: 2,
    startColumn: 10,
    endColumn: 21,
    codeFingerprint: null,
    evidence: {
      message: `${title} detected`,
      snippet: "eval(input)",
    },
    ...overrides,
  };
}

function makeFingerprinted(
  overrides: Partial<FingerprintedFinding> = {}
): FingerprintedFinding {
  return {
    ...(makeNormalized() as unknown as FingerprintedFinding),
    codeFingerprint: "code-fp-1",
    issueFingerprint: "issue-fp-1",
    ...overrides,
  };
}

describe("Phase 9 — Exact Deduplication Strategy", () => {
  it("groups same repo + same issueFingerprint into 1 Issue with preserved occurrences", () => {
    const f1 = makeFingerprinted({
      repoId: "repo-1",
      issueFingerprint: "fp-same",
      startLine: 10,
      severity: "medium",
      scanRef: "scan-1",
    });
    const f2 = makeFingerprinted({
      repoId: "repo-1",
      issueFingerprint: "fp-same",
      startLine: 11,
      severity: "critical",
      scanRef: "scan-2",
    });

    const result = deduplicateWithStats([f1, f2]);
    const stats = computeDeduplicationStatistics(result);

    expect(result.issues).toHaveLength(1);
    expect(result.uniqueFindings).toHaveLength(1);
    expect(result.duplicateFindings).toHaveLength(1);
    expect(result.issues[0]).toMatchObject({
      repoId: "repo-1",
      fingerprint: "fp-same",
      severity: "critical",
      scanner: "semgrep",
      ruleId: "javascript.lang.security.audit.eval",
      filePath: "src/app.js",
      codeFingerprint: "code-fp-1",
      occurrenceCount: 2,
      duplicateCount: 1,
    });
    expect(result.issues[0].occurrences).toHaveLength(2);
    expect(result.issues[0].occurrences[0].scanRef).toBe("scan-1");
    expect(result.issues[0].occurrences[1].scanRef).toBe("scan-2");
    expect(result.issues[0].occurrences[0].severity).toBe("medium");
    expect(result.issues[0].occurrences[1].severity).toBe("critical");

    expect(stats).toEqual({
      totalFindings: 2,
      uniqueIssues: 1,
      totalOccurrences: 2,
      duplicatesRemoved: 1,
    });
  });

  it("isolates different repos even when issueFingerprint matches", () => {
    const f1 = makeFingerprinted({ repoId: "repo-a", issueFingerprint: "fp-shared" });
    const f2 = makeFingerprinted({ repoId: "repo-b", issueFingerprint: "fp-shared" });

    const result = deduplicateWithStats([f1, f2]);
    expect(result.issues).toHaveLength(2);
    expect(result.issues.map((i) => i.repoId)).toEqual(["repo-a", "repo-b"]);
    expect(computeDeduplicationStatistics(result)).toEqual({
      totalFindings: 2,
      uniqueIssues: 2,
      totalOccurrences: 2,
      duplicatesRemoved: 0,
    });
  });

  it("keeps distinct issueFingerprints in the same repo separate", () => {
    const f1 = makeFingerprinted({ repoId: "repo-a", issueFingerprint: "fp-1" });
    const f2 = makeFingerprinted({ repoId: "repo-a", issueFingerprint: "fp-2" });

    const result = deduplicateWithStats([f1, f2]);
    expect(result.issues).toHaveLength(2);
    expect(result.duplicatesRemoved).toBe(0);
  });

  it("never collapses missing, null, sentinel, or unidentifiable issueFingerprints together", () => {
    const unidentifiableA = {
      repoId: "repo-a",
      scanner: "semgrep",
      ruleId: null,
      title: "",
      normalizedTitle: "",
      severity: "low",
      filePath: "unknown",
      startLine: null,
      endLine: null,
      startColumn: null,
      endColumn: null,
      codeFingerprint: null,
      issueFingerprint: null as unknown as string,
    } as FingerprintedFinding;

    const unidentifiableB = {
      ...unidentifiableA,
      issueFingerprint: "null",
    };

    const unidentifiableC = {
      ...unidentifiableA,
      issueFingerprint: "undefined",
    };

    const identifiableA = makeFingerprinted({
      repoId: "repo-a",
      ruleId: "rule-one",
      filePath: "src/one.ts",
      issueFingerprint: "   ",
    });

    const identifiableB = makeFingerprinted({
      repoId: "repo-a",
      ruleId: "rule-two",
      filePath: "src/two.ts",
      issueFingerprint: "",
    });

    const result = deduplicateWithStats([
      unidentifiableA,
      unidentifiableB,
      unidentifiableC,
      identifiableA,
      identifiableB,
    ]);

    expect(result.issues).toHaveLength(5);
    expect(result.duplicatesRemoved).toBe(0);
    expect(result.issues[0].fingerprint).toMatch(/^unavailable:finding:/);
    expect(result.issues[1].fingerprint).toMatch(/^unavailable:finding:/);
    expect(result.issues[0].fingerprint).not.toBe(result.issues[1].fingerprint);
  });

  it("enforces scanner-specific isolation across Semgrep, Trivy, and Gitleaks", () => {
    const semgrepFinding = fingerprintFinding(
      makeNormalized({
        scanner: "semgrep",
        ruleId: "CVE-2024-9999",
        filePath: "package-lock.json",
        title: "Vulnerable dependency usage",
      })
    );
    const trivyFinding = fingerprintFinding(
      makeNormalized({
        scanner: "trivy",
        ruleId: "CVE-2024-9999",
        filePath: "package-lock.json",
        title: "Vulnerable dependency usage",
      })
    );
    const gitleaksFinding = fingerprintFinding(
      makeNormalized({
        scanner: "gitleaks",
        ruleId: "CVE-2024-9999",
        filePath: "package-lock.json",
        title: "Vulnerable dependency usage",
        evidence: { message: "secret", snippet: "ghp_1234567890abcdef" },
      })
    );

    const result = deduplicateWithStats([
      semgrepFinding,
      trivyFinding,
      gitleaksFinding,
    ]);

    expect(result.issues).toHaveLength(3);
    expect(result.issues.map((i) => i.scanner)).toEqual([
      "semgrep",
      "trivy",
      "gitleaks",
    ]);
    expect(new Set(result.issues.map((i) => i.fingerprint)).size).toBe(3);
  });

  it("preserves multiple locations[] and scanRef per occurrence without mutating input", () => {
    const locationsA = [
      {
        filePath: "src/auth.ts",
        startLine: 10,
        endLine: 10,
        startColumn: 3,
        endColumn: 20,
      },
      {
        filePath: "src/routes.ts",
        startLine: 44,
        endLine: 44,
        startColumn: 5,
        endColumn: 18,
      },
    ];
    const f1 = makeFingerprinted({
      issueFingerprint: "fp-multi-loc",
      locations: locationsA,
      scanRef: "scan-morning",
      severity: "low",
    });
    const f2 = makeFingerprinted({
      issueFingerprint: "fp-multi-loc",
      locations: [locationsA[0]],
      scanRef: "scan-evening",
      severity: "high",
    });

    const inputSnapshot = JSON.stringify([f1, f2]);
    const result = deduplicateWithStats([f1, f2]);

    // Mutate output occurrence to verify deep cloning / input isolation
    result.issues[0].occurrences[0].locations![0].startLine = 999;

    expect(JSON.stringify([f1, f2])).toBe(inputSnapshot);
    expect(result.issues[0].occurrences[0].scanRef).toBe("scan-morning");
    expect(result.issues[0].occurrences[1].scanRef).toBe("scan-evening");
    expect(result.issues[0].occurrences[0].locations).toHaveLength(2);
    expect(result.issues[0].occurrences[1].locations).toHaveLength(1);
    expect(result.issues[0].severity).toBe("high");
  });

  it("groups repeated Semgrep AST detections on the same statement while keeping distinct assignments separate", () => {
    const repoRoot = createTempRepo({
      "src/eval.js": [
        "function process(input) {",
        "  const first = eval(input);",
        "  const second = eval(input);",
        "  return first + second;",
        "}",
      ].join("\n"),
    });

    const firstEvalRun1 = fingerprintFindingWithOptions(
      makeNormalized({
        scanner: "semgrep",
        ruleId: "js.eval",
        filePath: "src/eval.js",
        startLine: 2,
        endLine: 2,
        startColumn: 17,
        endColumn: 28,
      }),
      { repoRoot, scanRef: "run-1" }
    );
    const firstEvalRun2 = fingerprintFindingWithOptions(
      makeNormalized({
        scanner: "semgrep",
        ruleId: "js.eval",
        filePath: "src/eval.js",
        startLine: 2,
        endLine: 2,
        startColumn: 17,
        endColumn: 28,
        severity: "critical",
      }),
      { repoRoot, scanRef: "run-2" }
    );
    const secondEval = fingerprintFindingWithOptions(
      makeNormalized({
        scanner: "semgrep",
        ruleId: "js.eval",
        filePath: "src/eval.js",
        startLine: 3,
        endLine: 3,
        startColumn: 18,
        endColumn: 29,
      }),
      { repoRoot, scanRef: "run-1" }
    );

    const result = deduplicateWithStats([firstEvalRun1, firstEvalRun2, secondEval]);
    const stats = computeDeduplicationStatistics(result);

    expect(result.issues).toHaveLength(2);
    expect(result.issues[0].occurrenceCount).toBe(2);
    expect(result.issues[0].severity).toBe("critical");
    expect(result.issues[1].occurrenceCount).toBe(1);
    expect(stats).toEqual({
      totalFindings: 3,
      uniqueIssues: 2,
      totalOccurrences: 3,
      duplicatesRemoved: 1,
    });
  });

  it("groups repeated Trivy package CVE findings while separating distinct versions and CVEs", () => {
    const lodash41720Cve1Run1 = fingerprintFindingWithOptions(
      makeNormalized({
        scanner: "trivy",
        ruleId: "CVE-2021-23337",
        filePath: "package-lock.json",
        title: "lodash prototype pollution",
        startLine: 100,
        endLine: 100,
        packageMetadata: {
          ecosystem: "npm",
          name: "lodash",
          installedVersion: "4.17.20",
          fixedVersion: null,
          purl: "pkg:npm/lodash@4.17.20",
        },
      }),
      { scanRef: "scan-1" }
    );
    const lodash41720Cve1Run2 = fingerprintFindingWithOptions(
      makeNormalized({
        scanner: "trivy",
        ruleId: "CVE-2021-23337",
        filePath: "package-lock.json",
        title: "lodash prototype pollution",
        startLine: 140,
        endLine: 140,
        packageMetadata: {
          ecosystem: "npm",
          name: "lodash",
          installedVersion: "4.17.20",
          fixedVersion: null,
          purl: "pkg:npm/lodash@4.17.20",
        },
      }),
      { scanRef: "scan-2" }
    );
    const lodash41719Cve1 = fingerprintFinding(
      makeNormalized({
        scanner: "trivy",
        ruleId: "CVE-2021-23337",
        filePath: "package-lock.json",
        title: "lodash prototype pollution",
        packageMetadata: {
          ecosystem: "npm",
          name: "lodash",
          installedVersion: "4.17.19",
          fixedVersion: null,
          purl: "pkg:npm/lodash@4.17.19",
        },
      })
    );
    const lodash41720Cve2 = fingerprintFinding(
      makeNormalized({
        scanner: "trivy",
        ruleId: "CVE-2020-8203",
        filePath: "package-lock.json",
        title: "lodash command injection",
        packageMetadata: {
          ecosystem: "npm",
          name: "lodash",
          installedVersion: "4.17.20",
          fixedVersion: null,
          purl: "pkg:npm/lodash@4.17.20",
        },
      })
    );

    const result = deduplicateWithStats([
      lodash41720Cve1Run1,
      lodash41720Cve1Run2,
      lodash41719Cve1,
      lodash41720Cve2,
    ]);

    expect(result.issues).toHaveLength(3);
    expect(result.issues[0].occurrences).toHaveLength(2);
    expect(computeDeduplicationStatistics(result)).toEqual({
      totalFindings: 4,
      uniqueIssues: 3,
      totalOccurrences: 4,
      duplicatesRemoved: 1,
    });
  });

  it("groups repeated Gitleaks findings, preserves occurrences, and strips raw secrets even if passed unredacted", () => {
    const rawSecretA = "ghp_SUPERSECRETTOKENVALUE1111111111";
    const rawSecretB = "ghp_SUPERSECRETTOKENVALUE2222222222";

    const g1 = fingerprintFinding(
      makeNormalized({
        scanner: "gitleaks",
        ruleId: "github-pat",
        filePath: "src/config.ts",
        title: "GitHub Personal Access Token",
        startLine: 5,
        endLine: 5,
        evidence: {
          message: `Found ${rawSecretA}`,
          snippet: rawSecretA,
          fingerprints: { commitSha: "abcdef1234567" },
        },
      })
    );
    // Simulate an un-sanitized manually constructed Gitleaks finding entering deduplication directly
    const g2Raw: FingerprintedFinding = {
      ...g1,
      startLine: 18,
      endLine: 18,
      evidence: {
        message: `Leaked secret ${rawSecretB}`,
        snippet: rawSecretB,
        fingerprints: { commitSha: "deadbeef12345", authorEmail: "dev@example.com" },
      },
    };

    const result = deduplicateWithStats([g1, g2Raw]);
    const serialized = JSON.stringify(result);

    expect(result.issues).toHaveLength(1);
    expect(result.issues[0].occurrences).toHaveLength(2);
    expect(serialized).not.toContain(rawSecretA);
    expect(serialized).not.toContain(rawSecretB);
    expect(serialized).not.toContain("dev@example.com");
    expect(serialized).toContain("abcdef1234567");
  });

  it("writes backward-compatible deduplicated-findings.json (uniqueFindings[]) and aligns with DatabaseReady types", async () => {
    const tempDir = createTempRepo({});
    const outPath = path.join(tempDir, "deduplicated-findings.json");

    const f1 = makeFingerprinted({
      repoId: "repo-compat",
      issueFingerprint: "fp-compat-1",
      scanRef: "scan-compat",
    });
    const f2 = makeFingerprinted({
      repoId: "repo-compat",
      issueFingerprint: "fp-compat-1",
      startLine: 25,
      scanRef: "scan-compat-2",
    });

    const result = deduplicateWithStats([f1, f2]);
    await writeDeduplicatedFindings(outPath, result);

    const parsed = JSON.parse(readFileSync(outPath, "utf8")) as FingerprintedFinding[];
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed).toEqual(result.uniqueFindings);

    // Structural compatibility check with DatabaseReadyIssue / DatabaseReadyOccurrence contracts
    const dbIssue: DatabaseReadyIssue = {
      repoId: result.issues[0].repoId,
      fingerprint: result.issues[0].fingerprint,
      title: result.issues[0].title,
      normalizedTitle: result.issues[0].normalizedTitle ?? "sql-injection",
      severity: result.issues[0].severity,
      scanner: result.issues[0].scanner ?? "semgrep",
      ruleId: result.issues[0].ruleId ?? null,
      filePath: result.issues[0].filePath ?? "src/app.js",
      codeFingerprint: result.issues[0].codeFingerprint ?? null,
      occurrenceCount: result.issues[0].occurrenceCount ?? 1,
      duplicateCount: result.issues[0].duplicateCount ?? 0,
      occurrences: result.issues[0].occurrences.map(
        (occ): DatabaseReadyOccurrence => ({
          scanner: occ.scanner,
          ruleId: occ.ruleId,
          filePath: occ.filePath,
          startLine: occ.startLine,
          endLine: occ.endLine,
          startColumn: occ.startColumn,
          endColumn: occ.endColumn,
          severity: occ.severity,
          codeFingerprint: occ.codeFingerprint,
          evidence: occ.evidence,
          scanRef: occ.scanRef ?? null,
        })
      ),
    };

    expect(dbIssue.occurrences).toHaveLength(2);
    expect(dbIssue.occurrenceCount).toBe(2);
    expect(dbIssue.duplicateCount).toBe(1);
  });
});
