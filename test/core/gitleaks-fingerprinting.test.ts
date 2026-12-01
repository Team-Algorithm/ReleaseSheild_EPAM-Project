import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { NormalizedFinding } from "../../packages/core/src/Normalization/normalize.js";
import {
  fingerprintFinding,
  fingerprintFindings,
  toSafeFingerprintedFinding,
} from "../../packages/core/src/Fingerprinting/fingerprint.js";
import { fingerprintGitleaksFinding } from "../../packages/core/src/Fingerprinting/strategies/gitleaks.js";
import { deduplicateWithStats } from "../../packages/core/src/Deduplication/deduplicate.js";

function makeGitleaksFinding(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  return {
    repoId: "demo-secret-repo",
    scanner: "gitleaks",
    ruleId: "github-pat",
    title: "GitHub Personal Access Token",
    normalizedTitle: "github-personal-access-token",
    severity: "high",
    filePath: ".env",
    startLine: 4,
    endLine: 4,
    startColumn: 15,
    endColumn: 55,
    codeFingerprint: null,
    scannerFingerprints: {
      fingerprints: {},
      partialFingerprints: {
        commitSha: "2ac5e2fa367cf6c8e5a4b55f9f2d71a9d45fca01",
        date: "2026-11-01T10:00:00Z",
      },
    },
    evidence: {
      message: "github-pat detected a potential secret in .env",
      driverName: "gitleaks",
      normalizedTitle: "github-personal-access-token",
      fingerprints: {
        commitSha: "2ac5e2fa367cf6c8e5a4b55f9f2d71a9d45fca01",
        date: "2026-11-01T10:00:00Z",
      },
    },
    ...overrides,
  };
}

describe("Phase 8 — Gitleaks Secret-Safe Fingerprinting Strategy", () => {
  it("1. produces stable issueFingerprint and null codeFingerprint for same rule and file", () => {
    const a = fingerprintFinding(makeGitleaksFinding());
    const b = fingerprintFinding(makeGitleaksFinding());

    expect(a.fingerprintVersion).toBe("rs-v2");
    expect(a.codeFingerprint).toBeNull();
    expect(a.codeFingerprintStatus).toBe("unavailable");
    expect(a.codeFingerprintSource).toBe("unavailable");
    expect(a.issueFingerprintStatus).toBe("generated");
    expect(a.fingerprintDiagnostics?.fallbackReason).toBe("secret-safety-policy");
    expect(a.issueFingerprint).toBe(b.issueFingerprint);
    expect(a.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it("2. keeps different Gitleaks rules in the same file distinct", () => {
    const pat = fingerprintFinding(
      makeGitleaksFinding({
        ruleId: "github-pat",
        title: "GitHub PAT",
        normalizedTitle: "github-pat",
      })
    );
    const aws = fingerprintFinding(
      makeGitleaksFinding({
        ruleId: "aws-access-token",
        title: "AWS Access Token",
        normalizedTitle: "aws-access-token",
      })
    );

    expect(pat.issueFingerprint).not.toBe(aws.issueFingerprint);
  });

  it("3. keeps same Gitleaks rule in different files distinct", () => {
    const envFile = fingerprintFinding(makeGitleaksFinding({ filePath: ".env" }));
    const configFile = fingerprintFinding(
      makeGitleaksFinding({ filePath: "config/Secrets.js" })
    );

    expect(envFile.issueFingerprint).not.toBe(configFile.issueFingerprint);
  });

  it("4 & 5. ignores severity and line/column changes", () => {
    const base = fingerprintFinding(makeGitleaksFinding());
    const moved = fingerprintFinding(
      makeGitleaksFinding({
        severity: "critical",
        startLine: 99,
        endLine: 99,
        startColumn: 1,
        endColumn: 40,
      })
    );

    expect(moved.issueFingerprint).toBe(base.issueFingerprint);
    expect(moved.codeFingerprint).toBeNull();
  });

  it("6 & 7. never hashes or leaks raw secret values, snippets, messages, or unsafe SHA-256(secret)", () => {
    const syntheticSecret1 = ["syn", "fakeSecretOne1234567890"].join("_");
    const syntheticSecret2 = ["syn", "fakeSecretTwo9876543210"].join("_");
    const rawSha256_1 = createHash("sha256").update(syntheticSecret1, "utf8").digest("hex");
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    try {
      const f1 = makeGitleaksFinding({
        evidence: {
          message: `Secret found: ${syntheticSecret1}`,
          snippet: syntheticSecret1,
          driverName: "gitleaks",
          fingerprints: {
            commitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            email: "dev@example.com",
            author: "Dev User",
            commitMessage: `Add ${syntheticSecret1}`,
          },
          properties: {
            Secret: syntheticSecret1,
            tags: ["secret"],
          },
        },
      });
      const f2 = makeGitleaksFinding({
        evidence: {
          message: `Secret found: ${syntheticSecret2}`,
          snippet: syntheticSecret2,
          driverName: "gitleaks",
          fingerprints: {
            commitSha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            email: "other@example.com",
          },
        },
      });

      const snap1 = structuredClone(f1);
      const fp1 = fingerprintFinding(f1);
      const fp2 = fingerprintFinding(f2);
      const safe1 = toSafeFingerprintedFinding(fp1);

      expect(f1).toEqual(snap1); // Input unmutated
      expect(fp1.issueFingerprint).toBe(fp2.issueFingerprint);
      expect(fp1.issueFingerprint).not.toBe(rawSha256_1);
      expect(JSON.stringify(fp1)).not.toContain(syntheticSecret1);
      expect(JSON.stringify(fp1)).not.toContain("dev@example.com");
      expect(JSON.stringify(safe1)).not.toContain(syntheticSecret1);
      expect(fp1.evidence?.snippet).toBeUndefined();
      expect(fp1.evidence?.fingerprints).toEqual({
        commitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      });
      expect(fp1.evidence?.properties).toEqual({ tags: ["secret"] });
      expect(logSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
      expect(errSpy).not.toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
      warnSpy.mockRestore();
      errSpy.mockRestore();
    }
  });

  it("8. handles missing rule ID with explicit fallback status and safe title differentiation", () => {
    const nullRuleA = fingerprintGitleaksFinding(
      makeGitleaksFinding({
        ruleId: null,
        title: "Secret Alpha",
        normalizedTitle: "secret-alpha",
      })
    );
    const nullRuleB = fingerprintGitleaksFinding(
      makeGitleaksFinding({
        ruleId: null,
        title: "Secret Beta",
        normalizedTitle: "secret-beta",
      })
    );

    expect(nullRuleA.codeFingerprint).toBeNull();
    expect(nullRuleA.codeFingerprintStatus).toBe("unavailable");
    expect(nullRuleA.issueFingerprintStatus).toBe("fallback");
    expect(nullRuleA.diagnostics.fallbackReason).toBe(
      "secret-safety-policy;missing-rule-id"
    );
    expect(nullRuleA.issueFingerprint).not.toBe(nullRuleB.issueFingerprint);
  });

  it("9. reports explicit fallback status when file path is unknown", () => {
    const missingPath = fingerprintGitleaksFinding(
      makeGitleaksFinding({ filePath: "unknown" })
    );

    expect(missingPath.codeFingerprint).toBeNull();
    expect(missingPath.codeFingerprintStatus).toBe("unavailable");
    expect(missingPath.codeFingerprintSource).toBe("unavailable");
    expect(missingPath.issueFingerprintStatus).toBe("fallback");
    expect(missingPath.diagnostics.fallbackReason).toBe(
      "secret-safety-policy;missing-file-path"
    );
  });

  it("10. preserves all occurrences when repeated or co-located Gitleaks findings are deduplicated", () => {
    const findings = fingerprintFindings([
      makeGitleaksFinding({ startLine: 2, endLine: 2, severity: "medium" }),
      makeGitleaksFinding({ startLine: 18, endLine: 18, severity: "high" }),
    ]);

    const dedup = deduplicateWithStats(findings);
    expect(dedup.issues).toHaveLength(1);
    expect(dedup.issues[0].severity).toBe("high");
    expect(dedup.issues[0].occurrences).toHaveLength(2);
    expect(dedup.issues[0].occurrences.map((o) => o.startLine)).toEqual([2, 18]);
  });

  it("11. treats safe scannerFingerprint provenance (commitSha/date) as non-identity metadata", () => {
    const commit1 = fingerprintFinding(
      makeGitleaksFinding({
        scannerFingerprints: {
          fingerprints: {},
          partialFingerprints: {
            commitSha: "1111111111111111111111111111111111111111",
            date: "2026-10-01T00:00:00Z",
          },
        },
      })
    );
    const commit2 = fingerprintFinding(
      makeGitleaksFinding({
        scannerFingerprints: {
          fingerprints: {},
          partialFingerprints: {
            commitSha: "2222222222222222222222222222222222222222",
            date: "2026-11-01T00:00:00Z",
          },
        },
      })
    );

    expect(commit1.issueFingerprint).toBe(commit2.issueFingerprint);
    expect(commit1.scannerFingerprints?.partialFingerprints.commitSha).toBe(
      "1111111111111111111111111111111111111111"
    );
  });
});
