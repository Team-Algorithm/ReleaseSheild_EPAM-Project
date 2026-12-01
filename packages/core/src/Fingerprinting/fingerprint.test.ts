import { describe, expect, it } from "vitest";
import type { NormalizedFinding } from "../Normalization/normalize.js";
import {
  fingerprintFinding,
  generateCodeFingerprint,
  generateIssueFingerprint,
  toSafeFingerprintedFinding,
} from "./fingerprint.js";
import type { SafeFingerprintedFinding } from "./types.js";

function makeNormalizedFinding(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  return {
    repoId: "emosense-companion",
    scanner: "semgrep",
    ruleId: "ts.security.audit.eval",
    title: "Avoid eval usage",
    normalizedTitle: "avoid-eval-usage",
    severity: "high",
    filePath: "src/auth/login.ts",
    startLine: 10,
    endLine: 10,
    startColumn: 3,
    endColumn: 18,
    codeFingerprint: "stale-sarif-partial-fingerprint",
    evidence: {
      message: "Avoid calling eval with untrusted input.",
      snippet: "eval(userInput);",
      driverName: "Semgrep OSS",
      normalizedTitle: "avoid-eval-usage",
    },
    ...overrides,
  };
}

describe("Fingerprinting Module (packages/core/src/Fingerprinting)", () => {
  it("produces identical issueFingerprint for Windows and POSIX paths (cross-OS path parity)", () => {
    const windowsFinding = makeNormalizedFinding({
      filePath: "src\\auth\\login.ts",
    });
    const posixFinding = makeNormalizedFinding({
      filePath: "src/auth/login.ts",
    });

    const winFp = fingerprintFinding(windowsFinding);
    const posixFp = fingerprintFinding(posixFinding);

    expect(winFp.codeFingerprint).toBeNull();
    expect(posixFp.codeFingerprint).toBeNull();
    expect(winFp.issueFingerprint).toBe(posixFp.issueFingerprint);
    expect(winFp.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it("maintains line-shift stability across lines 16 and 17 while preserving coordinates", () => {
    const line16 = makeNormalizedFinding({
      scanner: "semgrep",
      ruleId:
        "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
      title: "Mutable GitHub Actions tag",
      normalizedTitle:
        "semgrep-finding-yaml-github-actions-security-github-actions-mutable-action-tag",
      filePath: ".github/workflows/quality.yml",
      startLine: 16,
      endLine: 16,
      startColumn: 9,
      endColumn: 34,
    });

    const line17 = makeNormalizedFinding({
      ...line16,
      startLine: 17,
      endLine: 17,
      startColumn: 9,
      endColumn: 36,
    });

    const fp16 = fingerprintFinding(line16);
    const fp17 = fingerprintFinding(line17);

    expect(fp16.issueFingerprint).toBe(fp17.issueFingerprint);
    expect(fp16.startLine).toBe(16);
    expect(fp17.startLine).toBe(17);

    const safe16 = toSafeFingerprintedFinding(fp16);
    expect(safe16.startLine).toBe(16);
    expect(safe16.endLine).toBe(16);
    expect(safe16.startColumn).toBe(9);
    expect(safe16.endColumn).toBe(34);
  });

  it("never hashes Gitleaks evidence.snippet and strips evidence in SafeFingerprintedFinding", () => {
    const secretA = ["ghp", "AlphaSecretValue1234567890"].join("_");
    const secretB = ["ghp", "BetaDifferentSecret987654321"].join("_");

    const findingA = makeNormalizedFinding({
      scanner: "gitleaks",
      ruleId: "github-pat",
      title: "GitHub Personal Access Token",
      normalizedTitle: "github-personal-access-token",
      filePath: ".env",
      startLine: 2,
      endLine: 2,
      codeFingerprint: "commit-sha-aaa",
      evidence: {
        message: "github-pat detected secret in .env",
        snippet: secretA,
        driverName: "gitleaks",
        fingerprints: { commitSha: "commit-sha-aaa" },
      },
    });

    const findingB = makeNormalizedFinding({
      ...findingA,
      startLine: 12,
      endLine: 12,
      codeFingerprint: "commit-sha-bbb",
      evidence: {
        message: "github-pat detected secret in .env at another commit",
        snippet: secretB,
        driverName: "gitleaks",
        fingerprints: { commitSha: "commit-sha-bbb" },
      },
    });

    const fpA = fingerprintFinding(findingA);
    const fpB = fingerprintFinding(findingB);

    // Discards raw SARIF partialFingerprint/commit SHA and ignores secrets/lines
    expect(fpA.codeFingerprint).toBeNull();
    expect(fpB.codeFingerprint).toBeNull();
    expect(fpA.issueFingerprint).toBe(fpB.issueFingerprint);

    const safe: SafeFingerprintedFinding = toSafeFingerprintedFinding(fpA);
    expect("evidence" in safe).toBe(false);
    expect(JSON.stringify(safe)).not.toContain(secretA);
    expect(safe.issueFingerprint).toBe(fpA.issueFingerprint);
  });

  it("extracts Package: axios for Trivy SCA and uses iac-resource fallback when Package: is absent", () => {
    const trivyPackage = makeNormalizedFinding({
      scanner: "trivy",
      ruleId: "CVE-2024-39338",
      title: "Axios SSRF vulnerability",
      normalizedTitle: "axios-ssrf-vulnerability",
      filePath: "package-lock.json",
      evidence: {
        message: "Package: axios\nInstalled: 1.6.0\nFixed: 1.7.4",
      },
    });

    const trivyIacOne = makeNormalizedFinding({
      scanner: "trivy",
      ruleId: "DS002",
      title: "Run as non-root user",
      normalizedTitle: "run-as-non-root-user",
      filePath: "Dockerfile",
      evidence: {
        message: "Container should not run as root user",
      },
    });

    const trivyIacTwo = makeNormalizedFinding({
      scanner: "trivy",
      ruleId: "DS026",
      title: "Add HEALTHCHECK instruction",
      normalizedTitle: "add-healthcheck-instruction",
      filePath: "Dockerfile",
      evidence: {
        message: "No HEALTHCHECK instruction found in Dockerfile",
      },
    });

    const pkgCodeFp = generateCodeFingerprint(trivyPackage);
    const iacCodeFp1 = generateCodeFingerprint(trivyIacOne);
    const iacCodeFp2 = generateCodeFingerprint(trivyIacTwo);

    expect(pkgCodeFp).toMatch(/^[a-f0-9]{64}$/);
    expect(iacCodeFp1).toMatch(/^[a-f0-9]{64}$/);
    expect(iacCodeFp2).toMatch(/^[a-f0-9]{64}$/);

    // IaC findings in the same Dockerfile remain distinguishable via title fallback
    expect(iacCodeFp1).not.toBe(iacCodeFp2);
    expect(generateIssueFingerprint(trivyIacOne, iacCodeFp1)).not.toBe(
      generateIssueFingerprint(trivyIacTwo, iacCodeFp2)
    );
  });

  it("handles ruleId: null and canonicalizes UNKNOWN-RULE fallback without casing bugs", () => {
    const nullRuleA = makeNormalizedFinding({
      scanner: "trivy",
      ruleId: null,
      title: "Misconfiguration Alpha",
      normalizedTitle: "misconfiguration-alpha",
      filePath: "infra/main.tf",
      evidence: { message: "Check alpha failed" },
    });

    const nullRuleB = makeNormalizedFinding({
      scanner: "trivy",
      ruleId: null,
      title: "Misconfiguration Beta",
      normalizedTitle: "misconfiguration-beta",
      filePath: "infra/main.tf",
      evidence: { message: "Check beta failed" },
    });

    const explicitUnknownRuleLower = makeNormalizedFinding({
      ...nullRuleA,
      ruleId: "unknown-rule",
    });

    const codeFpA = generateCodeFingerprint(nullRuleA);
    const codeFpB = generateCodeFingerprint(nullRuleB);

    const issueFpA = generateIssueFingerprint(nullRuleA, codeFpA);
    const issueFpB = generateIssueFingerprint(nullRuleB, codeFpB);
    const issueFpUnknownLower = generateIssueFingerprint(
      explicitUnknownRuleLower,
      codeFpA
    );

    expect(issueFpA).toMatch(/^[a-f0-9]{64}$/);
    expect(issueFpA).not.toBe(issueFpB);
    expect(issueFpA).toBe(issueFpUnknownLower);
  });
});
