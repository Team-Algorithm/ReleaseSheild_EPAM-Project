import { describe, expect, it } from "vitest";
import type { NormalizedFinding } from "../../packages/core/src/Normalization/normalize.js";
import {
  fingerprintFinding,
  fingerprintFindings,
} from "../../packages/core/src/Fingerprinting/fingerprint.js";
import { fingerprintTrivyFinding } from "../../packages/core/src/Fingerprinting/strategies/trivy.js";
import { deduplicateWithStats } from "../../packages/core/src/Deduplication/deduplicate.js";

function makeTrivyFinding(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  return {
    repoId: "demo-app",
    scanner: "trivy",
    ruleId: "CVE-2024-39338",
    title: "axios: SSRF via unexpected behavior",
    normalizedTitle: "axios-ssrf-via-unexpected-behavior",
    severity: "high",
    filePath: "package-lock.json",
    startLine: 120,
    endLine: 125,
    startColumn: 1,
    endColumn: 1,
    codeFingerprint: null,
    packageMetadata: {
      name: "axios",
      ecosystem: "npm",
      installedVersion: "1.6.0",
      fixedVersion: "1.7.4",
      purl: "pkg:npm/axios@1.6.0",
    },
    evidence: {
      message: "Package: axios\nInstalled Version: 1.6.0\nFixed Version: 1.7.4",
      driverName: "Trivy",
      normalizedTitle: "axios-ssrf-via-unexpected-behavior",
    },
    ...overrides,
  };
}

describe("Phase 7 — Trivy Fingerprinting Strategy", () => {
  it("1. produces identical codeFingerprint and issueFingerprint for same CVE, package, and file", () => {
    const a = fingerprintFinding(makeTrivyFinding());
    const b = fingerprintFinding(makeTrivyFinding());

    expect(a.fingerprintVersion).toBe("rs-v2");
    expect(a.codeFingerprintStatus).toBe("generated");
    expect(a.codeFingerprintSource).toBe("package-metadata");
    expect(a.issueFingerprintStatus).toBe("generated");
    expect(a.codeFingerprint).toBe(b.codeFingerprint);
    expect(a.issueFingerprint).toBe(b.issueFingerprint);
    expect(a.codeFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(a.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it("2. keeps same CVE affecting two different packages distinct", () => {
    const pkgA = fingerprintFinding(makeTrivyFinding());
    const pkgB = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "follow-redirects",
          ecosystem: "npm",
          installedVersion: "1.15.0",
          fixedVersion: "1.15.6",
          purl: "pkg:npm/follow-redirects@1.15.0",
        },
      })
    );

    expect(pkgA.codeFingerprint).not.toBe(pkgB.codeFingerprint);
    expect(pkgA.issueFingerprint).not.toBe(pkgB.issueFingerprint);
  });

  it("3. shares package codeFingerprint while distinguishing different CVEs on the same package", () => {
    const cve1 = fingerprintFinding(makeTrivyFinding({ ruleId: "CVE-2024-39338" }));
    const cve2 = fingerprintFinding(makeTrivyFinding({ ruleId: "CVE-2023-45857" }));

    expect(cve1.codeFingerprint).toBe(cve2.codeFingerprint);
    expect(cve1.issueFingerprint).not.toBe(cve2.issueFingerprint);
  });

  it("4. keeps same CVE and package in different repository files distinct per path policy", () => {
    const rootLock = fingerprintFinding(
      makeTrivyFinding({ filePath: "package-lock.json" })
    );
    const subLock = fingerprintFinding(
      makeTrivyFinding({ filePath: "services/api/package-lock.json" })
    );

    expect(rootLock.codeFingerprint).not.toBe(subLock.codeFingerprint);
    expect(rootLock.issueFingerprint).not.toBe(subLock.issueFingerprint);
  });

  it("5 & 6. ignores severity and line/column coordinate changes", () => {
    const base = fingerprintFinding(makeTrivyFinding());
    const shiftedAndReclassified = fingerprintFinding(
      makeTrivyFinding({
        severity: "critical",
        startLine: 500,
        endLine: 512,
        startColumn: 4,
        endColumn: 22,
      })
    );

    expect(shiftedAndReclassified.codeFingerprint).toBe(base.codeFingerprint);
    expect(shiftedAndReclassified.issueFingerprint).toBe(base.issueFingerprint);
  });

  it("7. updates package codeFingerprint and issueFingerprint when installedVersion changes", () => {
    const v160 = fingerprintFinding(makeTrivyFinding());
    const v161 = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "axios",
          ecosystem: "npm",
          installedVersion: "1.6.1",
          fixedVersion: "1.7.4",
          purl: "pkg:npm/axios@1.6.1",
        },
      })
    );

    expect(v160.codeFingerprint).not.toBe(v161.codeFingerprint);
    expect(v160.issueFingerprint).not.toBe(v161.issueFingerprint);
  });

  it("8. generates valid package-metadata fingerprints when PURL is null but name and ecosystem are present", () => {
    const res = fingerprintTrivyFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "lodash",
          ecosystem: "npm",
          installedVersion: "4.17.20",
          fixedVersion: "4.17.21",
          purl: null,
        },
      })
    );

    expect(res.codeFingerprintStatus).toBe("generated");
    expect(res.codeFingerprintSource).toBe("package-metadata");
    expect(res.issueFingerprintStatus).toBe("generated");
    expect(res.codeFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(res.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it("9. handles missing package metadata with explicit fallback-metadata or unavailable status", () => {
    const missingPkgWithPath = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: null,
        evidence: { message: "Generic dependency issue without package lines" },
      })
    );
    expect(missingPkgWithPath.codeFingerprintStatus).toBe("fallback");
    expect(missingPkgWithPath.codeFingerprintSource).toBe("fallback-metadata");
    expect(missingPkgWithPath.issueFingerprintStatus).toBe("fallback");
    expect(missingPkgWithPath.fingerprintDiagnostics?.fallbackReason).toBe(
      "missing-package-metadata"
    );

    const missingPkgAndPath = fingerprintFinding(
      makeTrivyFinding({
        filePath: "unknown",
        packageMetadata: null,
        evidence: { message: "Generic dependency issue" },
      })
    );
    expect(missingPkgAndPath.codeFingerprint).toBeNull();
    expect(missingPkgAndPath.codeFingerprintStatus).toBe("unavailable");
    expect(missingPkgAndPath.codeFingerprintSource).toBe("unavailable");
    expect(missingPkgAndPath.issueFingerprintStatus).toBe("fallback");
    expect(missingPkgAndPath.fingerprintDiagnostics?.fallbackReason).toBe(
      "missing-package-and-file-metadata"
    );
  });

  it("10. handles missing vulnerability ID safely and keeps distinct titles separate", () => {
    const nullRuleA = fingerprintFinding(
      makeTrivyFinding({
        ruleId: null,
        title: "Vulnerability Alpha",
        normalizedTitle: "vulnerability-alpha",
      })
    );
    const nullRuleB = fingerprintFinding(
      makeTrivyFinding({
        ruleId: null,
        title: "Vulnerability Beta",
        normalizedTitle: "vulnerability-beta",
      })
    );

    expect(nullRuleA.codeFingerprintStatus).toBe("generated");
    expect(nullRuleA.issueFingerprintStatus).toBe("fallback");
    expect(nullRuleA.fingerprintDiagnostics?.fallbackReason).toBe(
      "missing-vulnerability-id"
    );
    expect(nullRuleA.issueFingerprint).not.toBe(nullRuleB.issueFingerprint);
  });

  it("11. distinguishes structured IaC resource hints (iac-metadata) from title-only fallback (fallback-metadata)", () => {
    const structuredIac = fingerprintFinding(
      makeTrivyFinding({
        ruleId: "AVD-AWS-0086",
        title: "S3 bucket public access",
        normalizedTitle: "s3-bucket-public-access",
        filePath: "infra/main.tf",
        packageMetadata: null,
        sarifProperties: {
          ResourceType: "aws_s3_bucket",
          ResourceName: "logs_bucket",
        },
        evidence: { message: "Public access block missing" },
      })
    );
    const structuredIacOtherBucket = fingerprintFinding(
      makeTrivyFinding({
        ruleId: "AVD-AWS-0086",
        title: "S3 bucket public access",
        normalizedTitle: "s3-bucket-public-access",
        filePath: "infra/main.tf",
        packageMetadata: null,
        sarifProperties: {
          ResourceType: "aws_s3_bucket",
          ResourceName: "uploads_bucket",
        },
        evidence: { message: "Public access block missing" },
      })
    );
    const unstructuredIacOne = fingerprintFinding(
      makeTrivyFinding({
        ruleId: "DS002",
        title: "Image user should not be root",
        normalizedTitle: "image-user-should-not-be-root",
        filePath: "Dockerfile",
        packageMetadata: null,
        evidence: { message: "Specify USER instruction in Dockerfile" },
      })
    );
    const unstructuredIacTwo = fingerprintFinding(
      makeTrivyFinding({
        ruleId: "DS026",
        title: "Add HEALTHCHECK instruction",
        normalizedTitle: "add-healthcheck-instruction",
        filePath: "Dockerfile",
        packageMetadata: null,
        evidence: { message: "No HEALTHCHECK instruction found" },
      })
    );

    expect(structuredIac.codeFingerprintStatus).toBe("fallback");
    expect(structuredIac.codeFingerprintSource).toBe("iac-metadata");
    expect(structuredIac.fingerprintDiagnostics?.fallbackReason).toBe(
      "iac-resource-fallback"
    );
    expect(structuredIac.codeFingerprint).not.toBe(
      structuredIacOtherBucket.codeFingerprint
    );

    expect(unstructuredIacOne.codeFingerprintStatus).toBe("fallback");
    expect(unstructuredIacOne.codeFingerprintSource).toBe("fallback-metadata");
    expect(unstructuredIacOne.issueFingerprintStatus).toBe("fallback");
    expect(unstructuredIacOne.codeFingerprint).not.toBe(
      unstructuredIacTwo.codeFingerprint
    );
    expect(unstructuredIacOne.issueFingerprint).not.toBe(
      unstructuredIacTwo.issueFingerprint
    );
  });

  it("12. preserves all occurrences when repeated Trivy detections are deduplicated", () => {
    const findings = fingerprintFindings([
      makeTrivyFinding({ startLine: 14, severity: "medium" }),
      makeTrivyFinding({ startLine: 88, severity: "high" }),
    ]);

    const dedup = deduplicateWithStats(findings);
    expect(dedup.issues).toHaveLength(1);
    expect(dedup.issues[0].severity).toBe("high");
    expect(dedup.issues[0].occurrences).toHaveLength(2);
    expect(dedup.issues[0].occurrences.map((o) => o.startLine)).toEqual([14, 88]);
  });

  it("13. strictly validates PURLs, backfills missing packageMetadata fields, and rejects malformed PURLs", () => {
    const fullExplicit = fingerprintFinding(makeTrivyFinding());

    // Valid PURL with all other metadata fields null -> backfills name, ecosystem, installedVersion identically
    const purlOnly = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: null,
          ecosystem: null,
          installedVersion: null,
          fixedVersion: null,
          purl: "pkg:npm/axios@1.6.0",
        },
      })
    );
    expect(purlOnly.codeFingerprintStatus).toBe("generated");
    expect(purlOnly.codeFingerprintSource).toBe("package-metadata");
    expect(purlOnly.codeFingerprint).toBe(fullExplicit.codeFingerprint);
    expect(purlOnly.issueFingerprint).toBe(fullExplicit.issueFingerprint);

    // Valid PURL with only name missing, only ecosystem missing, or only installedVersion missing
    const missingNameOnly = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: null,
          ecosystem: "npm",
          installedVersion: "1.6.0",
          fixedVersion: null,
          purl: "pkg:npm/axios@1.6.0",
        },
      })
    );
    const missingEcoOnly = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "axios",
          ecosystem: null,
          installedVersion: "1.6.0",
          fixedVersion: null,
          purl: "pkg:npm/axios@1.6.0",
        },
      })
    );
    const missingVerOnly = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "axios",
          ecosystem: "npm",
          installedVersion: null,
          fixedVersion: null,
          purl: "pkg:npm/axios@1.6.0",
        },
      })
    );
    expect(missingNameOnly.codeFingerprint).toBe(fullExplicit.codeFingerprint);
    expect(missingEcoOnly.codeFingerprint).toBe(fullExplicit.codeFingerprint);
    expect(missingVerOnly.codeFingerprint).toBe(fullExplicit.codeFingerprint);

    // Percent-encoded scoped package name in PURL matches explicit scoped name
    const encodedScoped = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: null,
          ecosystem: null,
          installedVersion: null,
          fixedVersion: null,
          purl: "pkg:npm/%40babel/core@7.24.0",
        },
      })
    );
    const explicitScoped = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "@babel/core",
          ecosystem: "npm",
          installedVersion: "7.24.0",
          fixedVersion: null,
          purl: "pkg:npm/%40babel/core@7.24.0",
        },
      })
    );
    expect(encodedScoped.codeFingerprint).toBe(explicitScoped.codeFingerprint);

    // Explicit valid metadata takes precedence over PURL-derived fields
    const explicitOverridesPurl = fingerprintFinding(
      makeTrivyFinding({
        packageMetadata: {
          name: "custom-axios",
          ecosystem: "npm",
          installedVersion: "1.6.0",
          fixedVersion: null,
          purl: "pkg:npm/axios@1.6.0",
        },
      })
    );
    expect(explicitOverridesPurl.codeFingerprint).not.toBe(fullExplicit.codeFingerprint);

    // Malformed PURLs must never produce generated package-metadata fingerprints on their own
    const malformedPurls = [
      "pkg:/",
      "pkg:npm/",
      "pkg:/lodash",
      "pkg:",
      "pkg:arbitrary-without-slash",
      "pkg:npm/lodash@",
      "pkg:npm//lodash",
    ];
    for (const badPurl of malformedPurls) {
      const res = fingerprintFinding(
        makeTrivyFinding({
          packageMetadata: {
            name: null,
            ecosystem: null,
            installedVersion: null,
            fixedVersion: null,
            purl: badPurl,
          },
          evidence: { message: "No package line here" },
        })
      );
      expect(res.codeFingerprintStatus).not.toBe("generated");
      expect(res.codeFingerprintSource).not.toBe("package-metadata");
    }
  });
});
