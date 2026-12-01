import { describe, expect, it } from "vitest";
import type { NormalizedFinding } from "../../packages/core/src/Normalization/normalize.js";
import {
  CODE_FINGERPRINT_DOMAIN,
  FINGERPRINT_SCHEMA_VERSION,
  ISSUE_FINGERPRINT_DOMAIN,
  canonicalSerialize,
  canonicalizeValue,
  hashCanonicalPayload,
  hashCodePayload,
  hashIssuePayload,
  normalizeIdentifierForFingerprint,
  normalizePathForFingerprint,
  normalizeRuleIdForFingerprint,
  normalizeUnicodeNfc,
  stripUnstableIdentityFields,
} from "../../packages/core/src/Fingerprinting/canonicalize.js";
import {
  fingerprintFinding,
  generateCodeFingerprint,
  generateIssueFingerprint,
  toSafeFingerprintedFinding,
} from "../../packages/core/src/Fingerprinting/fingerprint.js";

function makeSyntheticFinding(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  return {
    repoId: "synthetic-repo",
    scanner: "semgrep",
    ruleId: "js.security.EvalUsage",
    title: "Unsafe eval call",
    normalizedTitle: "unsafe-eval-call",
    severity: "high",
    filePath: "src/Auth/LoginHandler.js",
    startLine: 14,
    endLine: 14,
    startColumn: 5,
    endColumn: 24,
    codeFingerprint: null,
    scannerFingerprints: {
      fingerprints: { "matchBasedId/v1": "scanner-provided-fp" },
      partialFingerprints: { primaryLocationLineHash: "line-hash-1" },
    },
    evidence: {
      message: "Avoid eval with untrusted input",
      snippet: "eval(userInput)",
      driverName: "Semgrep OSS",
      normalizedTitle: "unsafe-eval-call",
    },
    ...overrides,
  };
}

describe("Phase 4 — Canonicalization, Serialization & Domain-Separated Hashing", () => {
  it("1 & 2. recursively sorts object keys regardless of insertion order", () => {
    const inputA = {
      zeta: 1,
      alpha: { d: 4, b: 2, a: { y: "yes", x: "no" } },
      middle: [
        { k2: true, k1: false },
        { z: 9, a: 0 },
      ],
    };
    const inputB = {
      middle: [
        { k1: false, k2: true },
        { a: 0, z: 9 },
      ],
      alpha: { a: { x: "no", y: "yes" }, b: 2, d: 4 },
      zeta: 1,
    };

    expect(canonicalizeValue(inputA)).toEqual(canonicalizeValue(inputB));
    expect(canonicalSerialize(inputA)).toBe(canonicalSerialize(inputB));
    expect(canonicalSerialize(inputA)).toBe(
      '{"alpha":{"a":{"x":"no","y":"yes"},"b":2,"d":4},"middle":[{"k1":false,"k2":true},{"a":0,"z":9}],"zeta":1}'
    );
  });

  it("3. strictly preserves array element order", () => {
    const first = canonicalSerialize({ args: ["firstArg", "secondArg"] });
    const reversed = canonicalSerialize({ args: ["secondArg", "firstArg"] });
    expect(first).not.toBe(reversed);
    expect(first).toBe('{"args":["firstArg","secondArg"]}');
  });

  it("4. preserves case-sensitive paths, identifiers, rule IDs, and source text", () => {
    expect(normalizePathForFingerprint("src\\Auth\\LoginHandler.js")).toBe(
      "src/Auth/LoginHandler.js"
    );
    expect(normalizePathForFingerprint("src/auth/loginhandler.js")).not.toBe(
      normalizePathForFingerprint("src/Auth/LoginHandler.js")
    );
    expect(normalizeRuleIdForFingerprint("js.security.EvalUsage")).toBe(
      "js.security.EvalUsage"
    );
    expect(normalizeIdentifierForFingerprint("mySensitiveHelper")).toBe(
      "mySensitiveHelper"
    );

    const upper = makeSyntheticFinding({ filePath: "src/Auth/LoginHandler.js" });
    const lower = makeSyntheticFinding({ filePath: "src/auth/loginhandler.js" });
    expect(generateIssueFingerprint(upper)).not.toBe(
      generateIssueFingerprint(lower)
    );
  });

  it("5. handles null, undefined, non-finite numbers, -0, and unsupported values deterministically", () => {
    const withUndefined = { a: 1, b: undefined, c: null, arr: [1, undefined, -0, Number.NaN] };
    const withoutUndefined = { a: 1, c: null, arr: [1, null, 0, null] };

    expect(canonicalSerialize(withUndefined)).toBe(
      canonicalSerialize(withoutUndefined)
    );
    expect(canonicalSerialize(undefined)).toBe("null");
    expect(canonicalSerialize(null)).toBe("null");

    expect(() => canonicalSerialize(() => 1)).toThrow(TypeError);
    expect(() => canonicalSerialize(new Date())).toThrow(TypeError);
    expect(() => canonicalSerialize(BigInt(42))).toThrow(TypeError);

    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(() => canonicalSerialize(circular)).toThrow(TypeError);
  });

  it("6. produces identical 64-char SHA-256 hex hashes for equivalent inputs", () => {
    const payloadA = { b: "value", a: { y: 2, x: 1 } };
    const payloadB = { a: { x: 1, y: 2 }, b: "value" };

    const hashA = hashCodePayload(payloadA);
    const hashB = hashCodePayload(payloadB);

    expect(hashA).toMatch(/^[a-f0-9]{64}$/);
    expect(hashA).toBe(hashB);
  });

  it("7. enforces domain separation between rs-code-v2 and rs-issue-v2", () => {
    const sharedPayload = {
      scanner: "trivy",
      filePath: "package-lock.json",
      packageName: "lodash",
    };

    const codeHash = hashCodePayload(sharedPayload);
    const issueHash = hashIssuePayload(sharedPayload);
    const customHash = hashCanonicalPayload("rs-custom-v2", sharedPayload);

    expect(CODE_FINGERPRINT_DOMAIN).toBe("rs-code-v2");
    expect(ISSUE_FINGERPRINT_DOMAIN).toBe("rs-issue-v2");
    expect(codeHash).not.toBe(issueHash);
    expect(codeHash).not.toBe(customHash);
    expect(issueHash).not.toBe(customHash);
  });

  it("8. produces different hashes when meaningful input changes", () => {
    expect(
      hashIssuePayload({ ruleId: "CVE-2024-0001", pkg: "lodash" })
    ).not.toBe(
      hashIssuePayload({ ruleId: "CVE-2024-0002", pkg: "lodash" })
    );
  });

  it("9. excludes severity, line/column numbers, timestamps, and scanner fingerprints from identity", () => {
    const strippedA = stripUnstableIdentityFields({
      scanner: "semgrep",
      ruleId: "js.eval",
      severity: "critical",
      startLine: 10,
      endLine: 12,
      startColumn: 3,
      endColumn: 20,
      generatedAt: "2026-12-02T01:00:00Z",
      timestamp: 1700000000,
      scannerFingerprints: { fingerprints: { matchBasedId: "abc" } },
    });
    const strippedB = stripUnstableIdentityFields({
      scanner: "semgrep",
      ruleId: "js.eval",
      severity: "low",
      startLine: 99,
      endLine: 101,
      startColumn: 1,
      endColumn: 5,
      generatedAt: "2026-12-03T05:00:00Z",
      timestamp: 1800000000,
      scannerFingerprints: { fingerprints: { matchBasedId: "xyz" } },
    });

    expect(hashIssuePayload(strippedA)).toBe(hashIssuePayload(strippedB));

    const findingA = makeSyntheticFinding({
      severity: "critical",
      startLine: 5,
      endLine: 5,
      startColumn: 1,
      endColumn: 10,
      scannerFingerprints: {
        fingerprints: { "matchBasedId/v1": "fp-1" },
        partialFingerprints: {},
      },
    });
    const findingB = makeSyntheticFinding({
      severity: "low",
      startLine: 88,
      endLine: 90,
      startColumn: 12,
      endColumn: 40,
      scannerFingerprints: {
        fingerprints: { "matchBasedId/v1": "fp-2" },
        partialFingerprints: { commitSha: "abcdef123456" },
      },
    });

    expect(generateIssueFingerprint(findingA)).toBe(
      generateIssueFingerprint(findingB)
    );
  });

  it("10. preserves Phase 2/3 contracts, attaches explicit rs-v2 version, and does not mutate input", () => {
    const finding = makeSyntheticFinding();
    const snapshot = structuredClone(finding);

    const fp = fingerprintFinding(finding);

    expect(finding).toEqual(snapshot);
    expect(fp.fingerprintVersion).toBe(FINGERPRINT_SCHEMA_VERSION);
    expect(fp.fingerprintVersion).toBe("rs-v2");
    expect(fp.codeFingerprint).toBeNull();
    expect(fp.codeFingerprintStatus).toBe("unavailable");
    // Phase 6: Semgrep without repoRoot explicitly reports metadata fallback status
    expect(fp.issueFingerprintStatus).toBe("fallback");
    expect(fp.fingerprintDiagnostics?.fallbackReason).toBe("missing-repo-root");
    expect(fp.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(fp.scannerFingerprints).toEqual(snapshot.scannerFingerprints);

    const safe = toSafeFingerprintedFinding(fp);
    expect("evidence" in safe).toBe(false);
    expect(safe.fingerprintVersion).toBe("rs-v2");
  });

  it("11. preserves exact Unicode representations without global NFC normalization", () => {
    const composed = "é"; // U+00E9
    const decomposed = "e\u0301"; // U+0065 U+0301

    expect(composed).not.toBe(decomposed);

    const payloadComposed = { kind: "Literal", value: composed };
    const payloadDecomposed = { kind: "Literal", value: decomposed };

    const serializedComposed = canonicalSerialize(payloadComposed);
    const serializedDecomposed = canonicalSerialize(payloadDecomposed);

    expect(serializedComposed).not.toBe(serializedDecomposed);
    expect(hashCodePayload(payloadComposed)).not.toBe(
      hashCodePayload(payloadDecomposed)
    );
    expect(hashIssuePayload(payloadComposed)).not.toBe(
      hashIssuePayload(payloadDecomposed)
    );

    // Distinct keys differing only in Unicode normalization form do not collide
    const keyObj = { [composed]: 1, [decomposed]: 2 };
    expect(Object.keys(canonicalizeValue(keyObj) as Record<string, unknown>)).toHaveLength(2);

    // Identical strings remain identical
    expect(canonicalSerialize({ kind: "Literal", value: "é" })).toBe(serializedComposed);
    expect(hashCodePayload({ kind: "Literal", value: "é" })).toBe(
      hashCodePayload(payloadComposed)
    );

    // Explicit field-specific NFC helper remains available when needed
    expect(normalizeUnicodeNfc(decomposed)).toBe(composed);
  });
});
