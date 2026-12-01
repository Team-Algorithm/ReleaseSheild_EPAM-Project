import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { NormalizedFinding } from "../../packages/core/src/Normalization/normalize.js";
import {
  ScanAstCache,
  normalizeAstNode,
  parseJavaScriptAst,
} from "../../packages/core/src/Fingerprinting/ast/index.js";
import { canonicalSerialize } from "../../packages/core/src/Fingerprinting/canonicalize.js";
import {
  fingerprintFindingWithOptions,
  fingerprintFindings,
} from "../../packages/core/src/Fingerprinting/fingerprint.js";
import { fingerprintSemgrepFinding } from "../../packages/core/src/Fingerprinting/strategies/semgrep.js";
import { deduplicateWithStats } from "../../packages/core/src/Deduplication/deduplicate.js";

function withTempRepo(fn: (repoDir: string) => void): void {
  const baseDir = mkdtempSync(path.join(tmpdir(), "rs-semgrep-ast-phase6-"));
  const repoDir = path.join(baseDir, "repo");
  mkdirSync(path.join(repoDir, "src"), { recursive: true });
  try {
    fn(repoDir);
  } finally {
    rmSync(baseDir, { recursive: true, force: true });
  }
}

function makeSemgrepFinding(
  overrides: Partial<NormalizedFinding> = {}
): NormalizedFinding {
  return {
    repoId: "demo-js-repo",
    scanner: "semgrep",
    ruleId: "javascript.lang.security.audit.eval-detected",
    title: "Detected eval() usage",
    normalizedTitle: "detected-eval-usage",
    severity: "high",
    filePath: "src/handler.js",
    startLine: 2,
    endLine: 2,
    startColumn: 10,
    endColumn: 25,
    codeFingerprint: null,
    scannerFingerprints: {
      fingerprints: { "matchBasedId/v1": "semgrep-raw-fp-1" },
      partialFingerprints: {},
    },
    evidence: {
      message: "Avoid eval with untrusted input",
      snippet: "eval(userInput)",
      driverName: "Semgrep OSS",
      normalizedTitle: "detected-eval-usage",
    },
    ...overrides,
  };
}

describe("Phase 6 — AST Structural Normalization & Semgrep Fingerprinting", () => {
  it("normalizes AST deterministically regardless of whitespace, comments, blank lines, and line shifts", () => {
    withTempRepo((repoDir) => {
      writeFileSync(
        path.join(repoDir, "src", "clean.js"),
        [
          "function handle(userInput) {",
          "  return eval(userInput);",
          "}",
        ].join("\n"),
        "utf8"
      );

      writeFileSync(
        path.join(repoDir, "src", "reformatted.js"),
        [
          "// Leading banner comment",
          "",
          "function   handle ( userInput ) {",
          "  // Inline security note",
          "",
          "",
          "    return    eval(  userInput  )  ;",
          "}",
        ].join("\n"),
        "utf8"
      );

      const res1 = fingerprintSemgrepFinding(
        makeSemgrepFinding({
          filePath: "src/clean.js",
          startLine: 2,
          endLine: 2,
          startColumn: 10,
          endColumn: 25,
        }),
        { repoRoot: repoDir }
      );
      const res2 = fingerprintSemgrepFinding(
        makeSemgrepFinding({
          filePath: "src/reformatted.js",
          startLine: 7,
          endLine: 7,
          startColumn: 15,
          endColumn: 34,
        }),
        { repoRoot: repoDir }
      );

      expect(res1.codeFingerprintStatus).toBe("generated");
      expect(res1.codeFingerprintSource).toBe("ast");
      expect(res1.codeFingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(res1.codeFingerprint).toBe(res2.codeFingerprint);
      // Different file paths keep issueFingerprint distinct even with identical codeFingerprint
      expect(res1.issueFingerprint).not.toBe(res2.issueFingerprint);

      // Same file with reformatted content produces identical codeFingerprint AND issueFingerprint
      writeFileSync(
        path.join(repoDir, "src", "clean.js"),
        [
          "// Added header comment",
          "",
          "function handle(userInput) {",
          "  /* moved down */",
          "  return eval( userInput );",
          "}",
        ].join("\n"),
        "utf8"
      );
      const res1Moved = fingerprintSemgrepFinding(
        makeSemgrepFinding({
          filePath: "src/clean.js",
          startLine: 5,
          endLine: 5,
          startColumn: 10,
          endColumn: 27,
        }),
        { repoRoot: repoDir }
      );
      expect(res1Moved.codeFingerprint).toBe(res1.codeFingerprint);
      expect(res1Moved.issueFingerprint).toBe(res1.issueFingerprint);
    });
  });

  it("canonicalizes normalized AST structures consistently regardless of AST object key order", () => {
    const parsed = parseJavaScriptAst(`const out = db.query("SELECT * FROM t", /abc/gi, 10n);`, {
      preferredSourceType: "script",
    });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const normalized = normalizeAstNode(parsed.ast) as Record<string, unknown>;
    const reordered = Object.fromEntries(Object.entries(normalized).reverse());

    expect(canonicalSerialize(normalized)).toBe(canonicalSerialize(reordered));
    expect(canonicalSerialize(normalized)).not.toContain('"loc"');
    expect(canonicalSerialize(normalized)).not.toContain('"start"');
    expect(canonicalSerialize(normalized)).not.toContain('"raw"');
  });

  it("distinguishes meaningful operators, function calls, arguments, string literals, and identifier casing", () => {
    withTempRepo((repoDir) => {
      const variants: Array<{ name: string; code: string; startCol: number; endCol: number }> = [
        { name: "base.js", code: `function f(a, b) { return dbQuery(a + b, "users"); }`, startCol: 27, endCol: 50 },
        { name: "op.js", code: `function f(a, b) { return dbQuery(a - b, "users"); }`, startCol: 27, endCol: 50 },
        { name: "call.js", code: `function f(a, b) { return dbExec(a + b, "users"); }`, startCol: 27, endCol: 49 },
        { name: "args.js", code: `function f(a, b) { return dbQuery(b + a, "users"); }`, startCol: 27, endCol: 50 },
        { name: "lit.js", code: `function f(a, b) { return dbQuery(a + b, "admins"); }`, startCol: 27, endCol: 51 },
        { name: "case.js", code: `function f(a, b) { return dbquery(a + b, "users"); }`, startCol: 27, endCol: 50 },
      ];

      const codeFps = new Map<string, string | null>();
      for (const v of variants) {
        writeFileSync(path.join(repoDir, "src", v.name), v.code, "utf8");
        const res = fingerprintSemgrepFinding(
          makeSemgrepFinding({
            filePath: `src/${v.name}`,
            startLine: 1,
            endLine: 1,
            startColumn: v.startCol,
            endColumn: v.endCol,
          }),
          { repoRoot: repoDir }
        );
        expect(res.codeFingerprintStatus).toBe("generated");
        codeFps.set(v.name, res.codeFingerprint);
      }

      // Every meaningful AST distinction must produce a unique codeFingerprint
      expect(new Set(codeFps.values()).size).toBe(variants.length);
    });
  });

  it("distinguishes separate vulnerable locations in the same file & enclosing function while reusing AST cache", () => {
    withTempRepo((repoDir) => {
      writeFileSync(
        path.join(repoDir, "src", "multi.js"),
        [
          "function processReq(req) {",
          `  const q = "SELECT * FROM users WHERE id = " + req.params.id;`,
          "  db.execute(q);",
          "  return eval(req.body.expr);",
          "}",
        ].join("\n"),
        "utf8"
      );

      const cache = new ScanAstCache();
      const findings = [
        makeSemgrepFinding({
          ruleId: "js.sqli",
          filePath: "src/multi.js",
          startLine: 2,
          endLine: 2,
          startColumn: 3,
          endColumn: 64,
        }),
        makeSemgrepFinding({
          ruleId: "js.sqli",
          filePath: "src/multi.js",
          startLine: 3,
          endLine: 3,
          startColumn: 3,
          endColumn: 16,
        }),
        makeSemgrepFinding({
          ruleId: "js.eval",
          filePath: "src/multi.js",
          startLine: 4,
          endLine: 4,
          startColumn: 10,
          endColumn: 29,
        }),
      ];

      const results = fingerprintFindings(findings, { repoRoot: repoDir, astCache: cache });

      expect(results).toHaveLength(3);
      expect(new Set(results.map((r) => r.codeFingerprint)).size).toBe(3);
      expect(new Set(results.map((r) => r.issueFingerprint)).size).toBe(3);
      expect(results[0].fingerprintDiagnostics?.astCacheHit).toBe(false);
      expect(results[1].fingerprintDiagnostics?.astCacheHit).toBe(true);
      expect(results[2].fingerprintDiagnostics?.astCacheHit).toBe(true);
      expect(cache.getStats()).toMatchObject({ hits: 2, misses: 1, entries: 1 });
    });
  });

  it("keeps different Semgrep rules on the exact same code distinct", () => {
    withTempRepo((repoDir) => {
      writeFileSync(
        path.join(repoDir, "src", "same.js"),
        `function run(x) { return eval(x); }\n`,
        "utf8"
      );

      const r1 = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          ruleId: "js.security.rule-alpha",
          filePath: "src/same.js",
          startLine: 1,
          endLine: 1,
          startColumn: 26,
          endColumn: 33,
        }),
        { repoRoot: repoDir }
      );
      const r2 = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          ruleId: "js.security.rule-beta",
          filePath: "src/same.js",
          startLine: 1,
          endLine: 1,
          startColumn: 26,
          endColumn: 33,
        }),
        { repoRoot: repoDir }
      );

      expect(r1.codeFingerprint).toBe(r2.codeFingerprint);
      expect(r1.issueFingerprint).not.toBe(r2.issueFingerprint);
    });
  });

  it("uses explicit metadata fallback (never labeled as AST) for missing files, unsupported extensions, and syntax errors", () => {
    withTempRepo((repoDir) => {
      writeFileSync(path.join(repoDir, "src", "app.py"), "eval(user_input)\n", "utf8");
      writeFileSync(path.join(repoDir, "src", "broken.js"), "function bad( { return;\n", "utf8");

      const missing = fingerprintFindingWithOptions(
        makeSemgrepFinding({ filePath: "src/missing.js" }),
        { repoRoot: repoDir }
      );
      const unsupported = fingerprintFindingWithOptions(
        makeSemgrepFinding({ filePath: "src/app.py" }),
        { repoRoot: repoDir }
      );
      const syntaxErr = fingerprintFindingWithOptions(
        makeSemgrepFinding({ filePath: "src/broken.js" }),
        { repoRoot: repoDir }
      );

      for (const item of [missing, unsupported, syntaxErr]) {
        expect(item.codeFingerprint).toBeNull();
        expect(item.codeFingerprintStatus).toBe("unavailable");
        expect(item.codeFingerprintSource).toBe("unavailable");
        expect(item.issueFingerprintStatus).toBe("fallback");
        expect(item.issueFingerprint).toMatch(/^[a-f0-9]{64}$/);
      }

      expect(missing.fingerprintDiagnostics?.fallbackReason).toBe("missing-file");
      expect(unsupported.fingerprintDiagnostics?.fallbackReason).toBe("unsupported-extension");
      expect(syntaxErr.fingerprintDiagnostics?.fallbackReason).toBe("syntax-error");
    });
  });

  it("never mutates the original AST or finding, ignores severity/scannerFingerprints, and is deterministic", () => {
    withTempRepo((repoDir) => {
      const code = `function check(v) { return eval(v); }\n`;
      writeFileSync(path.join(repoDir, "src", "det.js"), code, "utf8");

      const parsed = parseJavaScriptAst(code, { preferredSourceType: "script" });
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        const astBefore = JSON.stringify(parsed.ast);
        normalizeAstNode(parsed.ast);
        expect(JSON.stringify(parsed.ast)).toBe(astBefore);
      }

      const fLow = makeSemgrepFinding({
        filePath: "src/det.js",
        severity: "low",
        startLine: 1,
        endLine: 1,
        startColumn: 28,
        endColumn: 35,
        scannerFingerprints: {
          fingerprints: { "matchBasedId/v1": "scanner-a" },
          partialFingerprints: {},
        },
      });
      const fCritical = makeSemgrepFinding({
        filePath: "src/det.js",
        severity: "critical",
        startLine: 1,
        endLine: 1,
        startColumn: 28,
        endColumn: 35,
        scannerFingerprints: {
          fingerprints: { "matchBasedId/v1": "scanner-b" },
          partialFingerprints: {},
        },
      });
      const snapLow = structuredClone(fLow);

      const res1 = fingerprintFindingWithOptions(fLow, { repoRoot: repoDir });
      const res2 = fingerprintFindingWithOptions(fCritical, { repoRoot: repoDir });
      const resRepeat = fingerprintFindingWithOptions(fLow, { repoRoot: repoDir });

      expect(fLow).toEqual(snapLow);
      expect(res1.codeFingerprint).toBe(res2.codeFingerprint);
      expect(res1.issueFingerprint).toBe(res2.issueFingerprint);
      expect(res1.codeFingerprint).toBe(resRepeat.codeFingerprint);
      expect(res1.issueFingerprint).toBe(resRepeat.issueFingerprint);
      expect(res1.scannerFingerprints).toEqual(snapLow.scannerFingerprints);
    });
  });

  it("distinguishes login(user) vs process(input) and even identical AST bodies in different enclosing functions, while merging repeated same-location findings", () => {
    withTempRepo((repoDir) => {
      writeFileSync(
        path.join(repoDir, "src", "flows.js"),
        [
          "function login(user) {",
          "  return eval(user);",
          "}",
          "",
          "function process(input) {",
          "  return eval(input);",
          "}",
          "",
          "function adminProcess(user) {",
          "  return eval(user);",
          "}",
        ].join("\n"),
        "utf8"
      );

      const loginFinding = makeSemgrepFinding({
        filePath: "src/flows.js",
        startLine: 2,
        endLine: 2,
        startColumn: 10,
        endColumn: 20,
      });
      const processFinding = makeSemgrepFinding({
        filePath: "src/flows.js",
        startLine: 6,
        endLine: 6,
        startColumn: 10,
        endColumn: 21,
      });
      // Identical `eval(user)` CallExpression & parameter name as `login(user)`, but inside `adminProcess(user)`
      const adminFinding = makeSemgrepFinding({
        filePath: "src/flows.js",
        startLine: 10,
        endLine: 10,
        startColumn: 10,
        endColumn: 20,
      });
      // Repeated finding at the exact same location as loginFinding
      const repeatedLogin = makeSemgrepFinding({
        filePath: "src/flows.js",
        startLine: 2,
        endLine: 2,
        startColumn: 10,
        endColumn: 20,
        severity: "critical",
      });

      const results = fingerprintFindings(
        [loginFinding, processFinding, adminFinding, repeatedLogin],
        { repoRoot: repoDir }
      );

      // Separate meaningful locations remain distinct (login, process, adminProcess)
      expect(results[0].issueFingerprint).not.toBe(results[1].issueFingerprint);
      expect(results[0].codeFingerprint).not.toBe(results[1].codeFingerprint);
      expect(results[0].issueFingerprint).not.toBe(results[2].issueFingerprint);
      expect(results[0].codeFingerprint).not.toBe(results[2].codeFingerprint);

      // Repeated finding at same location matches identically and deduplicates with all occurrences preserved
      expect(results[0].issueFingerprint).toBe(results[3].issueFingerprint);
      const dedup = deduplicateWithStats(results);
      expect(dedup.issues).toHaveLength(3);
      expect(dedup.duplicatesRemoved).toBe(1);
      expect(dedup.issues[0].occurrences).toHaveLength(2);
    });
  });

  it("handles invalid/missing AST locations with explicit fallback and preserves all occurrences in deduplication", () => {
    withTempRepo((repoDir) => {
      writeFileSync(path.join(repoDir, "src", "small.js"), "const a = eval(x);\n", "utf8");
      writeFileSync(path.join(repoDir, "src", "script.py"), "eval(a)\neval(b)\n", "utf8");

      const outOfBounds = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/small.js",
          startLine: 999,
          endLine: 999,
        }),
        { repoRoot: repoDir }
      );
      const missingLoc = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/small.js",
          startLine: null,
          endLine: null,
          startColumn: null,
          endColumn: null,
        }),
        { repoRoot: repoDir }
      );

      for (const item of [outOfBounds, missingLoc]) {
        expect(item.codeFingerprint).toBeNull();
        expect(item.codeFingerprintStatus).toBe("unavailable");
        expect(item.codeFingerprintSource).toBe("unavailable");
        expect(item.issueFingerprintStatus).toBe("fallback");
        expect(item.fingerprintDiagnostics?.fallbackReason).toBeTruthy();
      }
      expect(outOfBounds.fingerprintDiagnostics?.fallbackReason).toBe("location-out-of-bounds");
      expect(missingLoc.fingerprintDiagnostics?.fallbackReason).toBe("missing-location");

      // Two separate occurrences in an unsupported .py file share fallback issueFingerprint,
      // yet deduplication preserves both occurrences with their distinct line coordinates.
      const py1 = fingerprintFindingWithOptions(
        makeSemgrepFinding({ filePath: "src/script.py", startLine: 1, endLine: 1 }),
        { repoRoot: repoDir }
      );
      const py2 = fingerprintFindingWithOptions(
        makeSemgrepFinding({ filePath: "src/script.py", startLine: 2, endLine: 2 }),
        { repoRoot: repoDir }
      );
      expect(py1.issueFingerprintStatus).toBe("fallback");
      expect(py1.issueFingerprint).toBe(py2.issueFingerprint);

      const dedup = deduplicateWithStats([py1, py2]);
      expect(dedup.issues).toHaveLength(1);
      expect(dedup.issues[0].occurrences).toHaveLength(2);
      expect(dedup.issues[0].occurrences.map((o) => o.startLine)).toEqual([1, 2]);
    });
  });

  it("distinguishes same-function duplicate AST structures via structural occurrence context (cases A-H)", () => {
    withTempRepo((repoDir) => {
      // Case A: Different variable bindings (`first` vs `second`) in same function
      writeFileSync(
        path.join(repoDir, "src", "bindings.js"),
        [
          "function process(input) {",
          "  const first = eval(input);",
          "  const second = eval(input);",
          "  return first + second;",
          "}",
        ].join("\n"),
        "utf8"
      );
      const bindA = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bindings.js",
          startLine: 2,
          endLine: 2,
          startColumn: 17,
          endColumn: 28,
        }),
        { repoRoot: repoDir }
      );
      const bindB = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bindings.js",
          startLine: 3,
          endLine: 3,
          startColumn: 18,
          endColumn: 29,
        }),
        { repoRoot: repoDir }
      );
      expect(bindA.codeFingerprint).toBe(bindB.codeFingerprint);
      expect(bindA.issueFingerprint).not.toBe(bindB.issueFingerprint);

      // Case B: Bare identical calls in same function
      writeFileSync(
        path.join(repoDir, "src", "bare.js"),
        [
          "function process(input) {",
          "  eval(input);",
          "  eval(input);",
          "}",
        ].join("\n"),
        "utf8"
      );
      const bareA = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bare.js",
          startLine: 2,
          endLine: 2,
          startColumn: 3,
          endColumn: 14,
        }),
        { repoRoot: repoDir }
      );
      const bareB = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bare.js",
          startLine: 3,
          endLine: 3,
          startColumn: 3,
          endColumn: 14,
        }),
        { repoRoot: repoDir }
      );
      expect(bareA.codeFingerprint).toBe(bareB.codeFingerprint);
      expect(bareA.issueFingerprint).not.toBe(bareB.issueFingerprint);

      // Case C: Repeated detection of the same AST node collapses to 1 issue with multiple occurrences
      const bareARepeat = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bare.js",
          startLine: 2,
          endLine: 2,
          startColumn: 3,
          endColumn: 14,
          severity: "critical",
        }),
        { repoRoot: repoDir }
      );
      expect(bareARepeat.issueFingerprint).toBe(bareA.issueFingerprint);
      const dedup = deduplicateWithStats([bareA, bareB, bareARepeat]);
      expect(dedup.issues).toHaveLength(2);
      expect(dedup.issues[0].occurrences).toHaveLength(2);
      expect(dedup.issues[1].occurrences).toHaveLength(1);

      // Case D & E: Unrelated code insertion + whitespace-only change preserve both code & issue fingerprints
      writeFileSync(
        path.join(repoDir, "src", "bindings.js"),
        [
          "function helperLogger(msg) { return msg; }",
          "",
          "function   process(  input  ) {",
          "  const unrelatedFlag = true;",
          "  const first =   eval( input ) ;",
          "  const second = eval(input);",
          "  return first + second;",
          "}",
        ].join("\n"),
        "utf8"
      );
      const bindAAfterUnrelated = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bindings.js",
          startLine: 5,
          endLine: 5,
          startColumn: 19,
          endColumn: 32,
        }),
        { repoRoot: repoDir }
      );
      expect(bindAAfterUnrelated.codeFingerprint).toBe(bindA.codeFingerprint);
      expect(bindAAfterUnrelated.issueFingerprint).toBe(bindA.issueFingerprint);

      // Case F & G: Different enclosing function or different file remain distinct
      writeFileSync(
        path.join(repoDir, "src", "other.js"),
        [
          "function process(input) {",
          "  const first = eval(input);",
          "}",
        ].join("\n"),
        "utf8"
      );
      const otherFile = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/other.js",
          startLine: 2,
          endLine: 2,
          startColumn: 17,
          endColumn: 28,
        }),
        { repoRoot: repoDir }
      );
      expect(otherFile.codeFingerprint).toBe(bindA.codeFingerprint);
      expect(otherFile.issueFingerprint).not.toBe(bindA.issueFingerprint);

      // Case H: Known limitation — inserting an identical unanchored sibling BEFORE an existing bare call shifts its scopedOrdinal
      writeFileSync(
        path.join(repoDir, "src", "bare.js"),
        [
          "function process(input) {",
          "  eval(input);", // newly inserted before original
          "  eval(input);", // shifted original (now ordinal 1)
          "  eval(input);",
          "}",
        ].join("\n"),
        "utf8"
      );
      const shiftedFirst = fingerprintFindingWithOptions(
        makeSemgrepFinding({
          filePath: "src/bare.js",
          startLine: 3,
          endLine: 3,
          startColumn: 3,
          endColumn: 14,
        }),
        { repoRoot: repoDir }
      );
      expect(shiftedFirst.codeFingerprint).toBe(bareA.codeFingerprint);
      expect(shiftedFirst.issueFingerprint).toBe(bareB.issueFingerprint);
    });
  });
});
