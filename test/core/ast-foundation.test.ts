import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  ScanAstCache,
  analyzeJavaScriptSource,
  loadJavaScriptSource,
  parseJavaScriptAst,
  selectAstNodeForLocation,
  selectAstNodesForLocations,
} from "../../packages/core/src/Fingerprinting/ast/index.js";

function withTempRepo(fn: (repoDir: string, outsideDir: string) => void): void {
  const baseDir = mkdtempSync(path.join(tmpdir(), "rs-ast-phase5-"));
  const repoDir = path.join(baseDir, "repo");
  const outsideDir = path.join(baseDir, "outside");
  mkdirSync(path.join(repoDir, "src"), { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  try {
    fn(repoDir, outsideDir);
  } finally {
    rmSync(baseDir, { recursive: true, force: true });
  }
}

describe("Phase 5 — JavaScript AST Analysis Foundation", () => {
  it("parses valid JavaScript (.js, .mjs, .cjs) and JSX (.jsx) safely", () => {
    withTempRepo((repoDir) => {
      writeFileSync(
        path.join(repoDir, "src", "app.js"),
        `export function run(input) {\n  return eval(input);\n}\n`,
        "utf8"
      );
      writeFileSync(
        path.join(repoDir, "src", "mod.mjs"),
        `import fs from "node:fs";\nexport const read = (p) => fs.readFileSync(p, "utf8");\n`,
        "utf8"
      );
      writeFileSync(
        path.join(repoDir, "src", "legacy.cjs"),
        `const cp = require("node:child_process");\nif (!process.env.OK) return;\ncp.exec(process.argv[2]);\n`,
        "utf8"
      );
      writeFileSync(
        path.join(repoDir, "src", "View.jsx"),
        `export function View({ html }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n`,
        "utf8"
      );

      const jsRes = analyzeJavaScriptSource({ repoRoot: repoDir, filePath: "src/app.js" });
      const mjsRes = analyzeJavaScriptSource({ repoRoot: repoDir, filePath: "src/mod.mjs" });
      const cjsRes = analyzeJavaScriptSource({ repoRoot: repoDir, filePath: "src/legacy.cjs" });
      const jsxRes = analyzeJavaScriptSource({ repoRoot: repoDir, filePath: "src/View.jsx" });

      expect(jsRes.ok).toBe(true);
      expect(mjsRes.ok).toBe(true);
      expect(cjsRes.ok).toBe(true);
      expect(jsxRes.ok).toBe(true);

      if (jsRes.ok && mjsRes.ok && cjsRes.ok && jsxRes.ok) {
        expect(jsRes.parse.sourceType).toBe("module");
        expect(mjsRes.parse.sourceType).toBe("module");
        expect(cjsRes.parse.sourceType).toBe("script");
        expect(jsxRes.parse.isJsx).toBe(true);
        expect(jsRes.parse.tokenCount).toBeGreaterThan(0);
      }
    });
  });

  it("handles module vs script fallback in .js files and rejects module syntax in .cjs", () => {
    // CommonJS script with top-level return inside a .js file falls back cleanly to script mode
    const scriptFallback = parseJavaScriptAst(
      `const x = require("fs");\nif (!x) return;\n`,
      { preferredSourceType: "auto" }
    );
    expect(scriptFallback.ok).toBe(true);
    if (scriptFallback.ok) {
      expect(scriptFallback.sourceType).toBe("script");
    }

    // Strict .cjs mode rejects ES module import syntax rather than misclassifying
    const cjsImport = parseJavaScriptAst(`import x from "y";\n`, {
      preferredSourceType: "script",
    });
    expect(cjsImport.ok).toBe(false);
    if (!cjsImport.ok) {
      expect(cjsImport.reason).toBe("syntax-error");
    }
  });

  it("handles syntax errors safely without crashing or leaking source snippets", () => {
    withTempRepo((repoDir) => {
      const secretMarker = "SYNTHETIC_SECRET_VALUE_SHOULD_NOT_APPEAR_IN_ERROR";
      writeFileSync(
        path.join(repoDir, "src", "broken.js"),
        `const token = "${secretMarker}";\nfunction broken( { return token;\n`,
        "utf8"
      );

      const res = analyzeJavaScriptSource({
        repoRoot: repoDir,
        filePath: "src/broken.js",
        primaryLocation: { startLine: 2 },
      });

      expect(res.ok).toBe(false);
      if (!res.ok && res.parse) {
        expect(res.parse.reason).toBe("syntax-error");
        expect(res.parse.line).toBe(2);
        expect(res.parse.error).not.toContain(secretMarker);
        expect(res.diagnostics.failureReason).toBe("syntax-error");
      }
    });
  });

  it("rejects unsupported extensions, missing files, traversal attempts, symlink escapes, and oversized files", () => {
    withTempRepo((repoDir, outsideDir) => {
      writeFileSync(path.join(repoDir, "src", "typed.ts"), "const x: number = 1;\n", "utf8");
      writeFileSync(path.join(repoDir, "src", "big.js"), "const a = 1;\n".repeat(200), "utf8");
      const outsideJs = path.join(outsideDir, "secret.js");
      writeFileSync(outsideJs, "const leaked = 'nope';\n", "utf8");
      symlinkSync(outsideJs, path.join(repoDir, "src", "escape.js"));
      symlinkSync(
        path.join(outsideDir, "missing-outside.js"),
        path.join(repoDir, "src", "dangling-escape.js")
      );
      const safeTarget = path.join(repoDir, "src", "real.js");
      writeFileSync(safeTarget, "const ok = 1;\n", "utf8");
      symlinkSync(safeTarget, path.join(repoDir, "src", "safe-link.js"));

      expect(loadJavaScriptSource(repoDir, "src/typed.ts")).toMatchObject({
        ok: false,
        reason: "unsupported-extension",
      });
      expect(loadJavaScriptSource(repoDir, "src/does-not-exist.js")).toMatchObject({
        ok: false,
        reason: "missing-file",
      });
      expect(loadJavaScriptSource(repoDir, "../outside/secret.js")).toMatchObject({
        ok: false,
        reason: "path-traversal",
      });
      expect(loadJavaScriptSource(repoDir, "/etc/passwd")).toMatchObject({
        ok: false,
        reason: "path-traversal",
      });
      expect(loadJavaScriptSource(repoDir, "src/escape.js")).toMatchObject({
        ok: false,
        reason: "symlink-escape",
      });
      expect(loadJavaScriptSource(repoDir, "src/dangling-escape.js")).toMatchObject({
        ok: false,
        reason: "symlink-escape",
      });
      expect(
        loadJavaScriptSource(repoDir, "src/big.js", { maxFileBytes: 128 })
      ).toMatchObject({
        ok: false,
        reason: "file-too-large",
      });
      expect(loadJavaScriptSource(repoDir, "src/safe-link.js")).toMatchObject({
        ok: true,
        filePath: "src/safe-link.js",
      });
    });
  });

  it("selects the smallest meaningful AST node and enclosing context without selecting Program", () => {
    const code = [
      "function handleSearch(req) {",
      "  const query = req.query.q;",
      "  const result = db.query('SELECT * FROM users WHERE name = ' + query);",
      "  return result;",
      "}",
      "function unrelated() {",
      "  return 42;",
      "}",
    ].join("\n");

    const parsed = parseJavaScriptAst(code, { preferredSourceType: "script" });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const sel = selectAstNodeForLocation(parsed.ast, {
      startLine: 3,
      endLine: 3,
      startColumn: 18,
      endColumn: 71,
    });

    expect(sel.ok).toBe(true);
    if (sel.ok) {
      expect(sel.nodeType).toBe("CallExpression");
      expect(sel.selectionKind).toBe("exact-containing");
      expect(sel.enclosingContextType).toBe("FunctionDeclaration");
      expect(sel.region.startLine).toBe(3);
      expect(sel.nodeType).not.toBe("Program");
    }

    // Missing, invalid, and out-of-bounds locations return explicit failures
    expect(selectAstNodeForLocation(parsed.ast, { startLine: null })).toMatchObject({
      ok: false,
      reason: "missing-location",
    });
    expect(selectAstNodeForLocation(parsed.ast, { startLine: 0 })).toMatchObject({
      ok: false,
      reason: "invalid-location",
    });
    expect(selectAstNodeForLocation(parsed.ast, { startLine: 999 })).toMatchObject({
      ok: false,
      reason: "location-out-of-bounds",
    });
  });

  it("supports multiple locations in one file while ignoring locations in other files", () => {
    const code = [
      "function alpha(x) {",
      "  return eval(x);",
      "}",
      "function beta(y) {",
      "  return new Function(y);",
      "}",
    ].join("\n");

    const parsed = parseJavaScriptAst(code, { preferredSourceType: "script" });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const multi = selectAstNodesForLocations(parsed.ast, "src/vuln.js", [
      { filePath: "src/vuln.js", startLine: 2, endLine: 2, startColumn: 10, endColumn: 17 },
      { filePath: "src/other-file.js", startLine: 1, endLine: 1, startColumn: 1, endColumn: 10 },
      { filePath: "src/vuln.js", startLine: 5, endLine: 5, startColumn: 10, endColumn: 25 },
    ]);

    expect(multi.matchingLocationsCount).toBe(2);
    expect(multi.selections).toHaveLength(2);
    expect(multi.selections[0]).toMatchObject({ ok: true, nodeType: "CallExpression" });
    expect(multi.selections[1]).toMatchObject({ ok: true, nodeType: "NewExpression" });
  });

  it("caches parsed AST per scan, invalidates on content change, and isolates separate scans", () => {
    withTempRepo((repoDir) => {
      const target = path.join(repoDir, "src", "multi.js");
      writeFileSync(
        target,
        `function f1(a) { return eval(a); }\nfunction f2(b) { return eval(b); }\n`,
        "utf8"
      );

      const scanCache1 = new ScanAstCache();

      const first = analyzeJavaScriptSource({
        repoRoot: repoDir,
        filePath: "src/multi.js",
        primaryLocation: { startLine: 1, startColumn: 25, endLine: 1, endColumn: 32 },
        cache: scanCache1,
      });
      const second = analyzeJavaScriptSource({
        repoRoot: repoDir,
        filePath: "src/multi.js",
        primaryLocation: { startLine: 2, startColumn: 25, endLine: 2, endColumn: 32 },
        cache: scanCache1,
      });

      expect(first.ok && second.ok).toBe(true);
      if (first.ok && second.ok) {
        expect(first.diagnostics.cacheHit).toBe(false);
        expect(second.diagnostics.cacheHit).toBe(true);
        // Reused the exact same parsed AST object instance from cache
        expect(second.parse.ast).toBe(first.parse.ast);
      }
      expect(scanCache1.getStats()).toMatchObject({
        hits: 1,
        misses: 1,
        invalidations: 0,
        entries: 1,
      });

      // Modify file content -> contentHash changes -> cache invalidates and re-parses
      writeFileSync(
        target,
        `function f1(a) { return eval(a + "!"); }\nfunction f2(b) { return eval(b); }\n`,
        "utf8"
      );

      const afterEdit = analyzeJavaScriptSource({
        repoRoot: repoDir,
        filePath: "src/multi.js",
        primaryLocation: { startLine: 1, startColumn: 25, endLine: 1, endColumn: 38 },
        cache: scanCache1,
      });

      expect(afterEdit.ok).toBe(true);
      if (afterEdit.ok && first.ok) {
        expect(afterEdit.diagnostics.cacheHit).toBe(false);
        expect(afterEdit.parse.ast).not.toBe(first.parse.ast);
      }
      expect(scanCache1.getStats()).toMatchObject({
        hits: 1,
        misses: 2,
        invalidations: 1,
        entries: 1,
      });

      // Separate scan uses a fresh ScanAstCache -> guaranteed isolation (cacheHit: false)
      const scanCache2 = new ScanAstCache();
      const parseSpy = vi.fn((src) =>
        parseJavaScriptAst(src.content, { isJsx: src.isJsx })
      );
      const loaded = loadJavaScriptSource(repoDir, "src/multi.js");
      expect(loaded.ok).toBe(true);
      if (loaded.ok) {
        const isolated = scanCache2.getOrParse(loaded, parseSpy);
        expect(isolated.cacheHit).toBe(false);
        expect(parseSpy).toHaveBeenCalledTimes(1);
      }

      // Different files in the same ScanAstCache never share ASTs
      const otherFile = path.join(repoDir, "src", "other.js");
      writeFileSync(otherFile, `const x = eval(input);\n`, "utf8");
      const loadedOther = loadJavaScriptSource(repoDir, "src/other.js");
      expect(loadedOther.ok).toBe(true);
      if (loadedOther.ok && loaded.ok) {
        const resA = scanCache2.getOrParse(loaded, parseSpy);
        const resB = scanCache2.getOrParse(loadedOther, parseSpy);
        expect(resA.cacheHit).toBe(true);
        expect(resB.cacheHit).toBe(false);
        expect(resB.parseResult).not.toBe(resA.parseResult);
      }
    });
  });

  it("handles realistic Examples A, B, C accurately for both column-precise and line-only SARIF", () => {
    // Example A
    const exampleA = [
      "function login(user) {",
      `  return db.execute("SELECT * FROM users WHERE name = '" + user + "'");`,
      "}",
    ].join("\n");
    const astA = parseJavaScriptAst(exampleA, { preferredSourceType: "script" });
    expect(astA.ok).toBe(true);
    if (astA.ok) {
      // Column-precise on db.execute(...)
      const colSel = selectAstNodeForLocation(astA.ast, {
        startLine: 2,
        endLine: 2,
        startColumn: 10,
        endColumn: 71,
      });
      expect(colSel).toMatchObject({
        ok: true,
        nodeType: "CallExpression",
        enclosingContextType: "FunctionDeclaration",
      });

      // Line-only on line 2 -> selects ReturnStatement (not inner string concat or MemberExpression)
      const lineSel = selectAstNodeForLocation(astA.ast, { startLine: 2 });
      expect(lineSel).toMatchObject({
        ok: true,
        nodeType: "ReturnStatement",
        enclosingContextType: "FunctionDeclaration",
      });
    }

    // Example B
    const exampleB = [
      "function login(user) {",
      `  const query = "SELECT * FROM users WHERE name = '" + user + "'";`,
      "  return db.execute(query);",
      "}",
    ].join("\n");
    const astB = parseJavaScriptAst(exampleB, { preferredSourceType: "script" });
    expect(astB.ok).toBe(true);
    if (astB.ok) {
      const finding1 = selectAstNodeForLocation(astB.ast, { startLine: 2 });
      const finding2 = selectAstNodeForLocation(astB.ast, { startLine: 3 });
      const finding2CalleeOnly = selectAstNodeForLocation(astB.ast, {
        startLine: 3,
        endLine: 3,
        startColumn: 10,
        endColumn: 20, // covers `db.execute` only -> must still select CallExpression `db.execute(query)`
      });

      expect(finding1).toMatchObject({
        ok: true,
        nodeType: "VariableDeclaration",
        enclosingContextType: "FunctionDeclaration",
      });
      expect(finding2).toMatchObject({
        ok: true,
        nodeType: "ReturnStatement",
        enclosingContextType: "FunctionDeclaration",
      });
      expect(finding2CalleeOnly).toMatchObject({
        ok: true,
        nodeType: "CallExpression",
        enclosingContextType: "FunctionDeclaration",
      });
      if (finding1.ok && finding2.ok) {
        expect(finding1.node).not.toBe(finding2.node);
        expect(finding1.region.startLine).toBe(2);
        expect(finding2.region.startLine).toBe(3);
      }
    }

    // Example C
    const exampleC = `const result = eval(userInput);`;
    const astC = parseJavaScriptAst(exampleC, { preferredSourceType: "script" });
    expect(astC.ok).toBe(true);
    if (astC.ok) {
      const exprSel = selectAstNodeForLocation(astC.ast, {
        startLine: 1,
        endLine: 1,
        startColumn: 16,
        endColumn: 31,
      });
      const calleeSel = selectAstNodeForLocation(astC.ast, {
        startLine: 1,
        endLine: 1,
        startColumn: 16,
        endColumn: 20, // covers `eval` identifier -> must select CallExpression `eval(userInput)`
      });
      const stmtSel = selectAstNodeForLocation(astC.ast, {
        startLine: 1,
        endLine: 1,
        startColumn: 1,
        endColumn: 32,
      });

      expect(exprSel).toMatchObject({ ok: true, nodeType: "CallExpression" });
      expect(calleeSel).toMatchObject({ ok: true, nodeType: "CallExpression" });
      expect(stmtSel).toMatchObject({ ok: true, nodeType: "VariableDeclaration" });
    }
  });

  it("handles start-column-only, multi-line, UTF-16/tabs/CRLF, and reversed/out-of-range coordinates safely", () => {
    const crlfUtf16Code =
      "\tconst prefix = '🚀';\r\n\tconst out = eval(\r\n\t\tuserInput\r\n\t);\r\n";
    const parsed = parseJavaScriptAst(crlfUtf16Code, { preferredSourceType: "script" });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    // Multi-line CallExpression across lines 2..4
    const multiLine = selectAstNodeForLocation(parsed.ast, {
      startLine: 2,
      endLine: 4,
      startColumn: 14,
      endColumn: 3,
    });
    expect(multiLine).toMatchObject({ ok: true, nodeType: "CallExpression" });

    // Start-column-only on line 1 (emoji '🚀' is 2 UTF-16 code units; tab is 1 col)
    const startColOnly = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      startColumn: 17,
    });
    expect(startColOnly).toMatchObject({ ok: true, nodeType: "VariableDeclarator" });

    // Reversed & out-of-range endLine
    expect(
      selectAstNodeForLocation(parsed.ast, { startLine: 3, endLine: 2 })
    ).toMatchObject({ ok: false, reason: "invalid-location" });
    expect(
      selectAstNodeForLocation(parsed.ast, {
        startLine: 1,
        endLine: 1,
        startColumn: 10,
        endColumn: 5,
      })
    ).toMatchObject({ ok: false, reason: "invalid-location" });
    expect(
      selectAstNodeForLocation(parsed.ast, { startLine: 2, endLine: 99 })
    ).toMatchObject({ ok: false, reason: "location-out-of-bounds" });
  });

  it("rejects out-of-range startColumn and endColumn without falling back to Program", () => {
    const code = [
      "const result = eval(userInput);", // length 31
      "// standalone comment inside program",
      "const next = 1;",
    ].join("\n");

    const parsed = parseJavaScriptAst(code, { preferredSourceType: "script" });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    // 1. startColumn beyond the source line (line 1 has length 31) -> must fail, NEVER return Program
    const beyondStart = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      startColumn: 32,
    });
    expect(beyondStart).toMatchObject({
      ok: false,
      node: null,
      reason: "location-out-of-bounds",
    });

    const farBeyondStart = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      startColumn: 500,
    });
    expect(farBeyondStart).toMatchObject({
      ok: false,
      node: null,
      reason: "location-out-of-bounds",
    });

    // 2. endColumn beyond the 1-based exclusive line boundary (31 + 1 = 32) -> must fail, NEVER return Program
    const beyondEnd = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      endLine: 1,
      startColumn: 16,
      endColumn: 33,
    });
    expect(beyondEnd).toMatchObject({
      ok: false,
      node: null,
      reason: "location-out-of-bounds",
    });

    // 3. Valid last-column selection (col 31 = `;`, exclusive end = 32)
    const lastCol = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      endLine: 1,
      startColumn: 31,
      endColumn: 32,
    });
    expect(lastCol).toMatchObject({
      ok: true,
      nodeType: "VariableDeclaration",
    });

    // 4. Valid end-of-line exclusive coordinate (1..32 on 31-char line)
    const eolExclusive = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      endLine: 1,
      startColumn: 1,
      endColumn: 32,
    });
    expect(eolExclusive).toMatchObject({
      ok: true,
      nodeType: "VariableDeclaration",
    });

    // 5. Valid multi-line location across lines 1..3
    const multiLine = selectAstNodeForLocation(parsed.ast, {
      startLine: 1,
      endLine: 3,
      startColumn: 1,
      endColumn: 16, // line 3 length is 15 -> exclusive boundary 16
    });
    expect(multiLine.ok).toBe(true);

    // 6. Valid coordinates on a comment-only line inside a non-empty file -> explicit program-fallback preserved
    const validCommentLine = selectAstNodeForLocation(parsed.ast, {
      startLine: 2,
      endLine: 2,
      startColumn: 1,
      endColumn: 10,
    });
    expect(validCommentLine).toMatchObject({
      ok: true,
      nodeType: "Program",
      selectionKind: "program-fallback",
    });
  });
});
