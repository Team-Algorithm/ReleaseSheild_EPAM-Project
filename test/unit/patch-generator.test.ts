import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  buildAndValidatePatch,
  reanchorDiffContextForSandbox,
} from "../../packages/core/src/Remediation/patch-generator.js";
import { generateRawFix } from "../../packages/core/src/Remediation/llm-client.js";
import {
  RedactionBlockedError,
  type RedactedPromptContext,
} from "../../packages/core/src/types.js";

const tempDirs: string[] = [];

function createTempRepo(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "releaseshield-patchgen-unit-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeContext(overrides: Partial<RedactedPromptContext> = {}): RedactedPromptContext {
  return {
    issueId: "issue-123",
    scanner: "semgrep",
    language: "typescript",
    filePath: "src/users.ts",
    targetLine: 3,
    windowStartLine: 1,
    windowEndLine: 4,
    startLine: 3,
    endLine: 3,
    ruleId: "ts.sqli.concat",
    message: "SQL injection via concatenation",
    redactedSnippet: [
      'const apiKey = "[REDACTED_AWS_KEY]";',
      "export function getUser(db: any, id: string) {",
      '  return db.query("SELECT * FROM users WHERE id = " + id);',
      "}",
    ].join("\n"),
    blocked: false,
    redactionsApplied: [{ type: "aws_key", count: 1 }],
    ...overrides,
  };
}

describe("Patch Generator & LLM Client Unit Tests (test/unit/patch-generator.test.ts)", () => {
  it("strips markdown fences and validates a clean unified diff via git apply --check without mutating repoRoot", async () => {
    const repoRoot = createTempRepo();
    mkdirSync(path.join(repoRoot, "src"), { recursive: true });
    const originalFile = [
      'const apiKey = "AKIAIOSFODNN7EXAMPLE";',
      "export function getUser(db: any, id: string) {",
      '  return db.query("SELECT * FROM users WHERE id = " + id);',
      "}",
      "",
    ].join("\n");
    const targetPath = path.join(repoRoot, "src", "users.ts");
    writeFileSync(targetPath, originalFile, "utf8");

    const ctx = makeContext();
    const validDiff = [
      "--- a/src/users.ts",
      "+++ b/src/users.ts",
      "@@ -1,4 +1,4 @@",
      ' const apiKey = "[REDACTED_AWS_KEY]";',
      " export function getUser(db: any, id: string) {",
      '-  return db.query("SELECT * FROM users WHERE id = " + id);',
      '+  return db.query("SELECT * FROM users WHERE id = $1", [id]);',
      " }",
    ].join("\n");

    const rawText = [
      "```json",
      JSON.stringify({
        unifiedDiff: validDiff,
        rationale: "Use parameterized SQL query to prevent SQL injection.",
        confidence: 0.94,
      }),
      "```",
    ].join("\n");

    const proposal = await buildAndValidatePatch(
      ctx,
      { rawText, providerUsed: "cloud:gemini/gemini-2.5-flash" },
      repoRoot
    );

    expect(proposal.issueId).toBe("issue-123");
    expect(proposal.confidence).toBe(0.94);
    expect(proposal.providerUsed).toBe("cloud:gemini/gemini-2.5-flash");
    expect(proposal.rationale).toContain("parameterized SQL");
    expect(proposal.unifiedDiff).toContain("--- a/src/users.ts");
    expect(proposal.unifiedDiff).toContain("+++ b/src/users.ts");

    // Non-destructive verification: original file on disk is untouched
    expect(readFileSync(targetPath, "utf8")).toBe(originalFile);
  });

  it("rejects responses with missing diff headers or invalid hunk headers", async () => {
    const repoRoot = createTempRepo();
    mkdirSync(path.join(repoRoot, "src"), { recursive: true });
    writeFileSync(path.join(repoRoot, "src", "users.ts"), "const x = 1;\n", "utf8");

    const ctx = makeContext();
    const badHeaderJson = JSON.stringify({
      unifiedDiff: "const x = 2;",
      rationale: "Changed x",
      confidence: 0.8,
    });

    await expect(
      buildAndValidatePatch(ctx, { rawText: badHeaderJson, providerUsed: "local:ollama" }, repoRoot)
    ).rejects.toThrow(/missing standard Git headers/i);

    const missingHunkJson = JSON.stringify({
      unifiedDiff: "--- a/src/users.ts\n+++ b/src/users.ts\n-const x = 1;\n+const x = 2;",
      rationale: "Changed x",
      confidence: 0.8,
    });

    await expect(
      buildAndValidatePatch(ctx, { rawText: missingHunkJson, providerUsed: "local:ollama" }, repoRoot)
    ).rejects.toThrow(/missing valid hunk header/i);
  });

  it("rejects diffs that delete or corrupt [REDACTED_*] tokens", async () => {
    const repoRoot = createTempRepo();
    mkdirSync(path.join(repoRoot, "src"), { recursive: true });
    writeFileSync(
      path.join(repoRoot, "src", "users.ts"),
      [
        'const apiKey = "[REDACTED_AWS_KEY]";',
        "export function getUser(db: any, id: string) {",
        '  return db.query("SELECT * FROM users WHERE id = " + id);',
        "}",
        "",
      ].join("\n"),
      "utf8"
    );

    const ctx = makeContext();
    const tokenDeletedJson = JSON.stringify({
      unifiedDiff: [
        "--- a/src/users.ts",
        "+++ b/src/users.ts",
        "@@ -1,4 +1,4 @@",
        '-const apiKey = "[REDACTED_AWS_KEY]";',
        '+const apiKey = "hardcoded-guess";',
        " export function getUser(db: any, id: string) {",
        '-  return db.query("SELECT * FROM users WHERE id = " + id);',
        '+  return db.query("SELECT * FROM users WHERE id = $1", [id]);',
        " }",
      ].join("\n"),
      rationale: "Attempted fix",
      confidence: 0.7,
    });

    await expect(
      buildAndValidatePatch(
        ctx,
        { rawText: tokenDeletedJson, providerUsed: "cloud:openai/gpt-4o-mini" },
        repoRoot
      )
    ).rejects.toThrow(/deleted or altered/i);
  });

  it("rejects malformed diffs whose context/line offsets fail git apply --check", async () => {
    const repoRoot = createTempRepo();
    mkdirSync(path.join(repoRoot, "src"), { recursive: true });
    writeFileSync(
      path.join(repoRoot, "src", "users.ts"),
      "const a = 1;\nconst b = 2;\n",
      "utf8"
    );

    const ctx = makeContext();
    const mismatchDiffJson = JSON.stringify({
      unifiedDiff: [
        "--- a/src/users.ts",
        "+++ b/src/users.ts",
        "@@ -10,1 +10,1 @@",
        "-const nonexistent = true;",
        "+const nonexistent = false;",
      ].join("\n"),
      rationale: "Bad offset",
      confidence: 0.6,
    });

    await expect(
      buildAndValidatePatch(
        ctx,
        { rawText: mismatchDiffJson, providerUsed: "cloud:gemini/gemini-2.5-flash" },
        repoRoot
      )
    ).rejects.toThrow(/git apply --check/i);
  });

  describe("generateRawFix provider routing & fallback", () => {
    it("blocks Gitleaks context before calling any LLM", async () => {
      const fetchSpy = vi.fn();
      await expect(
        generateRawFix(
          makeContext({ scanner: "gitleaks", blocked: true }),
          { mode: "local", fetchFn: fetchSpy as unknown as typeof fetch }
        )
      ).rejects.toThrowError(RedactionBlockedError);

      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("falls back to local Ollama when cloud fails and fallbackToLocal is true", async () => {
      const fetchMock = vi.fn(async (url: string | URL | Request) => {
        const target = String(url);
        if (target.includes("localhost:11434")) {
          return new Response(
            JSON.stringify({
              response: JSON.stringify({
                unifiedDiff: "--- a/src/users.ts\n+++ b/src/users.ts\n@@ -1,1 +1,1 @@\n-a\n+b",
                rationale: "Fallback fix",
                confidence: 0.85,
              }),
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        throw new Error("Simulated cloud timeout");
      });

      const res = await generateRawFix(makeContext(), {
        mode: "cloud",
        fallbackToLocal: true,
        fetchFn: fetchMock as unknown as typeof fetch,
      });

      expect(res.providerUsed).toMatch(/^local:ollama\//);
      expect(JSON.parse(res.rawText).rationale).toBe("Fallback fix");
    });
  });

  describe("Hardened Path Security, Placeholder Integrity & Context Re-Anchoring", () => {
    it.each([
      "/etc/passwd",
      "C:/Windows/System32/drivers/etc/hosts",
      "//server/share/secret.ts",
      "../outside.ts",
      "src/%2e%2e/outside.ts",
      "src\\users.ts",
    ])("rejects unsafe diff path: %s", async (unsafePath) => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });
      writeFileSync(path.join(repoRoot, "src", "users.ts"), "const x = 1;\n", "utf8");

      const badDiff = JSON.stringify({
        unifiedDiff: `--- a/${unsafePath}\n+++ b/${unsafePath}\n@@ -1,1 +1,1 @@\n-const x = 1;\n+const x = 2;`,
        rationale: "Path attack",
        confidence: 0.9,
      });

      await expect(
        buildAndValidatePatch(
          makeContext(),
          { rawText: badDiff, providerUsed: "mock:deterministic" },
          repoRoot
        )
      ).rejects.toThrow(/rejected|traversal|unsafe|escape|backslash/i);
    });

    it("rejects binary patches, empty diffs, and unknown introduced placeholders", async () => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });
      writeFileSync(
        path.join(repoRoot, "src", "users.ts"),
        'const apiKey = "AKIAIOSFODNN7EXAMPLE";\nexport function getUser(db: any, id: string) {\n  return db.query("SELECT * FROM users WHERE id = " + id);\n}\n',
        "utf8"
      );

      await expect(
        buildAndValidatePatch(
          makeContext(),
          {
            rawText: JSON.stringify({
              unifiedDiff: "GIT binary patch\nliteral 0\n",
              rationale: "Binary",
              confidence: 0.5,
            }),
            providerUsed: "mock:deterministic",
          },
          repoRoot
        )
      ).rejects.toThrow(/binary/i);

      await expect(
        buildAndValidatePatch(
          makeContext(),
          {
            rawText: JSON.stringify({
              unifiedDiff: [
                "--- a/src/users.ts",
                "+++ b/src/users.ts",
                "@@ -2,3 +2,3 @@",
                " export function getUser(db: any, id: string) {",
                '-  return db.query("SELECT * FROM users WHERE id = " + id);',
                '+  return db.query("SELECT * FROM users WHERE id = $1", [id]); // [REDACTED_UNKNOWN]',
                " }",
              ].join("\n"),
              rationale: "Introduced fake placeholder",
              confidence: 0.8,
            }),
            providerUsed: "mock:deterministic",
          },
          repoRoot
        )
      ).rejects.toThrow(/unknown or introduced placeholder/i);
    });

    it("re-anchors unchanged [REDACTED_*] context lines in isolated sandbox but refuses restoring into +/- lines", async () => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });
      writeFileSync(
        path.join(repoRoot, "src", "users.ts"),
        [
          'const apiKey = "AKIAIOSFODNN7EXAMPLE";',
          "export function getUser(db: any, id: string) {",
          '  return db.query("SELECT * FROM users WHERE id = " + id);',
          "}",
          "",
        ].join("\n"),
        "utf8"
      );

      const redactedDiff = [
        "--- a/src/users.ts",
        "+++ b/src/users.ts",
        "@@ -1,4 +1,4 @@",
        ' const apiKey = "[REDACTED_AWS_KEY]";',
        " export function getUser(db: any, id: string) {",
        '-  return db.query("SELECT * FROM users WHERE id = " + id);',
        '+  return db.query("SELECT * FROM users WHERE id = $1", [id]);',
        " }",
      ].join("\n");

      const reanchored = await reanchorDiffContextForSandbox(repoRoot, redactedDiff);
      expect(reanchored).toContain(' const apiKey = "AKIAIOSFODNN7EXAMPLE";');

      const badMinusDiff = [
        "--- a/src/users.ts",
        "+++ b/src/users.ts",
        "@@ -1,1 +1,1 @@",
        '-const apiKey = "[REDACTED_AWS_KEY]";',
        '+const apiKey = "[REDACTED_AWS_KEY]";',
      ].join("\n");

      await expect(
        reanchorDiffContextForSandbox(repoRoot, badMinusDiff)
      ).rejects.toThrow(/refusing to restore secrets/i);
    });

    it("recounts miscalculated LLM hunk header line counts before git apply --check", async () => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });
      writeFileSync(
        path.join(repoRoot, "src", "users.ts"),
        [
          "export function findUser(id: string) {",
          "  const q = 'SELECT * FROM users WHERE id = ' + id;",
          "  return q;",
          "}",
          "",
        ].join("\n"),
        "utf8"
      );

      const miscountedJson = JSON.stringify({
        unifiedDiff: [
          "--- a/src/users.ts",
          "+++ b/src/users.ts",
          "@@ -1,4 +1,4 @@",
          " export function findUser(id: string) {",
          "-  const q = 'SELECT * FROM users WHERE id = ' + id;",
          "+  const q = 'SELECT * FROM users WHERE id = $1';",
          "   return q;",
        ].join("\n"),
        rationale: "Use parameterized placeholder.",
        confidence: 0.9,
      });

      const proposal = await buildAndValidatePatch(
        makeContext({ redactedSnippet: "" }),
        { rawText: miscountedJson, providerUsed: "cloud:gemini/gemini-3.5-flash-lite" },
        repoRoot
      );

      expect(proposal.unifiedDiff).toContain("@@ -1,3 +1,3 @@");
      expect(proposal.unifiedDiff).not.toContain("@@ -1,4 +1,4 @@");
    });
  });
});
