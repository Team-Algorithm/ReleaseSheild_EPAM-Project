import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  GITLEAKS_BLOCK_REASON,
  buildRedactedContext,
  calculateEntropy,
  redactDeduplicatedIssues,
  redactText,
  sliceSourceWindow,
} from "../../packages/core/src/Remediation/redactor.js";
import type { RedactedPromptContext } from "../../packages/core/src/types.js";

const tempDirs: string[] = [];

function createTempRepo(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "releaseshield-redactor-unit-"));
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

describe("Redactor Unit Tests (test/unit/redactor.test.ts)", () => {
  describe("Gitleaks Hard-Block", () => {
    it("returns blocked: true and empty redactedSnippet for scanner: 'gitleaks' without reading disk", async () => {
      const repoRoot = createTempRepo();
      const ctx: RedactedPromptContext = await buildRedactedContext(
        {
          repoId: "emosense-companion",
          scanner: "gitleaks",
          ruleId: "jwt",
          filePath: ".env",
          startLine: 2,
          endLine: 2,
          issueFingerprint: "ff4f05689a5a43f0b84c4863643b825a",
        },
        repoRoot
      );

      expect(ctx.blocked).toBe(true);
      expect(ctx.blockReason).toBe(GITLEAKS_BLOCK_REASON);
      expect(ctx.redactedSnippet).toBe("");
      expect(ctx.redactionsApplied).toEqual([]);
    });
  });

  describe("+/- 15-Line Slicing", () => {
    const hundredLines = Array.from(
      { length: 100 },
      (_, idx) => `const line_${idx + 1} = ${idx + 1};`
    ).join("\n");

    it("outputs only lines 35-65 for a finding on line 50 in a 100-line file", () => {
      const snippet = sliceSourceWindow(hundredLines, 50, 50, 15);
      const lines = snippet.split("\n");

      expect(lines).toHaveLength(31); // 35..65 inclusive
      expect(lines[0]).toBe("35 | const line_35 = 35;");
      expect(lines[15]).toBe("50 | const line_50 = 50;");
      expect(lines[lines.length - 1]).toBe("65 | const line_65 = 65;");
    });

    it("safely clamps bounds when a finding is on line 2", () => {
      const snippet = sliceSourceWindow(hundredLines, 2, 2, 15);
      const lines = snippet.split("\n");

      expect(lines).toHaveLength(17); // 1..17 inclusive
      expect(lines[0]).toBe(" 1 | const line_1 = 1;");
      expect(lines[1]).toBe(" 2 | const line_2 = 2;");
      expect(lines[lines.length - 1]).toBe("17 | const line_17 = 17;");
    });

    it("safely clamps upper bounds near line 100 and handles empty input", () => {
      expect(sliceSourceWindow("", 1, 5)).toBe("");

      const snippet = sliceSourceWindow(hundredLines, 98, 100, 15);
      const lines = snippet.split("\n");

      expect(lines).toHaveLength(18); // 83..100 inclusive
      expect(lines[0]).toBe(" 83 | const line_83 = 83;");
      expect(lines[lines.length - 1]).toBe("100 | const line_100 = 100;");
    });
  });

  describe("Zero-Leakage Regex + Shannon Entropy", () => {
    it("masks dummy JWT, sk_live_ key, alice@internal.com, Postgres URI, and 32-char high-entropy secret while preserving vulnerable SQL concatenation", async () => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });

      const dummyJwt = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "DummySig987654",
      ].join(".");
      const dummyStripeKey = ["sk", "live", "AbCdEfGhIjKlMnOpQrStUvWx"].join("_");
      const dummyEmail = "alice@internal.com";
      const dummyPostgresUri =
        "postgres://dbadmin:S3cur3P@ssw0rd!@db.internal:5432/releaseshield";
      const dummyHighEntropy32 = "x7Qp9Lm2Zr4Kt8Vb1Wn6Yc3Jd5Fg0HsA"; // 32 chars, high entropy

      expect(dummyHighEntropy32).toHaveLength(32);
      expect(calculateEntropy(dummyHighEntropy32)).toBeGreaterThanOrEqual(4.5);

      const sourceLines = [
        `const jwtToken = "${dummyJwt}";`,
        `const billingKey = "${dummyStripeKey}";`,
        `const alertRecipient = "${dummyEmail}";`,
        `const databaseUrl = "${dummyPostgresUri}";`,
        `const signingSecret = "${dummyHighEntropy32}";`,
        'const safeDocsUrl = "https://docs.releaseshield.dev/guides/remediation-workflow";',
        'const safeFilePath = "./src/db/queries/user-lookup.ts";',
        "export async function findUser(db: { query: (sql: string) => Promise<unknown> }, userId: string) {",
        '  const query = "SELECT * FROM users WHERE id = " + userId;',
        "  return db.query(query);",
        "}",
      ].join("\n");

      writeFileSync(path.join(repoRoot, "src", "users.ts"), sourceLines, "utf8");

      const ctx = await buildRedactedContext(
        {
          repoId: "demo-repo",
          scanner: "semgrep",
          ruleId: "ts.security.sql-injection-concat",
          filePath: "src/users.ts",
          startLine: 9,
          endLine: 9,
          issueFingerprint: "fp-sql-users-1",
        },
        repoRoot
      );

      expect(ctx.blocked).toBe(false);
      expect(ctx.redactedSnippet).not.toContain(dummyJwt);
      expect(ctx.redactedSnippet).not.toContain(dummyStripeKey);
      expect(ctx.redactedSnippet).not.toContain(dummyEmail);
      expect(ctx.redactedSnippet).not.toContain(dummyPostgresUri);
      expect(ctx.redactedSnippet).not.toContain("S3cur3P@ssw0rd!");
      expect(ctx.redactedSnippet).not.toContain(dummyHighEntropy32);

      // Expected redaction tags
      expect(ctx.redactedSnippet).toContain("[REDACTED_JWT]");
      expect(ctx.redactedSnippet).toContain("[REDACTED_API_KEY]");
      expect(ctx.redactedSnippet).toContain("[REDACTED_EMAIL]");
      expect(ctx.redactedSnippet).toContain("[REDACTED_DB_URI]");
      expect(ctx.redactedSnippet).toContain("[REDACTED_HIGH_ENTROPY]");

      // Preserves URLs, file paths, and vulnerable SQL concatenation intact for patching
      expect(ctx.redactedSnippet).toContain(
        '"https://docs.releaseshield.dev/guides/remediation-workflow"'
      );
      expect(ctx.redactedSnippet).toContain('"./src/db/queries/user-lookup.ts"');
      expect(ctx.redactedSnippet).toContain(
        'const query = "SELECT * FROM users WHERE id = " + userId;'
      );

      expect(ctx.redactionsApplied).toEqual([
        { type: "jwt", count: 1 },
        { type: "api_key", count: 1 },
        { type: "db_uri", count: 1 },
        { type: "email", count: 1 },
        { type: "high_entropy", count: 1 },
      ]);
    });

    it("also masks PEM private keys, AWS AKIA keys, sk- keys, and Bearer tokens via redactText()", () => {
      const dummyAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
      const dummyOpenAi = ["sk", "AbCdEfGhIjKlMnOpQrSt1234"].join("-");
      const sample = [
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAFakeBlock12345\n-----END RSA PRIVATE KEY-----",
        `const aws = "${dummyAws}";`,
        `const openAi = "${dummyOpenAi}";`,
        'const auth = "Bearer opaqueTokenValue1234567890";',
      ].join("\n");

      const res = redactText(sample);
      expect(res.redactedText).toContain("[REDACTED_PRIVATE_KEY]");
      expect(res.redactedText).toContain("[REDACTED_AWS_KEY]");
      expect(res.redactedText).toContain("[REDACTED_API_KEY]");
      expect(res.redactedText).toContain("Bearer [REDACTED_TOKEN]");
      expect(res.redactedText).not.toContain("MIIEowIBAAKCAQEAFakeBlock12345");
      expect(res.redactedText).not.toContain(dummyAws);
      expect(res.redactedText).not.toContain(dummyOpenAi);
      expect(res.redactedText).not.toContain("opaqueTokenValue1234567890");
    });
  });

  describe("Experimental redactDeduplicatedIssues helper", () => {
    it("prints a safe summary without mutating deduplicated-findings.json or leaking raw secrets", async () => {
      const repoRoot = createTempRepo();
      mkdirSync(path.join(repoRoot, "src"), { recursive: true });

      const rawSecret = "x7Qp9Lm2Zr4Kt8Vb1Wn6Yc3Jd5Fg0HsA";
      const fileContent = [
        `const secret = "${rawSecret}";`,
        'const q = "SELECT * FROM orders WHERE id = " + orderId;',
      ].join("\n");
      writeFileSync(path.join(repoRoot, "src", "orders.ts"), fileContent, "utf8");

      const dedupPath = path.join(repoRoot, "deduplicated-findings.json");
      const initialPayload = JSON.stringify(
        [
          {
            repoId: "demo-repo",
            scanner: "semgrep",
            ruleId: "ts.sql-injection",
            filePath: "src/orders.ts",
            startLine: 2,
            endLine: 2,
            issueFingerprint: "fp-semgrep-orders",
          },
          {
            repoId: "demo-repo",
            scanner: "gitleaks",
            ruleId: "jwt",
            filePath: ".env",
            startLine: 1,
            endLine: 1,
            issueFingerprint: "fp-gitleaks-env",
          },
        ],
        null,
        2
      );
      writeFileSync(dedupPath, initialPayload, "utf8");

      const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
      const summaries = await redactDeduplicatedIssues(dedupPath, repoRoot);

      expect(summaries).toEqual([
        {
          issueId: "fp-semgrep-orders",
          scanner: "semgrep",
          filePath: "src/orders.ts",
          blocked: false,
          redactionsApplied: [{ type: "high_entropy", count: 1 }],
        },
        {
          issueId: "fp-gitleaks-env",
          scanner: "gitleaks",
          filePath: ".env",
          blocked: true,
          blockReason: GITLEAKS_BLOCK_REASON,
          redactionsApplied: [],
        },
      ]);

      // Confirm console output contains no raw secrets and no code snippet
      expect(logSpy).toHaveBeenCalledTimes(1);
      const loggedOutput = String(logSpy.mock.calls[0][0]);
      expect(loggedOutput).not.toContain(rawSecret);
      expect(loggedOutput).not.toContain("SELECT * FROM orders");

      // Confirm deduplicated-findings.json is completely unmodified
      expect(readFileSync(dedupPath, "utf8")).toBe(initialPayload);
    });

    it("rejects path traversal outside repoRoot", async () => {
      const repoRoot = createTempRepo();
      await expect(
        buildRedactedContext(
          {
            scanner: "trivy",
            ruleId: "CVE-2026-0001",
            filePath: "../../etc/passwd",
            startLine: 1,
            endLine: 1,
            issueFingerprint: "fp-traversal",
          },
          repoRoot
        )
      ).rejects.toThrow(/outside repository root/i);
    });
  });
});
