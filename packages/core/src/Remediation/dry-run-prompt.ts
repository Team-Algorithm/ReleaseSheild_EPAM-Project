import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { IssueRecord } from "../types.js";
import { buildSystemPrompt, buildUserPrompt } from "./llm-client.js";
import {
  DEFAULT_DEDUP_JSON_PATH,
  RedactionBlockedError,
  redactIssueContext,
} from "./redactor.js";

function extractIssues(parsed: unknown): IssueRecord[] {
  if (Array.isArray(parsed)) {
    return parsed as IssueRecord[];
  }
  if (parsed && typeof parsed === "object") {
    const obj = parsed as { uniqueFindings?: unknown; issues?: unknown };
    if (Array.isArray(obj.issues)) {
      return obj.issues as IssueRecord[];
    }
    if (Array.isArray(obj.uniqueFindings)) {
      return obj.uniqueFindings as IssueRecord[];
    }
  }
  return [];
}

async function runSamplePromptDemo(): Promise<void> {
  const tempRepo = await mkdtemp(path.join(tmpdir(), "releaseshield-prompt-demo-"));
  try {
    await mkdir(path.join(tempRepo, "src"), { recursive: true });
    const sampleLines = [
      'import { Pool } from "pg";',
      'import crypto from "node:crypto";',
      ...Array.from({ length: 18 }, (_, i) => `// helper config line ${i + 3}`),
      'const dbUrl = "postgres://admin:S3cur3Pass@db.internal:5432/prod";',
      'const awsKey = "AKIAIOSFODNN7EXAMPLE";',
      'const alertEmail = "dev-alerts@company.com";',
      "",
      "export async function findOrder(pool: Pool, orderId: string) {",
      '  const query = "SELECT * FROM orders WHERE id = " + orderId;',
      "  return pool.query(query);",
      "}",
    ];
    await writeFile(
      path.join(tempRepo, "src", "orders.ts"),
      sampleLines.join("\n"),
      "utf8"
    );

    const ctx = await redactIssueContext(
      {
        id: "demo-sql-injection-1",
        scanner: "semgrep",
        ruleId: "ts.security.sql-injection",
        filePath: "src/orders.ts",
        startLine: 26,
        endLine: 26,
        message: "Potential SQL injection via string concatenation in query.",
      },
      tempRepo
    );

    console.log("Mode: Built-in sample demo (no deduplicated-findings.json provided)\n");
    console.log("================ SYSTEM PROMPT (SENT TO AI) ================");
    console.log(buildSystemPrompt());
    console.log("\n================= USER PROMPT (SENT TO AI) =================");
    console.log(buildUserPrompt(ctx));
  } finally {
    await rm(tempRepo, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const customJsonArg = process.argv[2];
  const dedupJsonPath = customJsonArg || DEFAULT_DEDUP_JSON_PATH;
  const resolvedJsonPath = path.resolve(dedupJsonPath);

  if (!existsSync(resolvedJsonPath)) {
    if (customJsonArg) {
      throw new Error(`Deduplicated findings file not found: "${resolvedJsonPath}"`);
    }
    await runSamplePromptDemo();
    return;
  }

  const repoRoot = process.argv[3] ? path.resolve(process.argv[3]) : process.cwd();
  const raw = await readFile(resolvedJsonPath, "utf8");
  const issues = extractIssues(JSON.parse(raw));

  if (issues.length === 0) {
    console.log(`No issues found in "${dedupJsonPath}". Falling back to sample demo.\n`);
    await runSamplePromptDemo();
    return;
  }

  console.log("================ SYSTEM PROMPT (SENT TO AI) ================");
  console.log(buildSystemPrompt());

  for (const issue of issues) {
    try {
      const ctx = await redactIssueContext(issue, repoRoot);
      console.log(
        `\n================= USER PROMPT (${ctx.issueId} | ${ctx.scanner}) =================`
      );
      console.log(buildUserPrompt(ctx));
      return;
    } catch (err) {
      if (err instanceof RedactionBlockedError) {
        console.log(`\n[SKIPPED GITLEAKS ISSUE] ${err.message}`);
        continue;
      }
      throw err;
    }
  }

  console.log("\nAll issues in file were Gitleaks findings (blocked from LLM calls).");
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`Prompt preview failed: ${msg}`);
  process.exitCode = 1;
});
