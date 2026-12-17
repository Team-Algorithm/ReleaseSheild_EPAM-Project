import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  buildHardenedDockerArgs,
  calculateVerificationStatus,
  createIsolatedVerificationWorkspace,
  defaultSandboxExec,
  determineRescanScope,
  isDockerAvailable,
  sanitizeSandboxOutput,
  verifyPatchInSandbox,
  type SandboxExecFn,
} from "../../packages/core/src/Remediation/sandbox-verifier.js";
import {
  applyVerifiedPatchToRepo,
  captureTargetFileHashes,
  getGitHeadSha,
} from "../../packages/core/src/Remediation/patch-applier.js";
import { LocalPrivateArtifactStore } from "../../packages/core/src/Storage/artifact-store.js";
import { RemediationRepository } from "../../packages/core/src/Database/remediation-repository.js";
import type {
  PatchProposal,
  RedactedPromptContext,
} from "../../packages/core/src/types.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function makeRepoFixture(withBuild = true): {
  repoRoot: string;
  ctx: RedactedPromptContext;
  proposal: PatchProposal;
} {
  const repoRoot = makeTempDir("rs-s3-repo-");
  mkdirSync(path.join(repoRoot, "src"), { recursive: true });
  writeFileSync(
    path.join(repoRoot, "package.json"),
    JSON.stringify(
      {
        name: "fixture-app",
        version: "1.0.0",
        scripts: {
          ...(withBuild ? { build: "echo build-ok" } : {}),
          test: "echo tests-ok",
        },
      },
      null,
      2
    ),
    "utf8"
  );
  // Excluded secret files that must NEVER enter sandbox workspace
  writeFileSync(path.join(repoRoot, ".env"), "SECRET_TOKEN=topsecret12345\n", "utf8");
  writeFileSync(path.join(repoRoot, "id_rsa"), "PRIVATE_KEY_MATERIAL\n", "utf8");

  writeFileSync(
    path.join(repoRoot, "src", "orders.ts"),
    [
      'const awsKey = "AKIAIOSFODNN7EXAMPLE";',
      "export function findOrder(db: any, id: string) {",
      '  return db.query("SELECT * FROM orders WHERE id = " + id);',
      "}",
      "",
    ].join("\n"),
    "utf8"
  );

  const ctx: RedactedPromptContext = {
    issueId: "issue-sqli-1",
    scanner: "semgrep",
    language: "typescript",
    filePath: "src/orders.ts",
    targetLine: 3,
    windowStartLine: 1,
    windowEndLine: 4,
    startLine: 3,
    endLine: 3,
    ruleId: "ts.sqli.concat",
    message: "SQL injection",
    redactedSnippet: [
      'const awsKey = "[REDACTED_AWS_KEY]";',
      "export function findOrder(db: any, id: string) {",
      '  return db.query("SELECT * FROM orders WHERE id = " + id);',
      "}",
    ].join("\n"),
    blocked: false,
    redactionsApplied: [{ type: "aws_key", count: 1 }],
  };

  const unifiedDiff = [
    "--- a/src/orders.ts",
    "+++ b/src/orders.ts",
    "@@ -1,4 +1,4 @@",
    ' const awsKey = "[REDACTED_AWS_KEY]";',
    " export function findOrder(db: any, id: string) {",
    '-  return db.query("SELECT * FROM orders WHERE id = " + id);',
    '+  return db.query("SELECT * FROM orders WHERE id = $1", [id]);',
    " }",
    "",
  ].join("\n");

  const proposal: PatchProposal = {
    issueId: "issue-sqli-1",
    rationale: "Parameterize SQL query",
    confidence: 0.95,
    filePath: "src/orders.ts",
    patches: [{ filePath: "src/orders.ts", unifiedDiff }],
    unifiedDiff,
    providerUsed: "mock:deterministic",
    modelUsed: "mock-deterministic-v1",
    isMock: true,
  };

  return { repoRoot, ctx, proposal };
}

function makeSarifDoc(
  results: Array<{ ruleId: string; uri: string; startLine: number }>
) {
  return JSON.stringify({
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "Semgrep",
            rules: results.map((r) => ({ id: r.ruleId })),
          },
        },
        results: results.map((r) => ({
          ruleId: r.ruleId,
          level: "error",
          message: { text: `Finding ${r.ruleId}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: r.uri },
                region: { startLine: r.startLine, endLine: r.startLine },
              },
            },
          ],
        })),
      },
    ],
  });
}

function createControlledSandboxExec(opts: {
  beforeFindings?: Array<{ ruleId: string; uri: string; startLine: number }>;
  afterFindings?: Array<{ ruleId: string; uri: string; startLine: number }>;
  buildExitCode?: number;
  testExitCode?: number;
  testStdout?: string;
  testStderr?: string;
  realGitApply?: boolean;
}): { execFn: SandboxExecFn; dockerCommands: string[][] } {
  let scanCount = 0;
  const dockerCommands: string[][] = [];

  const execFn: SandboxExecFn = async (input) => {
    const isDocker = input.command === "docker";
    const actualCmd = isDocker ? input.args[input.args.indexOf("releaseshield-sandbox:latest") + 1] : input.command;
    const actualArgs = isDocker
      ? input.args.slice(input.args.indexOf("releaseshield-sandbox:latest") + 2)
      : input.args;

    if (isDocker) {
      dockerCommands.push(input.args);
    }

    if (actualCmd === "git") {
      if (opts.realGitApply !== false) {
        return defaultSandboxExec({ ...input, command: "git", args: actualArgs });
      }
      return { exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 5 };
    }

    if (actualCmd === "semgrep") {
      scanCount++;
      const outIdx = actualArgs.indexOf("--output");
      const sarifFile = outIdx >= 0 ? actualArgs[outIdx + 1] : ".releaseshield-rescan-semgrep.sarif";
      const rows =
        scanCount === 1
          ? opts.beforeFindings ?? [{ ruleId: "ts.sqli.concat", uri: "src/orders.ts", startLine: 3 }]
          : opts.afterFindings ?? [];
      writeFileSync(path.join(input.cwd, sarifFile), makeSarifDoc(rows), "utf8");
      return {
        exitCode: rows.length > 0 ? 1 : 0,
        stdout: "",
        stderr: "",
        timedOut: false,
        durationMs: 10,
      };
    }

    if (actualArgs.includes("build")) {
      return {
        exitCode: opts.buildExitCode ?? 0,
        stdout: "tsc ok",
        stderr: opts.buildExitCode ? "build error" : "",
        timedOut: false,
        durationMs: 8,
      };
    }

    if (actualArgs.includes("test")) {
      return {
        exitCode: opts.testExitCode ?? 0,
        stdout: opts.testStdout ?? "tests passed",
        stderr: opts.testStderr ?? "",
        timedOut: false,
        durationMs: 12,
      };
    }

    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 1 };
  };

  return { execFn, dockerCommands };
}

describe("Sprint 3 Sandbox, Verification, Storage, DB & Real-Apply Integration Tests", () => {
  it("excludes .env and id_rsa from isolated workspace and keeps original repo unmodified", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();
    const originalBefore = readFileSync(path.join(repoRoot, "src", "orders.ts"), "utf8");

    const { workspaceDir, copiedSecretsDetected } =
      await createIsolatedVerificationWorkspace(repoRoot);
    tempDirs.push(workspaceDir);

    expect(copiedSecretsDetected).toContain(".env");
    expect(copiedSecretsDetected).toContain("id_rsa");
    expect(existsSync(path.join(workspaceDir, ".env"))).toBe(false);
    expect(existsSync(path.join(workspaceDir, "id_rsa"))).toBe(false);

    const { execFn } = createControlledSandboxExec({});
    const result = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "local-temp",
      execFn,
    });

    // Local temporary mode MUST NEVER return verified_safe
    expect(result.status).toBe("verified_local");
    expect(result.verifiedSafe).toBe(false);
    expect(result.patchGate.status).toBe("passed");
    expect(result.rescanGate.status).toBe("passed");
    expect(result.buildGate.status).toBe("passed");
    expect(result.testGate.status).toBe("passed");

    // Original repository on disk was never modified
    expect(readFileSync(path.join(repoRoot, "src", "orders.ts"), "utf8")).toBe(
      originalBefore
    );
  });

  it("enforces hardened Docker flags and returns verified_safe only under trusted Docker mode", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();
    const { execFn, dockerCommands } = createControlledSandboxExec({});

    const args = buildHardenedDockerArgs(repoRoot, "releaseshield-sandbox:latest", "git", ["status"]);
    expect(args).toContain("--network=none");
    expect(args).toContain("--read-only");
    expect(args).toContain("--cap-drop=ALL");
    expect(args).toContain("--security-opt=no-new-privileges:true");
    expect(args).toContain("10001:10001");
    expect(args).toContain("--pids-limit=256");

    const result = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "docker",
      dockerAvailableFn: async () => true,
      execFn,
    });

    expect(result.status).toBe("verified_safe");
    expect(result.verifiedSafe).toBe(true);
    expect(result.sandboxMode).toBe("docker");
    expect(dockerCommands.length).toBeGreaterThanOrEqual(4);
  });

  it("fails closed when Docker is unavailable and allowLocalFallback is false", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();
    await expect(
      verifyPatchInSandbox(proposal, ctx, repoRoot, {
        mode: "auto",
        allowLocalFallback: false,
        dockerAvailableFn: async () => false,
      })
    ).rejects.toMatchObject({ code: "DOCKER_UNAVAILABLE" });
  });

  it("separates build failure from test gate and detects reintroduced or remaining findings", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();

    // 1. Original finding remains after patch
    const { execFn: remainExec } = createControlledSandboxExec({
      beforeFindings: [{ ruleId: "ts.sqli.concat", uri: "src/orders.ts", startLine: 3 }],
      afterFindings: [{ ruleId: "ts.sqli.concat", uri: "src/orders.ts", startLine: 3 }],
    });
    const remainRes = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "local-temp",
      execFn: remainExec,
    });
    expect(remainRes.status).toBe("verification_failed");
    expect(remainRes.rescanGate.status).toBe("failed");

    // 2. Unrelated pre-existing finding ignored, but new finding causes failure
    const { execFn: newFindingExec } = createControlledSandboxExec({
      beforeFindings: [
        { ruleId: "ts.sqli.concat", uri: "src/orders.ts", startLine: 3 },
        { ruleId: "ts.info.unrelated", uri: "src/orders.ts", startLine: 1 },
      ],
      afterFindings: [
        { ruleId: "ts.info.unrelated", uri: "src/orders.ts", startLine: 1 },
        { ruleId: "ts.xss.new", uri: "src/orders.ts", startLine: 3 },
      ],
    });
    const newFindingRes = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "local-temp",
      execFn: newFindingExec,
    });
    expect(newFindingRes.status).toBe("verification_failed");
    expect(newFindingRes.scannerSummaries[0].preExistingFindingsCount).toBe(1);
    expect(newFindingRes.scannerSummaries[0].newFindingsCount).toBe(1);

    // 3. Build fails independently while rescan & tests pass
    const { execFn: buildFailExec } = createControlledSandboxExec({
      buildExitCode: 2,
      testExitCode: 0,
    });
    const buildFailRes = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "local-temp",
      execFn: buildFailExec,
    });
    expect(buildFailRes.rescanGate.status).toBe("passed");
    expect(buildFailRes.buildGate.status).toBe("failed");
    expect(buildFailRes.testGate.status).toBe("passed");
    expect(buildFailRes.status).toBe("verification_failed");
    expect(buildFailRes.buildPassed).toBe(false);
    expect(buildFailRes.testsPassed).toBe(true);
  });

  it("never counts a skipped mandatory test gate as passed or verified_safe", () => {
    const decision = calculateVerificationStatus({
      sandboxMode: "docker",
      trustedIsolation: true,
      patchGate: { gate: "patch_apply", status: "passed", exitCode: 0, durationMs: 1, sanitizedLogs: [] },
      rescanGate: { gate: "security_rescan", status: "passed", exitCode: 0, durationMs: 1, sanitizedLogs: [] },
      buildGate: { gate: "build", status: "passed", exitCode: 0, durationMs: 1, sanitizedLogs: [] },
      testGate: { gate: "test", status: "skipped", exitCode: null, durationMs: 0, sanitizedLogs: [] },
      buildApplicable: true,
      originalFindingResolved: true,
      newFindingsCount: 0,
    });

    expect(decision.status).toBe("inconclusive");
    expect(decision.verifiedSafe).toBe(false);
  });

  it("scrubs secrets from both stdout and stderr when malicious tests print restored secrets", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();
    const leakedAws = "AKIAIOSFODNN7EXAMPLE";
    const leakedCustom = "x7Qp9Lm2Zr4Kt8Vb1Wn6Yc3Jd5Fg0HsA";

    const { execFn } = createControlledSandboxExec({
      testStdout: `STDOUT_LEAK: const k = "${leakedAws}";`,
      testStderr: `STDERR_LEAK: const p = "${leakedCustom}";`,
    });

    const res = await verifyPatchInSandbox(proposal, ctx, repoRoot, {
      mode: "local-temp",
      extraSecretsToScrub: [leakedAws, leakedCustom],
      execFn,
    });

    const joined = res.logs.join("\n");
    expect(joined).not.toContain(leakedAws);
    expect(joined).not.toContain(leakedCustom);
    expect(joined).toContain("[REDACTED_");

    const sanitized = sanitizeSandboxOutput(`a ${leakedAws}`, `b ${leakedCustom}`);
    expect(sanitized.join("\n")).not.toContain(leakedAws);
    expect(sanitized.join("\n")).not.toContain(leakedCustom);
  });

  it("rejects stale Trivy vulnerability database metadata", async () => {
    const { repoRoot, ctx, proposal } = makeRepoFixture();
    const cacheDir = makeTempDir("rs-trivy-stale-");
    mkdirSync(path.join(cacheDir, "db"), { recursive: true });
    writeFileSync(
      path.join(cacheDir, "db", "metadata.json"),
      JSON.stringify({ UpdatedAt: "2020-01-01T00:00:00Z" }),
      "utf8"
    );

    const res = await verifyPatchInSandbox(
      proposal,
      { ...ctx, scanner: "trivy", ruleId: "CVE-2024-0001" },
      repoRoot,
      {
        mode: "local-temp",
        trivyCacheDir: cacheDir,
        maxDbAgeHours: 24,
        execFn: createControlledSandboxExec({}).execFn,
      }
    );

    expect(res.rescanGate.status).toBe("error");
    expect(res.rescanGate.failureReason).toMatch(/stale/i);
    expect(res.status).toBe("inconclusive");
  });

  it("escalates rescan scope to full for manifests, lockfiles, and shared utilities", () => {
    expect(determineRescanScope(["src/orders.ts"])).toBe("targeted");
    expect(determineRescanScope(["package.json"])).toBe("full");
    expect(determineRescanScope(["package-lock.json"])).toBe("full");
    expect(determineRescanScope(["src/middleware/auth.ts"])).toBe("full");
    expect(determineRescanScope(["src/a.ts", "src/b.ts"])).toBe("full");
  });

  it("persists sanitized artifacts and handles DB unavailability without losing verification", async () => {
    const artifactRoot = makeTempDir("rs-artifacts-");
    const store = new LocalPrivateArtifactStore(artifactRoot);
    const ref = await store.putSanitizedJson("patch_proposal", {
      secret: "AKIAIOSFODNN7EXAMPLE",
      diff: "--- a/a.ts",
    });

    expect(ref.artifactId).toMatch(/^patch_proposal_/);
    const stored = (await store.getArtifactPayload(ref.artifactId)) as {
      secret: string;
    };
    expect(stored.secret).toBe("[REDACTED_AWS_KEY]");

    const dummyRepo = new RemediationRepository(() => ({
      client: {} as SupabaseClient,
      isDummy: true,
    }));
    const persistRes = await dummyRepo.persistRemediationOutcome({
      issueId: "issue-1",
      idempotencyKey: "key-1",
      correlationId: "corr-1",
      proposal: {
        issueId: "issue-1",
        unifiedDiff: "--- a/a.ts",
        rationale: "fix",
        confidence: 0.9,
        providerUsed: "mock:deterministic",
      },
    });
    expect(persistRes.persisted).toBe(false);
    expect(persistRes.warning).toMatch(/not configured/i);
  });

  it("requires human approval, validates clean worktree & baseline SHA, and applies without committing", async () => {
    const gitRepo = makeTempDir("rs-git-apply-");
    mkdirSync(path.join(gitRepo, "src"), { recursive: true });
    writeFileSync(
      path.join(gitRepo, "src", "app.ts"),
      'const q = "SELECT * FROM t WHERE id = " + id;\n',
      "utf8"
    );

    execFileSync("git", ["init"], { cwd: gitRepo, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], {
      cwd: gitRepo,
      stdio: "ignore",
    });
    execFileSync("git", ["config", "user.name", "Test User"], {
      cwd: gitRepo,
      stdio: "ignore",
    });
    execFileSync("git", ["add", "."], { cwd: gitRepo, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "baseline"], {
      cwd: gitRepo,
      stdio: "ignore",
    });

    const baselineSha = await getGitHeadSha(gitRepo);
    const hashes = await captureTargetFileHashes(gitRepo, ["src/app.ts"]);
    const proposal: PatchProposal = {
      issueId: "issue-git-1",
      filePath: "src/app.ts",
      unifiedDiff: [
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "@@ -1,1 +1,1 @@",
        '-const q = "SELECT * FROM t WHERE id = " + id;',
        '+const q = "SELECT * FROM t WHERE id = $1";',
        "",
      ].join("\n"),
      rationale: "Parameterize",
      confidence: 0.9,
      providerUsed: "mock:deterministic",
    };

    // 1. Refuses without human approval
    await expect(
      applyVerifiedPatchToRepo({
        proposal,
        repoRoot: gitRepo,
        approvedByHuman: false,
        expectedBaselineSha: baselineSha,
        expectedTargetHashes: hashes,
      })
    ).rejects.toMatchObject({ code: "APPROVAL_REQUIRED" });

    // 2. Refuses dirty worktree
    writeFileSync(path.join(gitRepo, "dirty.txt"), "uncommitted\n", "utf8");
    await expect(
      applyVerifiedPatchToRepo({
        proposal,
        repoRoot: gitRepo,
        approvedByHuman: true,
        expectedBaselineSha: baselineSha,
        expectedTargetHashes: hashes,
      })
    ).rejects.toMatchObject({ code: "DIRTY_WORKTREE" });
    rmSync(path.join(gitRepo, "dirty.txt"));

    // 3. Applies cleanly on clean worktree and does NOT commit
    const applyRes = await applyVerifiedPatchToRepo({
      proposal,
      repoRoot: gitRepo,
      approvedByHuman: true,
      expectedBaselineSha: baselineSha,
      expectedTargetHashes: hashes,
    });
    expect(applyRes.applied).toBe(true);
    expect(await getGitHeadSha(gitRepo)).toBe(baselineSha);
    expect(readFileSync(path.join(gitRepo, "src", "app.ts"), "utf8")).toContain(
      "SELECT * FROM t WHERE id = $1"
    );
  });
});

// Explicitly gated real Docker integration test: SKIPPED (never marked passed) when Docker is absent
const hasDocker = await isDockerAvailable();
describe.skipIf(!hasDocker)("Real Docker Sandbox Integration (requires Docker daemon)", () => {
  it("runs hardened container with --network=none and non-root UID 10001", async () => {
    const res = await defaultSandboxExec({
      command: "docker",
      args: buildHardenedDockerArgs(
        process.cwd(),
        "releaseshield-sandbox:latest",
        "id",
        ["-u"]
      ),
      cwd: process.cwd(),
      timeoutMs: 30_000,
    });
    expect(res.exitCode).toBe(0);
    expect(res.stdout.trim()).toBe("10001");
  });
});
