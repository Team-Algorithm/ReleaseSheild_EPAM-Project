import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { EventEmitter } from "node:events";
import * as fsSync from "node:fs";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import {
  getToolRunner,
  TrivyRunner,
  SemgrepRunner,
  GitleaksRunner,
} from "../../packages/core/src/Scanner/tools.js";

describe("Tool Runners Integration Layer", () => {
  const tmpDir = path.join(process.cwd(), ".tmp-test-tools");

  beforeEach(async () => {
    await fs.mkdir(tmpDir, { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("retrieves runner instances for all supported tools", () => {
    const trivy = getToolRunner("trivy");
    const semgrep = getToolRunner("semgrep");
    const gitleaks = getToolRunner("gitleaks");

    expect(trivy).toBeInstanceOf(TrivyRunner);
    expect(semgrep).toBeInstanceOf(SemgrepRunner);
    expect(gitleaks).toBeInstanceOf(GitleaksRunner);

    expect(trivy.name).toBe("trivy");
    expect(semgrep.name).toBe("semgrep");
    expect(gitleaks.name).toBe("gitleaks");
  });

  it("builds proper CLI arguments for Trivy", () => {
    const runner = new TrivyRunner();
    const args = runner.buildArgs("./my-repo", "./out.sarif");
    expect(args).toEqual([
      "fs",
      "--scanners",
      "vuln",
      "--format",
      "sarif",
      "--output",
      "./out.sarif",
      "./my-repo",
    ]);
  });

  it("builds proper CLI arguments for Semgrep", () => {
    const runner = new SemgrepRunner();
    const args = runner.buildArgs("./my-repo", "./out.sarif");
    expect(args).toEqual([
      "scan",
      "--config",
      "p/default",
      "--sarif",
      "--output",
      "./out.sarif",
      "--metrics=off",
      "--disable-version-check",
      "./my-repo",
    ]);
  });

  it("builds proper CLI arguments for Gitleaks", () => {
    const runner = new GitleaksRunner();
    const args = runner.buildArgs("./my-repo", "./out.sarif");
    expect(args).toEqual([
      "detect",
      "--source",
      "./my-repo",
      "--report-format",
      "sarif",
      "--report-path",
      "./out.sarif",
    ]);
  });

  it("purges stale SARIF output files prior to executing", async () => {
    const staleFile = path.join(tmpDir, "stale.sarif");
    await fs.writeFile(staleFile, "stale content", "utf-8");

    const runner = new TrivyRunner();
    // Executing against a non-existent executable or target to trigger early failure
    const result = await runner.run({
      targetPath: "./non-existent",
      outputPath: staleFile,
    });

    // Stale file must have been deleted
    const fileExists = await fs
      .access(staleFile)
      .then(() => true)
      .catch(() => false);
    expect(fileExists).toBe(false);
    expect(result.status).toBe("failed");
  });

  it("fails explicitly when tool produces missing or malformed SARIF (never clean scan)", async () => {
    const runner = new GitleaksRunner();
    const targetOutput = path.join(tmpDir, "gitleaks-missing.sarif");

    const result = await runner.run({
      targetPath: "./some-target",
      outputPath: targetOutput,
    });

    expect(result.status).toBe("failed");
    expect(result.error).toBeDefined();
    expect(result.error).not.toBe("");
  });

  it("isolates DOCKER_CONFIG and falls back to --skip-db-update on Trivy DB download errors", async () => {
    const runner = new TrivyRunner();
    const outPath = path.join(tmpDir, "trivy-fallback.sarif");
    const validSarif = JSON.stringify({
      version: "2.1.0",
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      runs: [
        {
          tool: { driver: { name: "Trivy", rules: [] } },
          results: [],
        },
      ],
    });

    const recordedCalls: { args: string[]; dockerConfig?: string }[] = [];
    const origDockerConfig = process.env.DOCKER_CONFIG;
    delete process.env.DOCKER_CONFIG;

    try {
      runner.spawnFn = vi.fn((_cmd: string, args: readonly string[], opts: { env?: NodeJS.ProcessEnv }) => {
        recordedCalls.push({
          args: [...args],
          dockerConfig: opts.env?.DOCKER_CONFIG,
        });

        const proc = new EventEmitter() as EventEmitter & {
          stdout: EventEmitter;
          stderr: EventEmitter;
          kill: () => void;
        };
        proc.stdout = new EventEmitter();
        proc.stderr = new EventEmitter();
        proc.kill = () => {};

        queueMicrotask(() => {
          if (recordedCalls.length === 1) {
            proc.stderr.emit(
              "data",
              Buffer.from("FATAL run error: failed to download vulnerability DB")
            );
            proc.emit("close", 1);
          } else {
            fsSync.writeFileSync(outPath, validSarif, "utf-8");
            proc.emit("close", 0);
          }
        });

        return proc as unknown as ReturnType<typeof runner.spawnFn>;
      }) as unknown as typeof runner.spawnFn;

      const result = await runner.run({
        targetPath: tmpDir,
        outputPath: outPath,
      });

      expect(result.status).toBe("done");
      expect(recordedCalls).toHaveLength(2);
      expect(recordedCalls[0].args).not.toContain("--skip-db-update");
      expect(recordedCalls[1].args).toContain("--skip-db-update");
      expect(recordedCalls[0].dockerConfig).toBeTruthy();
      expect(fsSync.existsSync(recordedCalls[0].dockerConfig!)).toBe(false);
    } finally {
      if (origDockerConfig !== undefined) {
        process.env.DOCKER_CONFIG = origDockerConfig;
      }
    }
  });
});
