import { spawn } from "node:child_process";
import { existsSync, lstatSync, realpathSync } from "node:fs";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  SandboxError,
  type GateStatus,
  type PatchProposal,
  type RedactedPromptContext,
  type SandboxExecutionMode,
  type SarifLog,
  type ScannerVerificationSummary,
  type ToolName,
  type VerificationGateResult,
  type VerificationResult,
  type VerificationStatus,
} from "../types.js";
import { readSarifFile } from "../sarif/parser.js";
import {
  assertSafeDiffRelativePath,
  reanchorDiffContextForSandbox,
} from "./patch-generator.js";
import {
  HIGH_ENTROPY_THRESHOLD,
  ISSUE_ENTROPY_MIN_LENGTH,
  calculateEntropy,
  redactText,
} from "./redactor.js";

export const DEFAULT_SANDBOX_IMAGE = "releaseshield-sandbox:latest";
export const DEFAULT_SANDBOX_TIMEOUT_MS = 120_000;
export const DEFAULT_TRIVY_DB_MAX_AGE_HOURS = 168; // 7 days
export const MAX_WORKSPACE_FILES = 25_000;
export const MAX_WORKSPACE_FILE_BYTES = 10 * 1024 * 1024;
export const MAX_WORKSPACE_TOTAL_BYTES = 300 * 1024 * 1024;
export const MAX_GATE_LOG_LINES = 200;

const EXCLUDED_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
]);
const EXCLUDED_SECRET_FILES = /^\.env(?!\.example$).*/i;
const EXCLUDED_SECRET_EXTS = new Set([".pem", ".key", ".p12", ".pfx"]);
const EXCLUDED_EXACT_NAMES = new Set([
  ".npmrc",
  ".netrc",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
]);

const FULL_RESCAN_FILENAMES = new Set([
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "pyproject.toml",
  "poetry.lock",
  "go.mod",
  "go.sum",
  "cargo.toml",
  "cargo.lock",
]);

export interface SandboxCommandInput {
  command: string;
  args: string[];
  cwd: string;
  timeoutMs: number;
  env?: NodeJS.ProcessEnv;
}

export interface SandboxCommandOutput {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export type SandboxExecFn = (input: SandboxCommandInput) => Promise<SandboxCommandOutput>;

export interface SandboxVerifyOptions {
  mode?: "auto" | SandboxExecutionMode;
  allowLocalFallback?: boolean;
  trustedCiIsolated?: boolean;
  dockerImage?: string;
  testCommand?: string[];
  buildCommand?: string[];
  timeoutMs?: number;
  maxDbAgeHours?: number;
  semgrepRulesPath?: string;
  trivyCacheDir?: string;
  extraSecretsToScrub?: string[];
  execFn?: SandboxExecFn;
  dockerAvailableFn?: () => Promise<boolean>;
  onGateUpdate?: (gate: VerificationGateResult) => void;
}

function getSafeSandboxEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of [
    "PATH",
    "Path",
    "SystemRoot",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "HOME",
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
  ]) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  env.GIT_TERMINAL_PROMPT = "0";
  env.SEMGREP_SEND_METRICS = "off";
  env.SEMGREP_ENABLE_VERSION_CHECK = "0";
  return env;
}

function killProcessTree(pid: number | undefined): void {
  if (!pid) return;
  if (process.platform === "win32") {
    try {
      spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
        shell: false,
        stdio: "ignore",
      });
    } catch {
      // Ignore best-effort cleanup failure
    }
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already exited
      }
    }
  }
}

export const defaultSandboxExec: SandboxExecFn = (
  input: SandboxCommandInput
): Promise<SandboxCommandOutput> => {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const proc = spawn(input.command, input.args, {
      cwd: input.cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      env: input.env ?? getSafeSandboxEnv(),
      detached: process.platform !== "win32",
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(proc.pid);
    }, input.timeoutMs);

    proc.stdout?.on("data", (chunk) => {
      if (stdout.length < 65_536) stdout += chunk.toString();
    });
    proc.stderr?.on("data", (chunk) => {
      if (stderr.length < 65_536) stderr += chunk.toString();
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    proc.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code,
        stdout,
        stderr,
        timedOut,
        durationMs: Date.now() - start,
      });
    });
  });
};

export async function isDockerAvailable(
  execFn: SandboxExecFn = defaultSandboxExec
): Promise<boolean> {
  try {
    const res = await execFn({
      command: "docker",
      args: ["info", "--format", "{{.ServerVersion}}"],
      cwd: process.cwd(),
      timeoutMs: 5_000,
    });
    return !res.timedOut && res.exitCode === 0;
  } catch {
    return false;
  }
}

/**
 * Sanitizes both stdout and stderr so no secrets or PII leak into logs, DB, or artifacts.
 */
export function sanitizeSandboxOutput(
  stdout: string,
  stderr: string,
  extraSecrets: string[] = []
): string[] {
  const combined = [stdout, stderr]
    .filter((s) => typeof s === "string" && s.trim().length > 0)
    .join("\n");

  if (!combined) return [];

  let scrubbed = redactText(combined, {
    minEntropyLength: ISSUE_ENTROPY_MIN_LENGTH,
    entropyThreshold: HIGH_ENTROPY_THRESHOLD,
    highEntropyPlaceholder: "[REDACTED_HIGH_ENTROPY_SECRET]",
  }).redactedText;

  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6 && scrubbed.includes(secret)) {
      scrubbed = scrubbed.split(secret).join("[REDACTED_SECRET]");
    }
  }

  // Also scrub unquoted high-entropy tokens printed directly to stdout/stderr
  // (hex SHAs/hashes have max entropy <= 4.0, so > 4.5 avoids SHA false positives)
  scrubbed = scrubbed.replace(
    /(?<![A-Za-z0-9_./:-])[A-Za-z0-9_+/=-]{20,}(?![A-Za-z0-9_./:-])/g,
    (token) => {
      if (token.startsWith("REDACTED_")) return token;
      if (calculateEntropy(token) > HIGH_ENTROPY_THRESHOLD) {
        return "[REDACTED_HIGH_ENTROPY_SECRET]";
      }
      return token;
    }
  );

  return scrubbed
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .slice(0, MAX_GATE_LOG_LINES);
}

/**
 * Builds hardened Docker run arguments enforcing non-root, --network=none,
 * --cap-drop=ALL, --read-only, restricted tmpfs, and resource limits.
 */
export function buildHardenedDockerArgs(
  workspaceDir: string,
  dockerImage: string,
  innerCommand: string,
  innerArgs: string[]
): string[] {
  return [
    "run",
    "--rm",
    "--init",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--pids-limit=256",
    "--memory=1g",
    "--cpus=1",
    "--user",
    "10001:10001",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=256m",
    "-v",
    `${path.resolve(workspaceDir)}:/workspace:rw`,
    "-w",
    "/workspace",
    dockerImage,
    innerCommand,
    ...innerArgs,
  ];
}

function isExcludedCredentialFile(name: string): boolean {
  if (EXCLUDED_SECRET_FILES.test(name)) return true;
  if (EXCLUDED_EXACT_NAMES.has(name.toLowerCase())) return true;
  const ext = path.extname(name).toLowerCase();
  if (EXCLUDED_SECRET_EXTS.has(ext)) return true;
  return false;
}

/**
 * Creates a clean isolated temporary copy of repoRoot without .git credentials,
 * .env files, private keys, or external symlinks, enforcing strict size/file limits.
 */
export async function createIsolatedVerificationWorkspace(
  repoRoot: string
): Promise<{ workspaceDir: string; copiedSecretsDetected: string[] }> {
  const canonicalRoot = realpathSync(path.resolve(repoRoot));
  const workspaceDir = await mkdtemp(
    path.join(tmpdir(), "releaseshield-sandbox-ws-")
  );

  let fileCount = 0;
  let totalBytes = 0;
  const excludedFound: string[] = [];

  async function copyTree(srcDir: string, dstDir: string): Promise<void> {
    const entries = await readdir(srcDir, { withFileTypes: true });
    await mkdir(dstDir, { recursive: true });

    for (const entry of entries) {
      if (EXCLUDED_DIR_NAMES.has(entry.name)) {
        continue;
      }

      const srcPath = path.join(srcDir, entry.name);
      const dstPath = path.join(dstDir, entry.name);
      const lstat = lstatSync(srcPath);

      if (lstat.isSymbolicLink()) {
        const realTarget = realpathSync(srcPath);
        const rel = path.relative(canonicalRoot, realTarget);
        if (rel.startsWith("..") || path.isAbsolute(rel)) {
          throw new SandboxError(
            `External symlink rejected during workspace isolation: "${srcPath}"`,
            "SANDBOX_STARTUP_FAILED"
          );
        }
        // Skip internal symlinks safely rather than copying links
        continue;
      }

      if (lstat.isDirectory()) {
        await copyTree(srcPath, dstPath);
        continue;
      }

      if (isExcludedCredentialFile(entry.name)) {
        excludedFound.push(entry.name);
        continue;
      }

      fileCount++;
      if (fileCount > MAX_WORKSPACE_FILES) {
        throw new SandboxError(
          `Workspace exceeds maximum file count limit (${MAX_WORKSPACE_FILES}).`,
          "SANDBOX_STARTUP_FAILED"
        );
      }

      const fileStat = await stat(srcPath);
      if (fileStat.size > MAX_WORKSPACE_FILE_BYTES) {
        throw new SandboxError(
          `File "${entry.name}" exceeds maximum allowed file size (${MAX_WORKSPACE_FILE_BYTES} bytes).`,
          "SANDBOX_STARTUP_FAILED"
        );
      }

      totalBytes += fileStat.size;
      if (totalBytes > MAX_WORKSPACE_TOTAL_BYTES) {
        throw new SandboxError(
          `Workspace exceeds total size limit (${MAX_WORKSPACE_TOTAL_BYTES} bytes).`,
          "SANDBOX_STARTUP_FAILED"
        );
      }

      await copyFile(srcPath, dstPath);
    }
  }

  try {
    await copyTree(canonicalRoot, workspaceDir);
    return { workspaceDir, copiedSecretsDetected: excludedFound };
  } catch (err) {
    await rm(workspaceDir, { recursive: true, force: true });
    throw err;
  }
}

export function determineRescanScope(changedFiles: string[]): "targeted" | "full" {
  if (changedFiles.length !== 1) {
    return "full";
  }

  const normalized = changedFiles[0].replace(/\\/g, "/").toLowerCase();
  const base = path.posix.basename(normalized);

  if (FULL_RESCAN_FILENAMES.has(base) || base.startsWith("dockerfile")) {
    return "full";
  }
  if (
    base.startsWith(".semgrep") ||
    base.startsWith(".gitleaks") ||
    base.startsWith("trivy")
  ) {
    return "full";
  }
  if (
    /(?:^|\/)(?:middleware|utils|helpers|shared|auth|security|config)\//.test(
      normalized
    )
  ) {
    return "full";
  }

  return "targeted";
}

interface DetectedProjectCommands {
  buildCommand: string[] | null;
  testCommand: string[] | null;
  buildApplicable: boolean;
  testApplicable: boolean;
  missingDependenciesReason?: string;
}

async function detectProjectCommands(
  workspaceDir: string,
  options: SandboxVerifyOptions
): Promise<DetectedProjectCommands> {
  let buildCommand: string[] | null = options.buildCommand ?? null;
  let testCommand: string[] | null = options.testCommand ?? null;
  let buildApplicable = Boolean(buildCommand);
  let testApplicable = Boolean(testCommand);
  let missingDependenciesReason: string | undefined;

  const pkgJsonPath = path.join(workspaceDir, "package.json");
  if (existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(await readFile(pkgJsonPath, "utf8")) as {
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const hasDeps =
        Boolean(pkg.dependencies && Object.keys(pkg.dependencies).length > 0) ||
        Boolean(pkg.devDependencies && Object.keys(pkg.devDependencies).length > 0);
      if (hasDeps && !existsSync(path.join(workspaceDir, "node_modules"))) {
        missingDependenciesReason =
          "node_modules missing in offline sandbox workspace (cannot install with --network=none).";
      }

      const runner = existsSync(path.join(workspaceDir, "pnpm-lock.yaml"))
        ? "pnpm"
        : existsSync(path.join(workspaceDir, "yarn.lock"))
          ? "yarn"
          : "npm";

      if (!buildCommand && pkg.scripts?.build) {
        buildApplicable = true;
        buildCommand = [runner, "run", "build"];
      } else if (!buildCommand && pkg.scripts?.typecheck) {
        buildApplicable = true;
        buildCommand = [runner, "run", "typecheck"];
      }

      const testScript = pkg.scripts?.test ?? "";
      const isDefaultPlaceholder =
        testScript.includes("no test specified") && testScript.includes("exit 1");
      if (!testCommand && testScript && !isDefaultPlaceholder) {
        testApplicable = true;
        testCommand = [runner, "test"];
      } else if (!testCommand && existsSync(path.join(workspaceDir, "Gruntfile.js"))) {
        testApplicable = true;
        testCommand = ["npx", "--no-install", "grunt", "test"];
      }
    } catch {
      // Ignore invalid JSON; gates handle missing scripts cleanly
    }
  } else if (
    !testCommand &&
    (existsSync(path.join(workspaceDir, "pytest.ini")) ||
      existsSync(path.join(workspaceDir, "pyproject.toml")))
  ) {
    testApplicable = true;
    testCommand = ["pytest"];
  }

  return {
    buildCommand,
    testCommand,
    buildApplicable,
    testApplicable,
    missingDependenciesReason,
  };
}

/**
 * Centrally computes final verification status from the 4 independent gates.
 * - verified_safe requires trusted Docker/CI isolation AND all mandatory gates passed.
 * - local-temp execution can at most yield verified_local, NEVER verified_safe.
 */
export function calculateVerificationStatus(params: {
  sandboxMode: SandboxExecutionMode;
  trustedIsolation: boolean;
  patchGate: VerificationGateResult;
  rescanGate: VerificationGateResult;
  buildGate: VerificationGateResult;
  testGate: VerificationGateResult;
  buildApplicable: boolean;
  originalFindingResolved: boolean;
  newFindingsCount: number;
}): {
  status: VerificationStatus;
  verifiedSafe: boolean;
  failureReason?: string;
} {
  const {
    sandboxMode,
    trustedIsolation,
    patchGate,
    rescanGate,
    buildGate,
    testGate,
    buildApplicable,
    originalFindingResolved,
    newFindingsCount,
  } = params;

  if (patchGate.status !== "passed") {
    return {
      status:
        patchGate.status === "error" || patchGate.status === "timeout"
          ? "inconclusive"
          : "verification_failed",
      verifiedSafe: false,
      failureReason: patchGate.failureReason ?? "Patch application failed.",
    };
  }

  if (
    rescanGate.status === "skipped" ||
    rescanGate.status === "error" ||
    rescanGate.status === "timeout"
  ) {
    return {
      status: "inconclusive",
      verifiedSafe: false,
      failureReason:
        rescanGate.failureReason ?? `Security rescan ended with ${rescanGate.status}.`,
    };
  }

  if (rescanGate.status === "failed" || !originalFindingResolved || newFindingsCount > 0) {
    return {
      status: "verification_failed",
      verifiedSafe: false,
      failureReason:
        rescanGate.failureReason ??
        (!originalFindingResolved
          ? "Original security finding still present after patch."
          : `Patch introduced ${newFindingsCount} new security finding(s).`),
    };
  }

  if (buildApplicable) {
    if (buildGate.status === "failed") {
      return {
        status: "verification_failed",
        verifiedSafe: false,
        failureReason: buildGate.failureReason ?? "Project build gate failed.",
      };
    }
    if (buildGate.status !== "passed") {
      return {
        status: "inconclusive",
        verifiedSafe: false,
        failureReason:
          buildGate.failureReason ?? `Build gate ended with ${buildGate.status}.`,
      };
    }
  }

  if (testGate.status === "failed") {
    return {
      status: "verification_failed",
      verifiedSafe: false,
      failureReason: testGate.failureReason ?? "Project test suite failed.",
    };
  }

  if (testGate.status !== "passed") {
    return {
      status: "inconclusive",
      verifiedSafe: false,
      failureReason:
        testGate.failureReason ?? `Mandatory test gate ended with ${testGate.status}.`,
    };
  }

  if (sandboxMode === "docker" && trustedIsolation) {
    return { status: "verified_safe", verifiedSafe: true };
  }

  return {
    status: "verified_local",
    verifiedSafe: false,
  };
}

interface SandboxSarifFinding {
  ruleId: string;
  filePath: string;
  startLine: number | null;
}

const SEMGREP_LANG_SUBDIRS = new Map<string, string>([
  ["ts", "typescript"],
  ["tsx", "typescript"],
  ["typescript", "typescript"],
  ["js", "javascript"],
  ["jsx", "javascript"],
  ["javascript", "javascript"],
  ["py", "python"],
  ["python", "python"],
  ["html", "html"],
  ["htm", "html"],
  ["yml", "yaml"],
  ["yaml", "yaml"],
  ["go", "go"],
  ["java", "java"],
  ["rb", "ruby"],
  ["ruby", "ruby"],
  ["php", "php"],
  ["c", "c"],
  ["cs", "csharp"],
  ["csharp", "csharp"],
  ["dockerfile", "dockerfile"],
  ["tf", "terraform"],
  ["terraform", "terraform"],
  ["generic", "generic"],
]);

/**
 * Resolves a language-scoped subfolder under `/opt/releaseshield/semgrep-rules`
 * so targeted Docker rescans finish in seconds instead of timing out over all rules.
 */
export function resolveTargetedSemgrepConfigPath(
  baseRulesDir: string,
  ruleId?: string,
  targetFiles: string[] = []
): string {
  const rulePrefix = (ruleId ?? "").trim().toLowerCase().split(".")[0] ?? "";
  const fromRule = SEMGREP_LANG_SUBDIRS.get(rulePrefix);
  if (fromRule) {
    return `${baseRulesDir.replace(/\/+$/, "")}/${fromRule}`;
  }

  if (targetFiles.length === 1) {
    const ext = path.extname(targetFiles[0]).replace(/^\./, "").toLowerCase();
    const baseName = path.basename(targetFiles[0]).toLowerCase();
    const fromFile =
      baseName === "dockerfile"
        ? "dockerfile"
        : SEMGREP_LANG_SUBDIRS.get(ext);
    if (fromFile) {
      return `${baseRulesDir.replace(/\/+$/, "")}/${fromFile}`;
    }
  }

  return baseRulesDir;
}

function extractSandboxSarifFindings(sarifLog: SarifLog): SandboxSarifFinding[] {
  const out: SandboxSarifFinding[] = [];
  for (const run of sarifLog.runs ?? []) {
    for (const r of run.results ?? []) {
      const loc = r.locations?.[0]?.physicalLocation;
      const rawUri = loc?.artifactLocation?.uri ?? "unknown";
      const filePath = rawUri
        .replace(/^file:\/\//i, "")
        .replace(/\\/g, "/")
        .replace(/^\.\//, "");
      const startLine =
        typeof loc?.region?.startLine === "number" ? loc.region.startLine : null;
      out.push({
        ruleId: (r.ruleId ?? "unknown-rule").trim(),
        filePath,
        startLine,
      });
    }
  }
  return out;
}

function normalizeFingerprintTuple(f: SandboxSarifFinding): string {
  return `${f.filePath.toLowerCase()}|${f.ruleId.toLowerCase()}|${f.startLine ?? ""}`;
}

async function runScannerInSandbox(params: {
  scanner: ToolName;
  workspaceDir: string;
  targetRelativeFiles: string[];
  scope: "targeted" | "full";
  sandboxMode: SandboxExecutionMode;
  dockerImage: string;
  timeoutMs: number;
  maxDbAgeHours: number;
  ruleId?: string;
  semgrepRulesPath?: string;
  trivyCacheDir?: string;
  execFn: SandboxExecFn;
}): Promise<{
  ok: boolean;
  status: GateStatus;
  exitCode: number | null;
  findings: SandboxSarifFinding[];
  scannerVersion?: string;
  dbMetadata?: string;
  logs: string[];
  failureReason?: string;
}> {
  const sarifName = `.releaseshield-rescan-${params.scanner}.sarif`;
  const sarifPath = path.join(params.workspaceDir, sarifName);
  const targets =
    params.scope === "targeted" && params.targetRelativeFiles.length > 0
      ? params.targetRelativeFiles
      : ["."];

  let innerCmd: string;
  let innerArgs: string[];

  if (params.scanner === "semgrep") {
    const configArg =
      params.sandboxMode === "docker"
        ? params.semgrepRulesPath ||
          (params.scope === "targeted"
            ? resolveTargetedSemgrepConfigPath(
                "/opt/releaseshield/semgrep-rules",
                params.ruleId,
                params.targetRelativeFiles
              )
            : "/opt/releaseshield/semgrep-rules")
        : params.semgrepRulesPath || "p/default";
    innerCmd = process.env.SEMGREP_PATH || "semgrep";
    innerArgs = [
      "scan",
      "--config",
      configArg,
      "--sarif",
      "--output",
      sarifName,
      "--metrics=off",
      "--disable-version-check",
      ...targets,
    ];
  } else if (params.scanner === "trivy") {
    // Check Trivy DB freshness when local cache dir is provided or standard
    const cacheDir =
      params.trivyCacheDir ||
      (params.sandboxMode === "local-temp"
        ? path.join(
            process.env.LOCALAPPDATA || process.env.HOME || "",
            "trivy"
          )
        : undefined);

    if (cacheDir && existsSync(path.join(cacheDir, "db", "metadata.json"))) {
      try {
        const meta = JSON.parse(
          await readFile(path.join(cacheDir, "db", "metadata.json"), "utf8")
        ) as { UpdatedAt?: string };
        if (meta.UpdatedAt) {
          const ageHours =
            (Date.now() - Date.parse(meta.UpdatedAt)) / (1000 * 60 * 60);
          if (ageHours > params.maxDbAgeHours) {
            return {
              ok: false,
              status: "error",
              exitCode: null,
              findings: [],
              dbMetadata: `UpdatedAt=${meta.UpdatedAt} (stale: ${Math.round(ageHours)}h > ${params.maxDbAgeHours}h)`,
              logs: [],
              failureReason: `Trivy vulnerability database is stale (${Math.round(ageHours)}h old, limit ${params.maxDbAgeHours}h).`,
            };
          }
        }
      } catch {
        return {
          ok: false,
          status: "error",
          exitCode: null,
          findings: [],
          logs: [],
          failureReason: "Trivy database metadata is unreadable.",
        };
      }
    }

    innerCmd = process.env.TRIVY_PATH || "trivy";
    innerArgs = [
      "fs",
      "--scanners",
      "vuln",
      "--format",
      "sarif",
      "--output",
      sarifName,
      ...(params.sandboxMode === "docker" ? ["--skip-db-update"] : []),
      ...targets,
    ];
  } else {
    innerCmd = process.env.GITLEAKS_PATH || "gitleaks";
    innerArgs = [
      "detect",
      "--source",
      ".",
      "--report-format",
      "sarif",
      "--report-path",
      sarifName,
    ];
  }

  const command = params.sandboxMode === "docker" ? "docker" : innerCmd;
  const args =
    params.sandboxMode === "docker"
      ? buildHardenedDockerArgs(
          params.workspaceDir,
          params.dockerImage,
          innerCmd,
          innerArgs
        )
      : innerArgs;

  let res: SandboxCommandOutput;
  try {
    res = await params.execFn({
      command,
      args,
      cwd: params.workspaceDir,
      timeoutMs: params.timeoutMs,
    });
  } catch (err) {
    return {
      ok: false,
      status: "error",
      exitCode: null,
      findings: [],
      logs: [],
      failureReason: `Scanner execution failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const logs = sanitizeSandboxOutput(res.stdout, res.stderr);
  if (res.timedOut) {
    return {
      ok: false,
      status: "timeout",
      exitCode: res.exitCode,
      findings: [],
      logs,
      failureReason: `${params.scanner} rescan timed out after ${params.timeoutMs}ms.`,
    };
  }

  const code = res.exitCode ?? 1;
  const acceptable =
    code === 0 ||
    ((params.scanner === "semgrep" || params.scanner === "gitleaks") && code === 1);

  if (!acceptable || !existsSync(sarifPath)) {
    return {
      ok: false,
      status: "error",
      exitCode: code,
      findings: [],
      logs,
      failureReason: `${params.scanner} failed (exit ${code}) or did not emit a SARIF report.`,
    };
  }

  try {
    const sarifLog = await readSarifFile(sarifPath);
    const findings = extractSandboxSarifFindings(sarifLog);
    await rm(sarifPath, { force: true });
    return {
      ok: true,
      status: "passed",
      exitCode: code,
      findings,
      logs,
    };
  } catch (err) {
    return {
      ok: false,
      status: "error",
      exitCode: code,
      findings: [],
      logs,
      failureReason: `Invalid SARIF output from ${params.scanner}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Executes Stage 3 (Isolated Patch Apply) and Stage 4 (4-Gate Verification:
 * Patch Apply, Security Rescan, Build, and Test) inside an isolated workspace.
 * Never modifies the original repository.
 */
export async function verifyPatchInSandbox(
  proposal: PatchProposal,
  ctx: RedactedPromptContext,
  repoRoot: string,
  options: SandboxVerifyOptions = {}
): Promise<VerificationResult> {
  const execFn = options.execFn ?? defaultSandboxExec;
  const timeoutMs = options.timeoutMs ?? DEFAULT_SANDBOX_TIMEOUT_MS;
  const dockerImage = options.dockerImage ?? DEFAULT_SANDBOX_IMAGE;
  const maxDbAgeHours = options.maxDbAgeHours ?? DEFAULT_TRIVY_DB_MAX_AGE_HOURS;

  const requestedMode = options.mode ?? "auto";
  let sandboxMode: SandboxExecutionMode;
  let trustedIsolation = false;

  if (requestedMode === "local-temp") {
    sandboxMode = "local-temp";
    trustedIsolation = false;
  } else {
    const dockerReady = options.dockerAvailableFn
      ? await options.dockerAvailableFn()
      : await isDockerAvailable(execFn);

    if (dockerReady) {
      sandboxMode = "docker";
      trustedIsolation = true;
    } else if (requestedMode === "auto" && options.allowLocalFallback) {
      sandboxMode = "local-temp";
      trustedIsolation = false;
    } else {
      throw new SandboxError(
        "Docker daemon is unavailable. Run with Docker active for VERIFIED SAFE, or explicitly opt into local-temp sandbox mode (yields VERIFIED LOCAL only).",
        "DOCKER_UNAVAILABLE"
      );
    }
  }

  const changedFiles = (
    proposal.patches && proposal.patches.length > 0
      ? proposal.patches.map((p) => p.filePath)
      : [proposal.filePath || ctx.filePath]
  ).map((p) => assertSafeDiffRelativePath(p.replace(/\\/g, "/")));

  const scanScope = determineRescanScope(changedFiles);

  const skippedGate = (
    gate: VerificationGateResult["gate"],
    reason: string
  ): VerificationGateResult => ({
    gate,
    status: "skipped",
    exitCode: null,
    durationMs: 0,
    sanitizedLogs: [],
    failureReason: reason,
  });

  const { workspaceDir } = await createIsolatedVerificationWorkspace(repoRoot);

  let patchGate: VerificationGateResult = skippedGate("patch_apply", "Not executed");
  let rescanGate: VerificationGateResult = skippedGate("security_rescan", "Skipped due to earlier failure");
  let buildGate: VerificationGateResult = skippedGate("build", "Skipped due to earlier failure");
  let testGate: VerificationGateResult = skippedGate("test", "Skipped due to earlier failure");
  const scannerSummaries: ScannerVerificationSummary[] = [];
  let originalFindingResolved = false;
  let newFindingsCount = 0;
  let buildApplicable = false;

  try {
    // Capture baseline findings in isolated workspace before applying patch
    const baselineScan = await runScannerInSandbox({
      scanner: ctx.scanner,
      workspaceDir,
      targetRelativeFiles: changedFiles,
      scope: scanScope,
      sandboxMode,
      dockerImage,
      timeoutMs,
      maxDbAgeHours,
      ruleId: ctx.ruleId,
      semgrepRulesPath: options.semgrepRulesPath,
      trivyCacheDir: options.trivyCacheDir,
      execFn,
    });

    const baselineSet = new Set(
      baselineScan.findings.map(normalizeFingerprintTuple)
    );

    // GATE 1: Patch Application (inside isolated workspace)
    const patchStart = Date.now();
    const patchFileName = ".releaseshield-apply.patch";
    const patchFilePath = path.join(workspaceDir, patchFileName);
    try {
      const reanchoredDiff = await reanchorDiffContextForSandbox(
        workspaceDir,
        proposal.unifiedDiff
      );
      await writeFile(patchFilePath, reanchoredDiff, "utf8");

      const cmd = sandboxMode === "docker" ? "docker" : "git";
      const args =
        sandboxMode === "docker"
          ? buildHardenedDockerArgs(workspaceDir, dockerImage, "git", [
              "apply",
              "--whitespace=nowarn",
              patchFileName,
            ])
          : ["apply", "--whitespace=nowarn", patchFileName];

      const applyOut = await execFn({
        command: cmd,
        args,
        cwd: workspaceDir,
        timeoutMs,
      });

      const logs = sanitizeSandboxOutput(
        applyOut.stdout,
        applyOut.stderr,
        options.extraSecretsToScrub
      );
      patchGate = {
        gate: "patch_apply",
        status: applyOut.timedOut
          ? "timeout"
          : applyOut.exitCode === 0
            ? "passed"
            : "failed",
        exitCode: applyOut.exitCode,
        durationMs: applyOut.durationMs,
        sanitizedLogs: logs,
        ...(applyOut.exitCode !== 0 || applyOut.timedOut
          ? {
              failureReason: applyOut.timedOut
                ? "git apply timed out in sandbox."
                : logs.join(" ") || `git apply failed (exit ${applyOut.exitCode})`,
            }
          : {}),
        metadata: { appliedFiles: changedFiles },
      };
    } catch (err) {
      patchGate = {
        gate: "patch_apply",
        status: "failed",
        exitCode: 1,
        durationMs: Date.now() - patchStart,
        sanitizedLogs: [],
        failureReason: err instanceof Error ? err.message : String(err),
      };
    } finally {
      await rm(patchFilePath, { force: true });
    }
    options.onGateUpdate?.(patchGate);

    if (patchGate.status === "passed") {
      // GATE 2: Security Rescanning
      const rescanStart = Date.now();
      if (!baselineScan.ok) {
        rescanGate = {
          gate: "security_rescan",
          status: baselineScan.status === "timeout" ? "timeout" : "error",
          exitCode: baselineScan.exitCode,
          durationMs: Date.now() - rescanStart,
          sanitizedLogs: baselineScan.logs,
          failureReason:
            baselineScan.failureReason ?? "Baseline security scan could not complete.",
        };
      } else {
        const afterScan = await runScannerInSandbox({
          scanner: ctx.scanner,
          workspaceDir,
          targetRelativeFiles: changedFiles,
          scope: scanScope,
          sandboxMode,
          dockerImage,
          timeoutMs,
          maxDbAgeHours,
          ruleId: ctx.ruleId,
          semgrepRulesPath: options.semgrepRulesPath,
          trivyCacheDir: options.trivyCacheDir,
          execFn,
        });

        if (!afterScan.ok) {
          rescanGate = {
            gate: "security_rescan",
            status: afterScan.status === "timeout" ? "timeout" : "error",
            exitCode: afterScan.exitCode,
            durationMs: Date.now() - rescanStart,
            sanitizedLogs: afterScan.logs,
            failureReason: afterScan.failureReason,
          };
        } else {
          const normalizedTargetFile = assertSafeDiffRelativePath(
            ctx.filePath.replace(/\\/g, "/")
          ).toLowerCase();
          const normalizedTargetRule = ctx.ruleId.trim().toLowerCase();

          // Check whether original finding disappeared (matching file + rule + line proximity)
          const stillPresent = afterScan.findings.some((f) => {
            const sameFile = f.filePath.toLowerCase() === normalizedTargetFile;
            const sameRule = f.ruleId.toLowerCase() === normalizedTargetRule;
            const nearLine =
              f.startLine === null ||
              Math.abs(f.startLine - ctx.targetLine) <= 5;
            return sameFile && sameRule && nearLine;
          });

          originalFindingResolved = !stillPresent;

          let preExisting = 0;
          let newlyIntroduced = 0;
          for (const f of afterScan.findings) {
            if (baselineSet.has(normalizeFingerprintTuple(f))) {
              preExisting++;
            } else {
              newlyIntroduced++;
            }
          }
          newFindingsCount = newlyIntroduced;

          scannerSummaries.push({
            scanner: ctx.scanner,
            scope: scanScope,
            originalFindingResolved,
            newFindingsCount,
            preExistingFindingsCount: preExisting,
            ...(afterScan.scannerVersion
              ? { scannerVersion: afterScan.scannerVersion }
              : {}),
            ...(afterScan.dbMetadata ? { dbMetadata: afterScan.dbMetadata } : {}),
          });

          const rescanPassed = originalFindingResolved && newFindingsCount === 0;
          rescanGate = {
            gate: "security_rescan",
            status: rescanPassed ? "passed" : "failed",
            exitCode: afterScan.exitCode,
            durationMs: Date.now() - rescanStart,
            sanitizedLogs: afterScan.logs,
            ...(!rescanPassed
              ? {
                  failureReason: !originalFindingResolved
                    ? `Target finding (${ctx.ruleId} at ${ctx.filePath}:${ctx.targetLine}) still present.`
                    : `Patch introduced ${newFindingsCount} new finding(s).`,
                }
              : {}),
          };
        }
      }
      options.onGateUpdate?.(rescanGate);

      // GATE 3 & 4: Build & Tests (detected independently)
      const cmds = await detectProjectCommands(workspaceDir, options);
      buildApplicable = cmds.buildApplicable;

      // GATE 3: Build
      if (!cmds.buildApplicable || !cmds.buildCommand) {
        buildGate = {
          gate: "build",
          status: "skipped",
          exitCode: null,
          durationMs: 0,
          sanitizedLogs: [],
          metadata: { applicable: false },
          failureReason: "No build script configured in project.",
        };
      } else if (cmds.missingDependenciesReason) {
        buildGate = {
          gate: "build",
          status: "skipped",
          exitCode: null,
          durationMs: 0,
          sanitizedLogs: [],
          failureReason: cmds.missingDependenciesReason,
        };
      } else {
        const [bin, ...binArgs] = cmds.buildCommand;
        const cmd = sandboxMode === "docker" ? "docker" : bin;
        const args =
          sandboxMode === "docker"
            ? buildHardenedDockerArgs(workspaceDir, dockerImage, bin, binArgs)
            : binArgs;
        try {
          const out = await execFn({
            command: cmd,
            args,
            cwd: workspaceDir,
            timeoutMs,
          });
          const logs = sanitizeSandboxOutput(
            out.stdout,
            out.stderr,
            options.extraSecretsToScrub
          );
          buildGate = {
            gate: "build",
            status: out.timedOut
              ? "timeout"
              : out.exitCode === 0
                ? "passed"
                : "failed",
            exitCode: out.exitCode,
            durationMs: out.durationMs,
            sanitizedLogs: logs,
            ...(out.timedOut || out.exitCode !== 0
              ? {
                  failureReason: out.timedOut
                    ? `Build timed out after ${timeoutMs}ms.`
                    : `Build failed with exit code ${out.exitCode}.`,
                }
              : {}),
          };
        } catch (err) {
          buildGate = {
            gate: "build",
            status: "error",
            exitCode: null,
            durationMs: 0,
            sanitizedLogs: [],
            failureReason: err instanceof Error ? err.message : String(err),
          };
        }
      }
      options.onGateUpdate?.(buildGate);

      // GATE 4: Tests
      if (!cmds.testApplicable || !cmds.testCommand) {
        testGate = {
          gate: "test",
          status: "skipped",
          exitCode: null,
          durationMs: 0,
          sanitizedLogs: [],
          failureReason: "No executable test suite configured.",
        };
      } else if (cmds.missingDependenciesReason) {
        testGate = {
          gate: "test",
          status: "skipped",
          exitCode: null,
          durationMs: 0,
          sanitizedLogs: [],
          failureReason: cmds.missingDependenciesReason,
        };
      } else {
        const [bin, ...binArgs] = cmds.testCommand;
        const cmd = sandboxMode === "docker" ? "docker" : bin;
        const args =
          sandboxMode === "docker"
            ? buildHardenedDockerArgs(workspaceDir, dockerImage, bin, binArgs)
            : binArgs;
        try {
          const out = await execFn({
            command: cmd,
            args,
            cwd: workspaceDir,
            timeoutMs,
          });
          const logs = sanitizeSandboxOutput(
            out.stdout,
            out.stderr,
            options.extraSecretsToScrub
          );
          testGate = {
            gate: "test",
            status: out.timedOut
              ? "timeout"
              : out.exitCode === 0
                ? "passed"
                : "failed",
            exitCode: out.exitCode,
            durationMs: out.durationMs,
            sanitizedLogs: logs,
            ...(out.timedOut || out.exitCode !== 0
              ? {
                  failureReason: out.timedOut
                    ? `Test suite timed out after ${timeoutMs}ms.`
                    : `Tests failed with exit code ${out.exitCode}.`,
                }
              : {}),
          };
        } catch (err) {
          testGate = {
            gate: "test",
            status: "error",
            exitCode: null,
            durationMs: 0,
            sanitizedLogs: [],
            failureReason: err instanceof Error ? err.message : String(err),
          };
        }
      }
      options.onGateUpdate?.(testGate);
    }

    const decision = calculateVerificationStatus({
      sandboxMode,
      trustedIsolation,
      patchGate,
      rescanGate,
      buildGate,
      testGate,
      buildApplicable,
      originalFindingResolved,
      newFindingsCount,
    });

    const allLogs = [
      ...patchGate.sanitizedLogs,
      ...rescanGate.sanitizedLogs,
      ...buildGate.sanitizedLogs,
      ...testGate.sanitizedLogs,
    ];

    return {
      issueId: ctx.issueId,
      ...(proposal.jobId ? { jobId: proposal.jobId } : {}),
      ...(proposal.attemptId ? { attemptId: proposal.attemptId } : {}),
      status: decision.status,
      sandboxMode,
      trustedIsolation,
      scanScope,
      patchGate,
      rescanGate,
      buildGate,
      testGate,
      scannerSummaries,
      applied: patchGate.status === "passed",
      rescanClean: rescanGate.status === "passed",
      buildPassed: buildGate.status === "passed",
      testsPassed: testGate.status === "passed",
      verifiedSafe: decision.verifiedSafe,
      ...(decision.failureReason ? { failureReason: decision.failureReason } : {}),
      evidenceRefs: [],
      verifiedAt: new Date().toISOString(),
      logs: allLogs,
      ...(decision.failureReason ? { error: decision.failureReason } : {}),
    };
  } finally {
    await rm(workspaceDir, { recursive: true, force: true });
  }
}
