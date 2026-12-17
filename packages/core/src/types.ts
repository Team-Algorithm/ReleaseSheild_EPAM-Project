export type ToolName = "trivy" | "semgrep" | "gitleaks";

export type ToolStatus =
  "waiting" | "running" | "done" | "issues_found" | "failed";

export type Severity = "high" | "medium" | "low";

export interface SeverityCounts {
  high: number;
  medium: number;
  low: number;
}

export interface ToolResult {
  tool: ToolName;
  status: ToolStatus;
  durationSec: number;
  counts: SeverityCounts;
  error?: string;
}

export interface Finding {
  tool: ToolName;
  rule: string;
  severity: Severity;
  location: string;
  line?: number;
  message: string;
}

export interface DeduplicationSummary {
  totalInput: number;
  uniqueIssues: number;
  duplicatesRemoved: number;
}

export interface ScanSummary {
  tools: ToolResult[];
  totalCounts: SeverityCounts;
  totalDurationSec: number;
  savedPath: string;
  deduplication?: DeduplicationSummary;
  persistence?: {
    persisted: boolean;
    skipped?: boolean;
    scanId?: string;
    issuesUpserted: number;
    occurrencesInserted: number;
    error?: string;
  };
}

export interface ScanOptions {
  failTool?: ToolName;
  speedMultiplier?: number;
  abortSignal?: AbortSignal;
  targetPath?: string;
  outputPath?: string;
  sarifFiles?: Record<ToolName, string>;
  skipDatabasePersistence?: boolean;
  organizationName?: string;
  userName?: string;
}

export interface ToolUpdate {
  tool: ToolName;
  status: ToolStatus;
  elapsedSec: number;
  error?: string;
  counts?: SeverityCounts;
}

export type ScanUpdateCallback = (update: ToolUpdate) => void;

// --- SARIF 2.1.0 Schema Types for Ingestion ---

export interface SarifPhysicalLocation {
  artifactLocation?: {
    uri?: string;
    uriBaseId?: string;
    index?: number;
  };
  region?: {
    startLine?: number;
    startColumn?: number;
    endLine?: number;
    endColumn?: number;
    snippet?: {
      text?: string;
    };
  };
}

export interface SarifLocation {
  physicalLocation?: SarifPhysicalLocation;
  message?: {
    text?: string;
  };
}

export interface SarifRule {
  id: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  defaultConfiguration?: {
    level?: "error" | "warning" | "note" | "none";
  };
  properties?: {
    "security-severity"?: string | number;
    tags?: string[];
    precision?: string;
    problem?: {
      severity?: string;
    };
    [key: string]: unknown;
  };
}

export interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  level?: "error" | "warning" | "note" | "none";
  message?: {
    text?: string;
  };
  locations?: SarifLocation[];
  fingerprints?: Record<string, string>;
  partialFingerprints?: Record<string, string>;
  properties?: {
    "security-severity"?: string | number;
    [key: string]: unknown;
  };
}

export interface SarifDriver {
  name: string;
  version?: string;
  semanticVersion?: string;
  informationUri?: string;
  rules?: SarifRule[];
}

export interface SarifInvocation {
  executionSuccessful?: boolean;
  exitCode?: number;
  startTimeUtc?: string;
  endTimeUtc?: string;
  workingDirectory?: {
    uri?: string;
  };
}

export interface SarifRun {
  tool: {
    driver: SarifDriver;
  };
  results?: SarifResult[];
  invocations?: SarifInvocation[];
}

export interface SarifLog {
  version: string;
  $schema?: string;
  runs: SarifRun[];
}

// --- Tool Runner Types for Tool Integration ---

export interface ToolRunOptions {
  targetPath: string;
  outputPath: string;
  timeoutMs?: number;
  abortSignal?: AbortSignal;
}

export interface ToolRunOutput {
  tool: ToolName;
  status: ToolStatus;
  exitCode: number;
  durationSec: number;
  sarifPath?: string;
  sarifLog?: SarifLog;
  counts: SeverityCounts;
  error?: string;
}

export interface ToolRunner {
  readonly name: ToolName;
  isAvailable(): Promise<boolean>;
  buildArgs(targetPath: string, outputPath: string): string[];
  run(options: ToolRunOptions): Promise<ToolRunOutput>;
}

// --- Remediation Redactor & Patching Types ---

export interface RedactionSummaryItem {
  type: string;
  count: number;
}

export interface IssueOccurrenceRecord {
  scanner?: string;
  ruleId?: string | null;
  rule_id?: string | null;
  filePath?: string;
  file_path?: string;
  startLine?: number | null;
  start_line?: number | null;
  endLine?: number | null;
  end_line?: number | null;
  message?: string;
  evidence?: { message?: string } | null;
}

export interface IssueRecord extends IssueOccurrenceRecord {
  id?: string;
  issueId?: string;
  issueFingerprint?: string;
  fingerprint?: string;
  title?: string;
  severity?: string;
  occurrences?: IssueOccurrenceRecord[];
}

export interface RedactedPromptContext {
  issueId: string;
  scanner: ToolName;
  language: string;
  filePath: string;
  targetLine: number;
  windowStartLine: number;
  windowEndLine: number;
  startLine: number | null;
  endLine: number | null;
  ruleId: string;
  message: string;
  redactedSnippet: string;
  topImports?: string;
  blocked: boolean;
  blockReason?: string;
  redactionsApplied: { type: string; count: number }[];
}

export type LLMProviderMode = "cloud" | "local" | "mock";

export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface LLMModelConfig {
  mode: LLMProviderMode;
  providerName: string;
  model: string;
  maxTokens?: number;
  timeoutMs?: number;
}

export interface LLMRequest {
  issueId: string;
  correlationId: string;
  jobId?: string;
  attemptId?: string;
  systemPrompt: string;
  userPrompt: string;
  context: RedactedPromptContext;
  maxTokens?: number;
}

export interface LLMResponse {
  rawText: string;
  providerUsed: string;
  modelUsed: string;
  isMock: boolean;
  correlationId: string;
  latencyMs: number;
}

export interface LLMProvider {
  readonly name: string;
  readonly mode: LLMProviderMode;
  readonly model: string;
  generate(request: LLMRequest, signal?: AbortSignal): Promise<LLMResponse>;
}

export class LLMProviderError extends Error {
  readonly code:
    | "PROVIDER_UNAVAILABLE"
    | "PROVIDER_CONFIG_MISSING"
    | "PROVIDER_AUTH_ERROR"
    | "PROVIDER_TIMEOUT"
    | "PROVIDER_RESPONSE_TOO_LARGE"
    | "PROVIDER_INVALID_RESPONSE";
  readonly retryable: boolean;
  readonly provider: string;
  readonly statusCode?: number;
  readonly correlationId?: string;

  constructor(
    message: string,
    opts: {
      code: LLMProviderError["code"];
      retryable: boolean;
      provider: string;
      statusCode?: number;
      correlationId?: string;
    }
  ) {
    super(message);
    this.name = "LLMProviderError";
    this.code = opts.code;
    this.retryable = opts.retryable;
    this.provider = opts.provider;
    this.statusCode = opts.statusCode;
    this.correlationId = opts.correlationId;
  }
}

export interface FilePatchHunk {
  filePath: string;
  unifiedDiff: string;
}

export interface PatchProposal {
  issueId: string;
  jobId?: string;
  attemptId?: string;
  correlationId?: string;
  summary?: string;
  rationale: string;
  confidence: number;
  riskLevel?: RiskLevel;
  patches?: FilePatchHunk[];
  filePath?: string;
  unifiedDiff: string;
  providerUsed: string;
  modelUsed?: string;
  isMock?: boolean;
  warnings?: string[];
  assumptions?: string[];
  createdAt?: string;
}

export class RedactionBlockedError extends Error {
  readonly code = "REDACTION_BLOCKED";

  constructor(message: string) {
    super(message);
    this.name = "RedactionBlockedError";
  }
}

export class PatchValidationError extends Error {
  readonly code:
    | "INVALID_LLM_RESPONSE"
    | "INVALID_PATCH"
    | "PATH_SECURITY_ERROR"
    | "PLACEHOLDER_INTEGRITY_ERROR"
    | "PATCH_DRY_RUN_FAILED";

  constructor(
    message: string,
    code: PatchValidationError["code"] = "INVALID_PATCH"
  ) {
    super(message);
    this.name = "PatchValidationError";
    this.code = code;
  }
}

export class SandboxError extends Error {
  readonly code:
    | "DOCKER_UNAVAILABLE"
    | "SANDBOX_STARTUP_FAILED"
    | "SANDBOX_TIMEOUT"
    | "SCANNER_UNAVAILABLE"
    | "APPROVAL_REQUIRED"
    | "DIRTY_WORKTREE";

  constructor(message: string, code: SandboxError["code"]) {
    super(message);
    this.name = "SandboxError";
    this.code = code;
  }
}

export type GateStatus = "passed" | "failed" | "skipped" | "error" | "timeout";

export type VerificationStatus =
  | "verified_safe"
  | "verified_local"
  | "verification_failed"
  | "inconclusive"
  | "not_verified";

export type SandboxExecutionMode = "docker" | "local-temp";

export interface VerificationGateResult {
  gate: "patch_apply" | "security_rescan" | "build" | "test";
  status: GateStatus;
  exitCode: number | null;
  durationMs: number;
  sanitizedLogs: string[];
  failureReason?: string;
  evidenceRef?: string;
  metadata?: Record<string, unknown>;
}

export interface ScannerVerificationSummary {
  scanner: ToolName;
  scope: "targeted" | "full";
  originalFindingResolved: boolean;
  newFindingsCount: number;
  preExistingFindingsCount: number;
  scannerVersion?: string;
  dbMetadata?: string;
}

export interface ArtifactReference {
  artifactId: string;
  kind: "patch_proposal" | "redacted_context" | "verification_evidence" | "sanitized_log";
  createdAt: string;
  sha256: string;
  byteLength: number;
}

export interface VerificationResult {
  issueId: string;
  jobId?: string;
  attemptId?: string;
  status: VerificationStatus;
  sandboxMode: SandboxExecutionMode;
  trustedIsolation: boolean;
  scanScope: "targeted" | "full";
  patchGate: VerificationGateResult;
  rescanGate: VerificationGateResult;
  buildGate: VerificationGateResult;
  testGate: VerificationGateResult;
  scannerSummaries: ScannerVerificationSummary[];
  applied: boolean;
  rescanClean: boolean;
  buildPassed: boolean;
  testsPassed: boolean;
  verifiedSafe: boolean;
  failureReason?: string;
  evidenceRefs: string[];
  verifiedAt: string;
  logs: string[];
  error?: string;
}
