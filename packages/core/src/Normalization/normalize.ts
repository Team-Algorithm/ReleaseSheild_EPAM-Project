import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import {
  containsCredentialOrSecret,
  isUnsafeEvidenceText,
  sanitizePropertiesForScanner,
  sanitizeScannerEvidence,
} from "./evidence-sanitizer.js";

export const DEFAULT_RESULT_SARIF_PATH = "./packages/core/results/result.sarif";
export const DEFAULT_NORMALIZED_OUTPUT_PATH =
  "./packages/core/results/normalized-findings.json";

/** Matches security.issues.severity CHECK constraint. */
export type NormalizedSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";

/** Matches security.issue_occurrences.scanner CHECK constraint. */
export type NormalizedScanner = "trivy" | "semgrep" | "gitleaks";

/**
 * Raw fingerprint maps supplied directly by the underlying scanner in SARIF.
 * Preserved separately from ReleaseShield-generated fingerprints.
 * Never treated automatically as ReleaseShield codeFingerprint or issueFingerprint.
 */
export interface ScannerFingerprints {
  /** SARIF `result.fingerprints` map (e.g. Semgrep `matchBasedId/v1`). */
  fingerprints: Record<string, string>;
  /** SARIF `result.partialFingerprints` map (e.g. Gitleaks `commitSha`, `author`, etc.). */
  partialFingerprints: Record<string, string>;
}

/**
 * Normalized source location from SARIF `result.locations[]`.
 * `filePath` is repository-relative POSIX (`/`), case-preserved, and traversal-safe.
 */
export interface NormalizedLocation {
  /** Repository-relative POSIX path, or `"unknown"` when missing or unsafe. */
  filePath: string;
  /** 1-based start line, or `null` when unavailable/invalid. */
  startLine: number | null;
  /** 1-based end line, or `null` when unavailable/invalid. */
  endLine: number | null;
  /** 1-based start column, or `null` when unavailable/invalid. */
  startColumn: number | null;
  /** 1-based end column, or `null` when unavailable/invalid. */
  endColumn: number | null;
  /** Optional location-specific message (e.g. `"package-lock.json: lodash@4.17.20"`). */
  locationMessage?: string;
}

/**
 * Structured dependency/package metadata (primarily for Trivy SCA findings).
 */
export interface PackageMetadata {
  /** Package name (e.g. `"lodash"`, `"@scope/pkg"`), or `null` if unavailable. */
  name: string | null;
  /** Package ecosystem/type (e.g. `"npm"`, `"pypi"`, `"gomod"`), or `null` if unavailable. */
  ecosystem: string | null;
  /** Installed vulnerable version, or `null` if unavailable. */
  installedVersion: string | null;
  /** Fixed version if provided by scanner, or `null` if unavailable. */
  fixedVersion: string | null;
  /** Package URL (purl) if provided by scanner, or `null` if unavailable. */
  purl: string | null;
}

/**
 * Safe rule metadata extracted from SARIF `tool.driver.rules[]`.
 */
export interface NormalizedRuleMetadata {
  /** Driver rule ID, or `null` when absent. */
  id: string | null;
  /** Human-readable rule name, if provided. */
  name?: string;
  /** Short rule description, if provided. */
  shortDescription?: string;
  /** Advisory or rule documentation URL, if provided. */
  helpUri?: string;
  /** Rule classification tags (e.g. CWEs, OWASP, security), if provided. */
  tags?: string[];
  /** Precision / confidence metadata if supplied by the scanner. */
  precision?: string;
}

/** Structured JSONB payload for security.issue_occurrences.evidence. */
export interface FindingEvidence {
  message: string;
  snippet?: string;
  driverName?: string;
  normalizedTitle?: string;
  helpUri?: string;
  tags?: string[];
  properties?: Record<string, unknown>;
  fingerprints?: Record<string, string>;
}

/**
 * Normalized finding aligned with Sprint 2 PostgreSQL tables:
 * - security.issues (repoId/repository context, title, severity)
 * - security.issue_occurrences (scanner, ruleId, filePath, startLine, endLine,
 *   startColumn, endColumn, severity, codeFingerprint, evidence)
 */
export interface NormalizedFinding {
  repoId: string;
  scanner: NormalizedScanner;
  ruleId: string | null;
  title: string;
  normalizedTitle: string;
  severity: NormalizedSeverity;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
  /** ReleaseShield code-level fingerprint (`null` after normalization; populated during fingerprinting). */
  codeFingerprint: string | null;
  evidence: FindingEvidence;
  /** All normalized physical locations from SARIF `result.locations[]`. */
  locations?: NormalizedLocation[];
  /** Raw scanner-provided SARIF fingerprints kept separate from ReleaseShield fingerprints. */
  scannerFingerprints?: ScannerFingerprints;
  /** Structured package/dependency metadata extracted from SARIF (when applicable). */
  packageMetadata?: PackageMetadata | null;
  /** Safe rule metadata extracted from SARIF `tool.driver.rules[]`. */
  ruleMetadata?: NormalizedRuleMetadata | null;
  /** Non-secret SARIF result properties preserved for downstream strategies. */
  sarifProperties?: Record<string, unknown>;
}

export interface NormalizeSarifOptions {
  /** Explicit repository name/identifier; inferred from SARIF originalUriBaseIds if omitted. */
  repoId?: string;
  /** Optional repository root path to strip when computing repository-relative filePath values. */
  repoRoot?: string;
}

export interface NormalizableSarifMessage {
  text?: string;
  markdown?: string;
}

export interface NormalizableSarifRule {
  id?: string;
  name?: string;
  shortDescription?: NormalizableSarifMessage;
  fullDescription?: NormalizableSarifMessage;
  helpUri?: string;
  help?: NormalizableSarifMessage;
  defaultConfiguration?: {
    level?: string;
  };
  properties?: Record<string, unknown>;
}

export interface NormalizableSarifLocation {
  physicalLocation?: {
    artifactLocation?: {
      uri?: string;
      uriBaseId?: string;
    };
    region?: {
      startLine?: number;
      endLine?: number;
      startColumn?: number;
      endColumn?: number;
      snippet?: {
        text?: string;
      };
    };
  };
  message?: NormalizableSarifMessage;
}

export interface NormalizableSarifResult {
  ruleId?: string;
  ruleIndex?: number;
  rule?: {
    id?: string;
    index?: number;
  };
  level?: string;
  message?: NormalizableSarifMessage;
  locations?: NormalizableSarifLocation[];
  fingerprints?: Record<string, string>;
  partialFingerprints?: Record<string, string>;
  properties?: Record<string, unknown>;
}

export interface NormalizableSarifRun {
  tool?: {
    driver?: {
      name?: string;
      fullName?: string;
      rules?: NormalizableSarifRule[];
    };
  };
  results?: NormalizableSarifResult[];
  originalUriBaseIds?: Record<string, { uri?: string }>;
}

export interface NormalizableSarifLog {
  $schema?: string;
  version?: string;
  runs?: NormalizableSarifRun[] | null;
}

const LEVEL_TO_SEVERITY: Record<string, NormalizedSeverity> = {
  error: "high",
  warning: "medium",
  note: "low",
  none: "info",
};

const VALID_SEVERITIES = new Set<NormalizedSeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
]);

/** Convert a finding title into a lowercase hyphenated slug. */
export function normalizeTitle(title: string): string {
  return title
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

/** Map raw SARIF driver name to DB-constrained scanner enum ('trivy' | 'semgrep' | 'gitleaks'). */
export function normalizeScanner(driverName: string): NormalizedScanner {
  const lower = driverName.toLowerCase();
  if (lower.includes("trivy")) return "trivy";
  if (lower.includes("semgrep")) return "semgrep";
  if (lower.includes("gitleaks")) return "gitleaks";
  throw new Error(
    `Unsupported scanner driver "${driverName}" in SARIF report. Expected one of: trivy, semgrep, gitleaks.`
  );
}

export interface RepoRelativePathOptions {
  /** Optional repository root on disk for symlink containment checks. */
  repoRoot?: string;
}

const GITLEAKS_SAFE_FINGERPRINT_KEYS = new Set(["commitSha", "date"]);
const GITLEAKS_SAFE_PROPERTY_KEYS = new Set([
  "tags",
  "severity",
  "security-severity",
  "precision",
]);

function safeDecodeUri(value: string): string {
  if (!value.includes("%")) return value;
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function toPosix(p: string): string {
  let cleaned = safeDecodeUri(p).replace(/\\/g, "/");
  if (/^file:\/\/localhost\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\/localhost/i, "");
    if (/^\/[a-z]:\//i.test(cleaned)) {
      cleaned = cleaned.slice(1);
    }
  } else if (/^file:\/\/\/[a-z]:\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\/\//i, "");
  } else if (/^file:\/\/\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\//i, "");
  } else if (/^file:\/\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\//i, "");
  }
  return cleaned.replace(/\/+/g, "/");
}

function extractRepoNameFromUri(uri: string): string | undefined {
  const cleaned = toPosix(uri).replace(/\/+$/, "");
  if (!cleaned) return undefined;
  const name = basename(cleaned);
  return name || undefined;
}

function collectBaseRoots(
  sarif: NormalizableSarifLog,
  explicitRoot?: string
): string[] {
  const roots: string[] = [];
  const pushRoot = (candidate: string) => {
    const posix = toPosix(candidate).replace(/\/+$/, "");
    if (posix && !roots.includes(posix)) {
      roots.push(posix);
    }
  };

  if (explicitRoot) {
    pushRoot(explicitRoot);
    try {
      if (existsSync(explicitRoot)) {
        pushRoot(realpathSync(explicitRoot));
      }
    } catch {
      // Ignore realpath failure on non-existent or inaccessible root
    }
  }
  for (const run of sarif.runs ?? []) {
    for (const entry of Object.values(run.originalUriBaseIds ?? {})) {
      if (entry?.uri) {
        pushRoot(entry.uri);
      }
    }
  }
  return roots;
}

function resolveRunRepoId(run: NormalizableSarifRun): string | undefined {
  const baseIds = run.originalUriBaseIds;
  if (!baseIds) return undefined;

  const preferred =
    baseIds["ROOTPATH"] ?? baseIds["%SRCROOT%"] ?? Object.values(baseIds)[0];
  return preferred?.uri ? extractRepoNameFromUri(preferred.uri) : undefined;
}

function resolveLogRepoId(
  sarif: NormalizableSarifLog,
  options: NormalizeSarifOptions
): string {
  if (options.repoId) return options.repoId;
  if (options.repoRoot) {
    const fromRoot = extractRepoNameFromUri(options.repoRoot);
    if (fromRoot) return fromRoot;
  }
  for (const run of sarif.runs ?? []) {
    const fromRun = resolveRunRepoId(run);
    if (fromRun) return fromRun;
  }
  return "unknown-repo";
}

function isAbsoluteOrUncPath(p: string): boolean {
  return (
    p.startsWith("/") ||
    p.startsWith("//") ||
    /^[a-z]:/i.test(p)
  );
}

function stripMatchingRoot(normalized: string, root: string): string | null {
  const prefix = `${root}/`;
  const isWindowsRoot = /^[a-z]:\//i.test(root);
  const matchesExact = normalized.startsWith(prefix);
  const matchesCaseInsensitive =
    isWindowsRoot && normalized.toLowerCase().startsWith(prefix.toLowerCase());

  if (matchesExact || matchesCaseInsensitive) {
    return normalized.slice(prefix.length);
  }
  return null;
}

function normalizeRelativeSegments(relPath: string): string | null {
  if (relPath.includes("\0")) return null;

  const stack: string[] = [];
  for (const seg of relPath.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) return null; // Traversal above repository root
      stack.pop();
      continue;
    }
    stack.push(seg);
  }

  return stack.length > 0 ? stack.join("/") : null;
}

function isInsideRealRoot(realRepoRoot: string, targetPath: string): boolean {
  const rel = relative(realRepoRoot, targetPath);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

function resolveSymlinkChainSafe(
  realRepoRoot: string,
  startLinkPath: string,
  maxHops = 10
): boolean {
  let current = startLinkPath;
  for (let hop = 0; hop < maxHops; hop++) {
    const stat = lstatSync(current);
    if (!stat.isSymbolicLink()) {
      const resolved = existsSync(current) ? realpathSync(current) : current;
      return isInsideRealRoot(realRepoRoot, resolved);
    }

    const rawTarget = readlinkSync(current);
    const parentDir = dirname(current);
    const realParent = existsSync(parentDir) ? realpathSync(parentDir) : parentDir;
    const nextPath = resolve(realParent, rawTarget);
    if (!isInsideRealRoot(realRepoRoot, nextPath)) {
      return false;
    }

    if (!existsSync(nextPath)) {
      // Next target does not exist yet: check whether it is itself a dangling symlink
      try {
        lstatSync(nextPath);
        current = nextPath;
        continue;
      } catch {
        return true;
      }
    }

    const realNext = realpathSync(nextPath);
    return isInsideRealRoot(realRepoRoot, realNext);
  }
  return false;
}

function isWithinRepoSymlinkSafe(
  repoRoot: string,
  relPosixPath: string
): boolean {
  if (!existsSync(repoRoot)) {
    return true;
  }

  try {
    const realRepoRoot = realpathSync(repoRoot);
    let current = repoRoot;

    for (const seg of relPosixPath.split("/")) {
      current = join(current, seg);
      if (!existsSync(current)) {
        try {
          const stat = lstatSync(current);
          if (stat.isSymbolicLink()) {
            return resolveSymlinkChainSafe(realRepoRoot, current);
          }
        } catch {
          // Path segment does not exist on disk; parent ancestors were already verified
        }
        return true;
      }

      const realCurrent = realpathSync(current);
      if (!isInsideRealRoot(realRepoRoot, realCurrent)) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

/**
 * Convert raw SARIF artifactLocation.uri into a safe, case-preserved,
 * repository-relative POSIX path suitable for AST loading and CODEOWNERS matching.
 * Rejects absolute paths outside repoRoots, path traversal (`..`), and symlinks escaping `repoRoot`.
 */
export function toRepoRelativePath(
  rawUri: string | undefined,
  repoRoots: string[],
  repoId?: string,
  options?: RepoRelativePathOptions
): string {
  if (!rawUri || !rawUri.trim()) return "unknown";

  const trimmed = rawUri.trim();
  if (trimmed.toLowerCase() === "unknown") return "unknown";

  let normalized = toPosix(trimmed);
  if (!normalized || normalized.includes("\0")) return "unknown";

  let strippedRoot = false;
  for (const root of repoRoots) {
    if (!root) continue;
    const remainder = stripMatchingRoot(normalized, root);
    if (remainder !== null) {
      normalized = remainder;
      strippedRoot = true;
      break;
    }
  }

  // Fallback: if path still contains Windows/Unix prefix with "/<repoId>/", strip up to repoId
  if (
    !strippedRoot &&
    repoId &&
    repoId !== "unknown-repo" &&
    isAbsoluteOrUncPath(normalized)
  ) {
    const marker = `/${repoId}/`;
    const idx = normalized.toLowerCase().indexOf(marker.toLowerCase());
    if (idx >= 0) {
      normalized = normalized.slice(idx + marker.length);
    }
  }

  // Reject any remaining absolute, drive-letter, or UNC path that did not resolve inside repoRoots
  if (isAbsoluteOrUncPath(normalized)) {
    return "unknown";
  }

  const safeRelative = normalizeRelativeSegments(normalized);
  if (!safeRelative) return "unknown";

  if (options?.repoRoot && !isWithinRepoSymlinkSafe(options.repoRoot, safeRelative)) {
    return "unknown";
  }

  return safeRelative;
}

function toPositiveIntOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value > 0
    ? value
    : null;
}

interface RuleLookup {
  rules: NormalizableSarifRule[];
  byId: Map<string, NormalizableSarifRule>;
}

function createRuleLookup(run: NormalizableSarifRun): RuleLookup {
  const rules = run.tool?.driver?.rules ?? [];
  const byId = new Map<string, NormalizableSarifRule>();
  for (const rule of rules) {
    if (rule.id) byId.set(rule.id, rule);
  }
  return { rules, byId };
}

function findMatchingRule(
  lookup: RuleLookup,
  result: NormalizableSarifResult
): NormalizableSarifRule | undefined {
  const ruleIndex = result.ruleIndex ?? result.rule?.index;
  if (typeof ruleIndex === "number" && lookup.rules[ruleIndex]) {
    return lookup.rules[ruleIndex];
  }

  const ruleId = result.ruleId ?? result.rule?.id;
  return ruleId ? lookup.byId.get(ruleId) : undefined;
}

function mapNumericSecuritySeverity(score: number): NormalizedSeverity {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "info";
}

function resolveSeverity(
  result: NormalizableSarifResult,
  rule: NormalizableSarifRule | undefined,
  scanner: NormalizedScanner
): NormalizedSeverity {
  const propSeverity =
    result.properties?.["severity"] ?? rule?.properties?.["severity"];
  if (typeof propSeverity === "string") {
    const lower = propSeverity.trim().toLowerCase() as NormalizedSeverity;
    if (VALID_SEVERITIES.has(lower)) return lower;
  }

  const rawScore =
    result.properties?.["security-severity"] ??
    rule?.properties?.["security-severity"];
  if (rawScore !== undefined && rawScore !== null) {
    const numeric = typeof rawScore === "number" ? rawScore : Number(rawScore);
    if (!Number.isNaN(numeric)) return mapNumericSecuritySeverity(numeric);
  }

  const level = (
    result.level ?? rule?.defaultConfiguration?.level
  )?.toLowerCase();
  if (level && LEVEL_TO_SEVERITY[level]) {
    return LEVEL_TO_SEVERITY[level];
  }

  if (scanner === "gitleaks") {
    return "high";
  }

  return "unknown";
}

function readStringProp(
  props: Record<string, unknown> | undefined,
  keys: readonly string[]
): string | null {
  if (!props) return null;
  for (const key of keys) {
    const val = props[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function parsePurl(purl: string): {
  ecosystem: string | null;
  name: string | null;
  version: string | null;
} {
  if (!purl.startsWith("pkg:")) {
    return { ecosystem: null, name: null, version: null };
  }
  const withoutScheme = purl.slice(4).split("?")[0].split("#")[0];
  const slashIdx = withoutScheme.indexOf("/");
  if (slashIdx <= 0) {
    return { ecosystem: null, name: null, version: null };
  }

  const ecosystem = withoutScheme.slice(0, slashIdx).trim() || null;
  let rest = withoutScheme.slice(slashIdx + 1);
  let version: string | null = null;
  const atIdx = rest.lastIndexOf("@");
  if (atIdx > 0) {
    version = safeDecodeUri(rest.slice(atIdx + 1).trim()) || null;
    rest = rest.slice(0, atIdx);
  }
  const name = safeDecodeUri(rest.trim()) || null;
  return { ecosystem, name, version };
}

function splitNameAtVersion(value: string): {
  name: string | null;
  version: string | null;
} {
  const trimmed = value.trim();
  if (!trimmed) return { name: null, version: null };
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx > 0 && atIdx < trimmed.length - 1) {
    return {
      name: trimmed.slice(0, atIdx).trim() || null,
      version: trimmed.slice(atIdx + 1).trim() || null,
    };
  }
  return { name: trimmed, version: null };
}

function extractPackageMetadata(
  result: NormalizableSarifResult,
  rule: NormalizableSarifRule | undefined,
  scanner: NormalizedScanner
): PackageMetadata | null {
  if (scanner !== "trivy") {
    return null;
  }

  const resProps = result.properties;
  const ruleProps = rule?.properties;

  const purl =
    readStringProp(resProps, ["purl", "pkgPurl", "packageUrl"]) ??
    readStringProp(ruleProps, ["purl", "pkgPurl", "packageUrl"]);
  const parsedPurl = purl
    ? parsePurl(purl)
    : { ecosystem: null, name: null, version: null };

  let name =
    readStringProp(resProps, [
      "PkgName",
      "pkgName",
      "packageName",
      "package",
      "component",
    ]) ??
    readStringProp(ruleProps, [
      "PkgName",
      "pkgName",
      "packageName",
      "package",
      "component",
    ]) ??
    parsedPurl.name;

  const ecosystem =
    readStringProp(resProps, [
      "PkgType",
      "pkgType",
      "ecosystem",
      "packageType",
      "type",
    ]) ??
    readStringProp(ruleProps, [
      "PkgType",
      "pkgType",
      "ecosystem",
      "packageType",
      "type",
    ]) ??
    parsedPurl.ecosystem;

  let installedVersion =
    readStringProp(resProps, [
      "InstalledVersion",
      "installedVersion",
      "pkgVersion",
      "packageVersion",
      "version",
    ]) ??
    readStringProp(ruleProps, [
      "InstalledVersion",
      "installedVersion",
      "pkgVersion",
      "packageVersion",
      "version",
    ]) ??
    parsedPurl.version;

  let fixedVersion =
    readStringProp(resProps, ["FixedVersion", "fixedVersion"]) ??
    readStringProp(ruleProps, ["FixedVersion", "fixedVersion"]);

  const pkgId =
    readStringProp(resProps, ["PkgID", "pkgID", "pkgId"]) ??
    readStringProp(ruleProps, ["PkgID", "pkgID", "pkgId"]);
  if (pkgId && (!name || !installedVersion)) {
    const parsedId = splitNameAtVersion(pkgId);
    name = name ?? parsedId.name;
    installedVersion = installedVersion ?? parsedId.version;
  }

  // Secondary structured source: SARIF location message (e.g. "package-lock.json: lodash@4.17.20")
  if (!name || !installedVersion) {
    const locMsg = result.locations?.[0]?.message?.text;
    if (typeof locMsg === "string" && locMsg.includes(":")) {
      const afterColon = locMsg.slice(locMsg.lastIndexOf(":") + 1).trim();
      if (afterColon.includes("@")) {
        const parsedLoc = splitNameAtVersion(afterColon);
        name = name ?? parsedLoc.name;
        installedVersion = installedVersion ?? parsedLoc.version;
      }
    }
  }

  // Last-resort text fallback ONLY when structured SARIF properties lacked fields
  const fallbackText = [result.message?.text, rule?.help?.text]
    .filter((s): s is string => typeof s === "string" && s.length > 0)
    .join("\n");
  if (fallbackText) {
    if (!name) {
      const m = fallbackText.match(/^Package:\s*([^\r\n]+)/im);
      if (m?.[1]?.trim()) name = m[1].trim();
    }
    if (!installedVersion) {
      const m = fallbackText.match(/^Installed Version:\s*([^\r\n]+)/im);
      if (m?.[1]?.trim()) installedVersion = m[1].trim();
    }
    if (!fixedVersion) {
      const m = fallbackText.match(/^Fixed Version:\s*([^\r\n]+)/im);
      if (m?.[1]?.trim()) fixedVersion = m[1].trim();
    }
  }

  if (!name && !ecosystem && !installedVersion && !fixedVersion && !purl) {
    return null;
  }

  return {
    name,
    ecosystem,
    installedVersion,
    fixedVersion,
    purl,
  };
}

function extractRuleMetadata(
  rule: NormalizableSarifRule | undefined,
  ruleId: string | null
): NormalizedRuleMetadata | null {
  if (!rule && !ruleId) {
    return null;
  }
  const rawTags = rule?.properties?.["tags"];
  const tags = Array.isArray(rawTags)
    ? rawTags.filter((t): t is string => typeof t === "string")
    : undefined;
  const precision =
    typeof rule?.properties?.["precision"] === "string"
      ? rule.properties["precision"].trim() || undefined
      : undefined;

  return {
    id: rule?.id ?? ruleId,
    ...(rule?.name ? { name: rule.name } : {}),
    ...(rule?.shortDescription?.text
      ? { shortDescription: rule.shortDescription.text }
      : {}),
    ...(rule?.helpUri ? { helpUri: rule.helpUri } : {}),
    ...(tags && tags.length > 0 ? { tags } : {}),
    ...(precision ? { precision } : {}),
  };
}

const SAFE_COMMIT_SHA_RE = /^[a-f0-9]{7,64}$/i;
const SAFE_ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;
const SAFE_GITLEAKS_MESSAGE_RE =
  /^[a-z0-9._-]+ has detected secret for file [^\r\n]+?(?: at commit [a-f0-9]{7,64})?\.?$/i;

function sanitizeFingerprintMap(
  rawMap: Record<string, string> | undefined,
  scanner: NormalizedScanner
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  if (!rawMap) return sanitized;

  for (const [key, val] of Object.entries(rawMap)) {
    if (typeof val !== "string") continue;
    const trimmed = val.trim();
    if (!trimmed) continue;

    if (scanner === "gitleaks") {
      if (!GITLEAKS_SAFE_FINGERPRINT_KEYS.has(key)) continue;
      if (key === "commitSha" && !SAFE_COMMIT_SHA_RE.test(trimmed)) continue;
      if (key === "date" && !SAFE_ISO_DATE_RE.test(trimmed)) continue;
    }

    sanitized[key] = trimmed;
  }
  return sanitized;
}

function extractScannerFingerprints(
  result: NormalizableSarifResult,
  scanner: NormalizedScanner
): ScannerFingerprints {
  return {
    fingerprints: sanitizeFingerprintMap(result.fingerprints, scanner),
    partialFingerprints: sanitizeFingerprintMap(
      result.partialFingerprints,
      scanner
    ),
  };
}

function isSafeGitleaksTag(tag: unknown): tag is string {
  return (
    typeof tag === "string" &&
    tag.trim().length > 0 &&
    tag.length <= 64 &&
    !/[=\s]/.test(tag)
  );
}

function sanitizeProperties(
  rawProps: Record<string, unknown> | undefined,
  scanner: NormalizedScanner
): Record<string, unknown> | undefined {
  return sanitizePropertiesForScanner(scanner, rawProps);
}

function collectStringsRecursive(
  value: unknown,
  out: Set<string>,
  depth = 0
): void {
  if (depth > 6 || value === null || value === undefined) return;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length >= 4) {
      out.add(trimmed);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStringsRecursive(item, out, depth + 1);
    }
    return;
  }
  if (typeof value === "object") {
    for (const val of Object.values(value as Record<string, unknown>)) {
      collectStringsRecursive(val, out, depth + 1);
    }
  }
}

function scrubSecretStrings(
  text: string,
  secretCandidates: Set<string>
): string {
  let sanitized = text;
  for (const secret of secretCandidates) {
    if (sanitized.includes(secret)) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }

  return sanitized
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b/g, "[REDACTED]")
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]+)?\b/g, "[REDACTED]")
    .replace(/\b(?:sk_live_|sk_test_|xox[baprs]-)[A-Za-z0-9-]{8,}\b/g, "[REDACTED]");
}

function buildSafeGitleaksMessage(
  result: NormalizableSarifResult,
  rule: NormalizableSarifRule | undefined,
  ruleId: string | null,
  filePath: string
): string {
  const secretCandidates = new Set<string>();
  for (const loc of result.locations ?? []) {
    collectStringsRecursive(loc.physicalLocation?.region?.snippet?.text, secretCandidates);
    collectStringsRecursive(loc.message?.text, secretCandidates);
  }
  if (result.properties) {
    for (const [k, v] of Object.entries(result.properties)) {
      if (!GITLEAKS_SAFE_PROPERTY_KEYS.has(k)) {
        collectStringsRecursive(v, secretCandidates);
      }
    }
  }

  const candidateText = result.message?.text?.trim() ?? "";
  const hasKnownSecretInCandidate = Array.from(secretCandidates).some((s) =>
    candidateText.includes(s)
  );

  // Strict allowlist: only preserve standard benign Gitleaks summary message or static rule description;
  // untrusted free-form messages are replaced with a safe synthesized summary so arbitrary secrets cannot leak.
  if (
    candidateText &&
    !hasKnownSecretInCandidate &&
    SAFE_GITLEAKS_MESSAGE_RE.test(candidateText)
  ) {
    return scrubSecretStrings(candidateText, secretCandidates);
  }

  if (rule?.shortDescription?.text) {
    return scrubSecretStrings(rule.shortDescription.text, secretCandidates);
  }

  return `${ruleId ?? "gitleaks"} detected a potential secret in ${filePath}`;
}

function normalizeLocations(
  result: NormalizableSarifResult,
  scanner: NormalizedScanner,
  repoRoots: string[],
  repoId: string,
  repoRoot?: string
): NormalizedLocation[] {
  const rawLocations = result.locations ?? [];
  return rawLocations.map((loc) => {
    const physLoc = loc.physicalLocation;
    const region = physLoc?.region;
    const rawLocMsg = loc.message?.text?.trim();
    const locMsg =
      scanner === "gitleaks" ||
      !rawLocMsg ||
      containsCredentialOrSecret(rawLocMsg)
        ? undefined
        : rawLocMsg;

    return {
      filePath: toRepoRelativePath(
        physLoc?.artifactLocation?.uri,
        repoRoots,
        repoId,
        { repoRoot }
      ),
      startLine: toPositiveIntOrNull(region?.startLine),
      endLine: toPositiveIntOrNull(region?.endLine),
      startColumn: toPositiveIntOrNull(region?.startColumn),
      endColumn: toPositiveIntOrNull(region?.endColumn),
      ...(locMsg ? { locationMessage: locMsg } : {}),
    };
  });
}

function buildEvidence(
  result: NormalizableSarifResult,
  rule: NormalizableSarifRule | undefined,
  driverName: string,
  title: string,
  normalizedTitle: string,
  scanner: NormalizedScanner,
  ruleId: string | null,
  filePath: string,
  scannerFingerprints: ScannerFingerprints,
  safeProperties: Record<string, unknown> | undefined,
  packageMetadata: PackageMetadata | null | undefined,
  ruleMetadata: NormalizedRuleMetadata | null | undefined
): FindingEvidence {
  const message =
    scanner === "gitleaks"
      ? buildSafeGitleaksMessage(result, rule, ruleId, filePath)
      : result.message?.text ??
        result.message?.markdown ??
        rule?.fullDescription?.text ??
        title;

  const snippet =
    scanner === "gitleaks"
      ? undefined
      : result.locations?.[0]?.physicalLocation?.region?.snippet?.text;

  const rawTags = rule?.properties?.["tags"];
  const tags = Array.isArray(rawTags)
    ? rawTags.filter((t): t is string => typeof t === "string")
    : undefined;

  const mergedFingerprints: Record<string, string> = {
    ...scannerFingerprints.fingerprints,
    ...scannerFingerprints.partialFingerprints,
  };

  const rawEvidence: FindingEvidence = {
    message,
    ...(snippet ? { snippet } : {}),
    driverName,
    normalizedTitle,
    ...(rule?.helpUri ? { helpUri: rule.helpUri } : {}),
    ...(tags && tags.length > 0 ? { tags } : {}),
    ...(safeProperties ? { properties: safeProperties } : {}),
    ...(Object.keys(mergedFingerprints).length > 0
      ? { fingerprints: mergedFingerprints }
      : {}),
  };

  return (
    sanitizeScannerEvidence(scanner, rawEvidence, {
      ruleId,
      filePath,
      normalizedTitle,
      packageMetadata,
      ruleMetadata,
    }) ?? { message: title }
  );
}

/**
 * Normalize a parsed SARIF 2.1.0 document (such as result.sarif) into records
 * matching the Sprint 2 PostgreSQL security.issues and security.issue_occurrences schema.
 */
export function normalizeSarif(
  sarif: NormalizableSarifLog,
  options: NormalizeSarifOptions = {}
): NormalizedFinding[] {
  if (!sarif || !Array.isArray(sarif.runs)) {
    throw new Error(
      "Invalid SARIF payload: expected an object with a runs array."
    );
  }

  const defaultRepoId = resolveLogRepoId(sarif, options);
  const repoRoots = collectBaseRoots(sarif, options.repoRoot);
  const findings: NormalizedFinding[] = [];

  for (const run of sarif.runs) {
    const driverName =
      run.tool?.driver?.name || run.tool?.driver?.fullName || "unknown";
    const scanner = normalizeScanner(driverName);
    const repoId = options.repoId ?? resolveRunRepoId(run) ?? defaultRepoId;
    const ruleLookup = createRuleLookup(run);

    for (const result of run.results ?? []) {
      const rule = findMatchingRule(ruleLookup, result);
      const ruleId = result.ruleId ?? result.rule?.id ?? rule?.id ?? null;
      const rawFallbackMsg = result.message?.text;
      const safeFallbackTitle =
        scanner === "gitleaks"
          ? "Gitleaks Secret Finding"
          : rawFallbackMsg && !isUnsafeEvidenceText(rawFallbackMsg)
            ? rawFallbackMsg
            : undefined;
      const title =
        rule?.shortDescription?.text ||
        rule?.name ||
        ruleId ||
        safeFallbackTitle ||
        "Untitled Finding";
      const normalizedTitle = normalizeTitle(title);

      const locations = normalizeLocations(
        result,
        scanner,
        repoRoots,
        repoId,
        options.repoRoot
      );
      const primary = locations[0];
      const filePath = primary?.filePath ?? "unknown";
      const scannerFingerprints = extractScannerFingerprints(result, scanner);
      const safeProperties = sanitizeProperties(result.properties, scanner);
      const packageMetadata = extractPackageMetadata(result, rule, scanner);
      const ruleMetadata = extractRuleMetadata(rule, ruleId);

      findings.push({
        repoId,
        scanner,
        ruleId,
        title,
        normalizedTitle,
        severity: resolveSeverity(result, rule, scanner),
        filePath,
        startLine: primary?.startLine ?? null,
        endLine: primary?.endLine ?? null,
        startColumn: primary?.startColumn ?? null,
        endColumn: primary?.endColumn ?? null,
        // ReleaseShield codeFingerprint is computed in Fingerprinting, never copied from raw SARIF metadata.
        codeFingerprint: null,
        evidence: buildEvidence(
          result,
          rule,
          driverName,
          title,
          normalizedTitle,
          scanner,
          ruleId,
          filePath,
          scannerFingerprints,
          safeProperties,
          packageMetadata,
          ruleMetadata
        ),
        locations,
        scannerFingerprints,
        packageMetadata,
        ruleMetadata,
        ...(safeProperties ? { sarifProperties: safeProperties } : {}),
      });
    }
  }

  return findings;
}

/** Parse a raw SARIF JSON string and normalize all findings. */
export function normalizeSarifJson(
  rawJson: string,
  options?: NormalizeSarifOptions
): NormalizedFinding[] {
  const parsed = JSON.parse(rawJson) as NormalizableSarifLog;
  return normalizeSarif(parsed, options);
}

/** Synchronously read a .sarif file (defaults to ./packages/core/results/result.sarif) and normalize its findings. */
export function normalizeSarifFileSync(
  filePath: string = DEFAULT_RESULT_SARIF_PATH,
  options?: NormalizeSarifOptions
): NormalizedFinding[] {
  const raw = readFileSync(filePath, "utf8");
  return normalizeSarifJson(raw, options);
}

/** Asynchronously read a .sarif file (defaults to ./packages/core/results/result.sarif) and normalize its findings. */
export async function normalizeSarifFile(
  filePath: string = DEFAULT_RESULT_SARIF_PATH,
  options?: NormalizeSarifOptions
): Promise<NormalizedFinding[]> {
  const raw = await readFile(filePath, "utf8");
  return normalizeSarifJson(raw, options);
}

function sanitizeNormalizedFindingsForDisk(
  findings: readonly NormalizedFinding[]
): NormalizedFinding[] {
  return findings.map((finding) => {
    const sanitizedEvidence =
      sanitizeScannerEvidence(finding.scanner, finding.evidence, {
        ruleId: finding.ruleId,
        filePath: finding.filePath,
        normalizedTitle: finding.normalizedTitle,
        packageMetadata: finding.packageMetadata,
        ruleMetadata: finding.ruleMetadata,
      }) ?? { message: finding.title || "Security finding" };
    return {
      ...finding,
      evidence: sanitizedEvidence,
      ...(finding.sarifProperties
        ? {
            sarifProperties: sanitizeProperties(
              finding.sarifProperties,
              finding.scanner
            ),
          }
        : {}),
    };
  });
}

/** Synchronously write normalized findings JSON to disk, creating parent directories if needed. */
export function writeNormalizedFindingsSync(
  outputPath: string = DEFAULT_NORMALIZED_OUTPUT_PATH,
  findings: NormalizedFinding[]
): string {
  const resolved = resolve(outputPath);
  mkdirSync(dirname(resolved), { recursive: true });
  const safeFindings = sanitizeNormalizedFindingsForDisk(findings);
  writeFileSync(resolved, `${JSON.stringify(safeFindings, null, 2)}\n`, "utf8");
  return outputPath;
}

/** Asynchronously write normalized findings JSON to disk, creating parent directories if needed. */
export async function writeNormalizedFindings(
  outputPath: string = DEFAULT_NORMALIZED_OUTPUT_PATH,
  findings: NormalizedFinding[]
): Promise<string> {
  const resolved = resolve(outputPath);
  await mkdir(dirname(resolved), { recursive: true });
  const safeFindings = sanitizeNormalizedFindingsForDisk(findings);
  await writeFile(resolved, `${JSON.stringify(safeFindings, null, 2)}\n`, "utf8");
  return outputPath;
}

/** Synchronously read result.sarif, normalize its findings, and write normalized-findings.json. */
export function normalizeAndSaveSarifSync(
  inputPath: string = DEFAULT_RESULT_SARIF_PATH,
  outputPath: string = DEFAULT_NORMALIZED_OUTPUT_PATH,
  options?: NormalizeSarifOptions
): { inputPath: string; outputPath: string; findings: NormalizedFinding[] } {
  const findings = normalizeSarifFileSync(inputPath, options);
  writeNormalizedFindingsSync(outputPath, findings);
  return { inputPath, outputPath, findings };
}

/** Asynchronously read result.sarif, normalize its findings, and write normalized-findings.json. */
export async function normalizeAndSaveSarif(
  inputPath: string = DEFAULT_RESULT_SARIF_PATH,
  outputPath: string = DEFAULT_NORMALIZED_OUTPUT_PATH,
  options?: NormalizeSarifOptions
): Promise<{ inputPath: string; outputPath: string; findings: NormalizedFinding[] }> {
  const findings = await normalizeSarifFile(inputPath, options);
  await writeNormalizedFindings(outputPath, findings);
  return { inputPath, outputPath, findings };
}
