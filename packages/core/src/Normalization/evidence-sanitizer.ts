import type {
  FindingEvidence,
  NormalizedRuleMetadata,
  NormalizedScanner,
  PackageMetadata,
} from "./normalize.js";

export interface EvidenceSanitizationContext {
  ruleId?: string | null;
  filePath?: string | null;
  normalizedTitle?: string | null;
  packageMetadata?: PackageMetadata | null;
  ruleMetadata?: NormalizedRuleMetadata | null;
}

const MAX_RECURSION_DEPTH = 4;
const MAX_COLLECTION_ITEMS = 32;
const MAX_METADATA_STRING_LENGTH = 512;
const MAX_PROSE_MESSAGE_LENGTH = 180;

const SAFE_COMMIT_SHA_RE = /^[a-f0-9]{7,64}$/i;
const SAFE_ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;
const SAFE_GITLEAKS_MESSAGE_RE =
  /^(?:[a-z0-9._-]+ has detected secret for file [^\r\n]+?(?: at commit [a-f0-9]{7,64})?\.?|[a-z0-9._-]+ detected a potential secret in [^\r\n]+)$/i;

const CREDENTIAL_OR_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|(?:AKIA|ASIA)[A-Z0-9]{12,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,})\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]+)?\b|\b(?:password|passwd|pwd|secret|api[-_]?key|access[-_]?token|auth[-_]?token|private[-_]?key|client[-_]?secret|db_password)\s*[:=]\s*[^\s,;]{3,}|\bBearer\s+[A-Za-z0-9._~+/=-]{6,}|[a-z][a-z0-9+.-]*:\/\/[^\/\s:@]+:[^\/\s@]+@\S+/i;

const UNSAFE_CODE_OR_ASSIGNMENT_RE =
  /[\r\n]|[{}`]|(?:^|\s)(?:const|let|var|export|import|function)\s|[:=]\s*["'][^"']{4,}["']|[a-z0-9_]+\s*=\s*\S+/i;

const UNSAFE_PROPERTY_KEY_RE =
  /secret|password|passwd|pwd|token|api[-_]?key|credential|private[-_]?key|bearer|cookie|session|raw|snippet/i;

const SECRET_RULE_RE = /secret|password|credential|token|api[-_]?key/i;

const GITLEAKS_SAFE_FINGERPRINT_KEYS = new Set(["commitSha", "date"]);
const GITLEAKS_SAFE_PROPERTY_KEYS = new Set([
  "tags",
  "severity",
  "security-severity",
  "precision",
]);

const SEMGREP_SAFE_PROPERTY_KEYS = new Set([
  "tags",
  "severity",
  "security-severity",
  "precision",
  "category",
  "confidence",
  "likelihood",
  "impact",
  "cwe",
  "owasp",
  "references",
]);

const TRIVY_SAFE_PROPERTY_KEYS = new Set([
  "tags",
  "severity",
  "security-severity",
  "precision",
  "PkgName",
  "InstalledVersion",
  "FixedVersion",
  "PkgID",
  "Severity",
  "VulnerabilityID",
  "DataSource",
  "ResourceType",
  "ResourceName",
  "resourceType",
  "resourceName",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isSafeTag(tag: unknown, rawSnippet = ""): tag is string {
  if (typeof tag !== "string") return false;
  const trimmed = tag.trim();
  if (trimmed.length === 0 || trimmed.length > 64) return false;
  if (/[=\s\r\n]/.test(trimmed)) return false;
  if (CREDENTIAL_OR_SECRET_RE.test(trimmed)) return false;
  if (rawSnippet.length >= 4 && trimmed.includes(rawSnippet)) return false;
  return true;
}

function isUnsafeString(value: string, rawSnippet = ""): boolean {
  if (value.length > MAX_METADATA_STRING_LENGTH) return true;
  if (CREDENTIAL_OR_SECRET_RE.test(value)) return true;
  if (rawSnippet.length >= 4 && value.includes(rawSnippet)) return true;
  return false;
}

export function containsCredentialOrSecret(value: string): boolean {
  return CREDENTIAL_OR_SECRET_RE.test(value);
}

export function isUnsafeEvidenceText(value: string, rawSnippet = ""): boolean {
  return isUnsafeString(value, rawSnippet) || UNSAFE_CODE_OR_ASSIGNMENT_RE.test(value);
}

/**
 * Recursively sanitizes permitted metadata structures (arrays and plain objects)
 * without mutating inputs. Enforces depth, size, circular-reference, key, and secret guards.
 */
export function sanitizePermittedValue(
  value: unknown,
  rawSnippet = "",
  depth = 0,
  seen: WeakSet<object> = new WeakSet()
): unknown {
  if (depth > MAX_RECURSION_DEPTH || value === null || value === undefined) {
    return undefined;
  }

  if (typeof value === "string") {
    return isUnsafeString(value, rawSnippet) ? undefined : value;
  }

  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }

  if (typeof value === "boolean") {
    return value;
  }

  if (typeof value !== "object") {
    return undefined;
  }

  if (seen.has(value)) {
    return undefined;
  }
  seen.add(value);

  if (Array.isArray(value)) {
    const out: unknown[] = [];
    const limit = Math.min(value.length, MAX_COLLECTION_ITEMS);
    for (let i = 0; i < limit; i++) {
      const sanitizedItem = sanitizePermittedValue(
        value[i],
        rawSnippet,
        depth + 1,
        seen
      );
      if (sanitizedItem !== undefined) {
        out.push(sanitizedItem);
      }
    }
    return out;
  }

  if (!isPlainRecord(value)) {
    return undefined;
  }

  const out: Record<string, unknown> = {};
  let count = 0;
  for (const [key, val] of Object.entries(value)) {
    if (count >= MAX_COLLECTION_ITEMS) break;
    if (UNSAFE_PROPERTY_KEY_RE.test(key)) continue;
    const sanitizedVal = sanitizePermittedValue(val, rawSnippet, depth + 1, seen);
    if (sanitizedVal !== undefined) {
      out[key] = sanitizedVal;
      count++;
    }
  }

  return Object.keys(out).length > 0 ? out : undefined;
}

function buildSafeRuleSummary(
  scanner: NormalizedScanner,
  context: EvidenceSanitizationContext
): string {
  const safeRule = context.ruleId?.trim();
  const safeFile = context.filePath?.trim();

  if (scanner === "gitleaks") {
    if (safeRule && safeFile) {
      return `${safeRule} detected a potential secret in ${safeFile}`;
    }
    if (safeRule) {
      return `${safeRule} detected a potential secret`;
    }
    return "Potential secret detected by Gitleaks (details redacted)";
  }

  if (scanner === "trivy") {
    const pkg = context.packageMetadata;
    if (pkg?.name) {
      const ver = pkg.installedVersion ? `@${pkg.installedVersion}` : "";
      const rulePrefix = safeRule ? `${safeRule}: ` : "";
      const fileSuffix = safeFile ? ` in ${safeFile}` : "";
      return `${rulePrefix}vulnerable package ${pkg.name}${ver}${fileSuffix}`;
    }
    if (safeRule && safeFile) {
      return `${safeRule} finding in ${safeFile}`;
    }
    if (safeRule) {
      return `Trivy finding: ${safeRule}`;
    }
    return "Trivy security finding (message redacted for safety)";
  }

  // Semgrep safe summary prefers structured ruleMetadata / ruleId / normalizedTitle
  const safeShortDesc =
    context.ruleMetadata?.shortDescription &&
    !isUnsafeString(context.ruleMetadata.shortDescription) &&
    !UNSAFE_CODE_OR_ASSIGNMENT_RE.test(context.ruleMetadata.shortDescription)
      ? context.ruleMetadata.shortDescription.trim()
      : undefined;

  if (safeShortDesc && safeShortDesc.length <= MAX_PROSE_MESSAGE_LENGTH) {
    return safeShortDesc;
  }
  if (safeRule && safeFile) {
    return `${safeRule} detected in ${safeFile}`;
  }
  if (safeRule) {
    return `Semgrep finding: ${safeRule}`;
  }
  if (context.normalizedTitle?.trim()) {
    return `Semgrep finding: ${context.normalizedTitle.trim()}`;
  }
  return "Semgrep security finding (message redacted for safety)";
}

function isConservativeSafeProseMessage(
  msg: string,
  rawSnippet: string,
  ruleId?: string | null
): boolean {
  const trimmed = msg.trim();
  if (!trimmed || trimmed.length > MAX_PROSE_MESSAGE_LENGTH) return false;
  if (ruleId && SECRET_RULE_RE.test(ruleId)) return false;
  if (isUnsafeString(trimmed, rawSnippet)) return false;
  if (UNSAFE_CODE_OR_ASSIGNMENT_RE.test(trimmed)) return false;
  return true;
}

function resolveSafeMessage(
  scanner: NormalizedScanner,
  rawMessage: unknown,
  rawSnippet: string,
  context: EvidenceSanitizationContext
): string {
  const candidate = typeof rawMessage === "string" ? rawMessage.trim() : "";

  if (scanner === "gitleaks") {
    if (
      candidate &&
      SAFE_GITLEAKS_MESSAGE_RE.test(candidate) &&
      !isUnsafeString(candidate, rawSnippet)
    ) {
      return candidate;
    }
    return buildSafeRuleSummary("gitleaks", context);
  }

  if (scanner === "trivy") {
    if (context.packageMetadata?.name) {
      return buildSafeRuleSummary("trivy", context);
    }
    if (
      candidate &&
      isConservativeSafeProseMessage(candidate, rawSnippet, context.ruleId)
    ) {
      return candidate;
    }
    return buildSafeRuleSummary("trivy", context);
  }

  // Semgrep: when ruleId or ruleMetadata exists, always prefer the generated safe summary
  // rather than retaining arbitrary free-form scanner prose.
  if (
    context.ruleId?.trim() ||
    context.ruleMetadata?.shortDescription?.trim() ||
    context.ruleMetadata?.name?.trim()
  ) {
    return buildSafeRuleSummary("semgrep", context);
  }
  if (
    candidate &&
    isConservativeSafeProseMessage(candidate, rawSnippet, context.ruleId)
  ) {
    return candidate;
  }
  return buildSafeRuleSummary("semgrep", context);
}

export function sanitizeFingerprintMapForEvidence(
  scanner: NormalizedScanner,
  rawMap: unknown,
  rawSnippet = ""
): Record<string, string> | undefined {
  if (!isPlainRecord(rawMap)) return undefined;
  const filtered: Record<string, string> = {};
  let count = 0;

  for (const [key, val] of Object.entries(rawMap)) {
    if (count >= MAX_COLLECTION_ITEMS) break;
    if (typeof val !== "string") continue;
    const trimmed = val.trim();
    if (!trimmed || trimmed.length > 128) continue;

    if (scanner === "gitleaks") {
      if (!GITLEAKS_SAFE_FINGERPRINT_KEYS.has(key)) continue;
      if (key === "commitSha" && !SAFE_COMMIT_SHA_RE.test(trimmed)) continue;
      if (key === "date" && !SAFE_ISO_DATE_RE.test(trimmed)) continue;
    } else if (
      UNSAFE_PROPERTY_KEY_RE.test(key) ||
      isUnsafeString(trimmed, rawSnippet) ||
      /[\r\n]/.test(trimmed)
    ) {
      continue;
    }

    filtered[key] = trimmed;
    count++;
  }

  return Object.keys(filtered).length > 0 ? filtered : undefined;
}

export function sanitizePropertiesForScanner(
  scanner: NormalizedScanner,
  rawProps: unknown,
  rawSnippet = ""
): Record<string, unknown> | undefined {
  if (!isPlainRecord(rawProps)) return undefined;

  const allowedKeys =
    scanner === "gitleaks"
      ? GITLEAKS_SAFE_PROPERTY_KEYS
      : scanner === "trivy"
        ? TRIVY_SAFE_PROPERTY_KEYS
        : SEMGREP_SAFE_PROPERTY_KEYS;

  const filtered: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(rawProps)) {
    if (!allowedKeys.has(key)) continue;

    if (key === "tags") {
      if (!Array.isArray(val)) continue;
      const safeTags = val
        .slice(0, MAX_COLLECTION_ITEMS)
        .filter((t): t is string => isSafeTag(t, rawSnippet));
      if (safeTags.length > 0) {
        filtered[key] = safeTags;
      }
      continue;
    }

    if (scanner === "gitleaks") {
      // Gitleaks strict allowlist rejects nested objects even under allowlisted keys.
      if (typeof val === "number") {
        if (Number.isFinite(val)) filtered[key] = val;
      } else if (typeof val === "boolean") {
        filtered[key] = val;
      } else if (
        typeof val === "string" &&
        val.length <= 64 &&
        !/[=\s\r\n]/.test(val) &&
        !isUnsafeString(val, rawSnippet)
      ) {
        filtered[key] = val;
      }
      continue;
    }

    const sanitizedVal = sanitizePermittedValue(val, rawSnippet);
    if (sanitizedVal !== undefined) {
      filtered[key] = sanitizedVal;
    }
  }

  return Object.keys(filtered).length > 0 ? filtered : undefined;
}

function sanitizeSafeScalarField(
  value: unknown,
  rawSnippet: string
): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || /[\r\n]/.test(trimmed) || isUnsafeString(trimmed, rawSnippet)) {
    return undefined;
  }
  return trimmed;
}

/**
 * Scanner-aware strict allowlist & recursive evidence sanitizer.
 *
 * Security guarantees applied across ALL scanners (Semgrep, Trivy, Gitleaks):
 * - Unconditionally strips raw `snippet`.
 * - Enforces conservative safe-message validation or structured safe summary generation.
 * - Drops unknown top-level and unapproved nested properties.
 * - Recursively sanitizes permitted metadata (circular-safe, depth/size bounded).
 * - Never mutates caller input objects.
 */
export function sanitizeScannerEvidence(
  scanner: NormalizedScanner,
  evidence: FindingEvidence | null | undefined,
  context: EvidenceSanitizationContext = {}
): FindingEvidence | null {
  if (!isPlainRecord(evidence)) {
    return null;
  }

  const rawSnippet =
    typeof evidence.snippet === "string" ? evidence.snippet.trim() : "";

  const message = resolveSafeMessage(
    scanner,
    evidence.message,
    rawSnippet,
    context
  );
  const driverName = sanitizeSafeScalarField(evidence.driverName, rawSnippet);
  const normalizedTitle = sanitizeSafeScalarField(
    evidence.normalizedTitle,
    rawSnippet
  );
  const helpUri = sanitizeSafeScalarField(evidence.helpUri, rawSnippet);

  const tags = Array.isArray(evidence.tags)
    ? evidence.tags
        .slice(0, MAX_COLLECTION_ITEMS)
        .filter((t): t is string => isSafeTag(t, rawSnippet))
    : undefined;

  const properties = sanitizePropertiesForScanner(
    scanner,
    evidence.properties,
    rawSnippet
  );
  const fingerprints = sanitizeFingerprintMapForEvidence(
    scanner,
    evidence.fingerprints,
    rawSnippet
  );

  return {
    message,
    ...(driverName ? { driverName } : {}),
    ...(normalizedTitle ? { normalizedTitle } : {}),
    ...(helpUri ? { helpUri } : {}),
    ...(tags && tags.length > 0 ? { tags } : {}),
    ...(properties ? { properties } : {}),
    ...(fingerprints ? { fingerprints } : {}),
  };
}
