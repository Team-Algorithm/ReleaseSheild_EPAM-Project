import { createHash } from "node:crypto";

/** Authoritative ReleaseShield fingerprinting schema version. */
export const FINGERPRINT_SCHEMA_VERSION = "rs-v2" as const;

/** Domain-separated namespace for code / dependency structure fingerprints. */
export const CODE_FINGERPRINT_DOMAIN = "rs-code-v2" as const;

/** Domain-separated namespace for underlying security issue fingerprints. */
export const ISSUE_FINGERPRINT_DOMAIN = "rs-issue-v2" as const;

export type FingerprintDomain =
  | typeof CODE_FINGERPRINT_DOMAIN
  | typeof ISSUE_FINGERPRINT_DOMAIN;

export type CanonicalJsonPrimitive = string | number | boolean | null;
export type CanonicalJsonValue =
  | CanonicalJsonPrimitive
  | CanonicalJsonValue[]
  | { [key: string]: CanonicalJsonValue };

/**
 * Unstable / occurrence-specific keys that must never enter stable fingerprint inputs.
 */
export const UNSTABLE_IDENTITY_KEYS = new Set([
  "severity",
  "startLine",
  "endLine",
  "startColumn",
  "endColumn",
  "locations",
  "generatedAt",
  "createdAt",
  "updatedAt",
  "timestamp",
  "date",
  "scanId",
  "scanRef",
  "scannerFingerprints",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareCodePoints(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function canonicalizeInternal(
  value: unknown,
  seen: WeakSet<object>
): CanonicalJsonValue {
  if (value === null || value === undefined) {
    return null;
  }

  if (typeof value === "string") {
    // Preserve exact string values and code units without automatic Unicode or case normalization.
    return value;
  }

  if (typeof value === "boolean") {
    return value;
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return null;
    }
    return Object.is(value, -0) ? 0 : value;
  }

  if (
    typeof value === "function" ||
    typeof value === "symbol" ||
    typeof value === "bigint"
  ) {
    throw new TypeError(
      `Unsupported value type "${typeof value}" in canonical fingerprint input.`
    );
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError("Cannot canonicalize circular array reference.");
    }
    seen.add(value);
    const normalizedArray = value.map((item) =>
      canonicalizeInternal(item, seen)
    );
    seen.delete(value);
    return normalizedArray;
  }

  if (!isPlainObject(value)) {
    const typeName = value.constructor?.name || typeof value;
    throw new TypeError(
      `Unsupported non-plain object "${typeName}" in canonical fingerprint input.`
    );
  }

  if (seen.has(value)) {
    throw new TypeError("Cannot canonicalize circular object reference.");
  }
  seen.add(value);

  const sortedKeys = Object.keys(value).sort(compareCodePoints);
  const out: Record<string, CanonicalJsonValue> = {};

  for (const key of sortedKeys) {
    const propValue = value[key];
    // Omit undefined object properties so missing and explicit-undefined fields serialize identically.
    if (propValue === undefined) {
      continue;
    }
    out[key] = canonicalizeInternal(propValue, seen);
  }

  seen.delete(value);
  return out;
}

/**
 * Recursively canonicalizes a value without mutating the original input:
 * - Object keys are sorted lexicographically by UTF-16 code point.
 * - `undefined` object properties are omitted; `undefined` array items and top-level `undefined` become `null`.
 * - Array order is strictly preserved.
 * - Strings and object keys are preserved verbatim (no global case folding or Unicode NFC normalization).
 * - Non-finite numbers and `-0` normalize deterministically (`null` and `0`).
 * - Unsupported runtime values (`Date`, `Map`, `Set`, `function`, `symbol`, `bigint`) throw `TypeError`.
 */
export function canonicalizeValue(value: unknown): CanonicalJsonValue {
  return canonicalizeInternal(value, new WeakSet<object>());
}

/**
 * Deterministically serializes any canonicalizable value to a stable JSON string.
 * Equivalent objects with differing property insertion orders always produce identical output.
 */
export function canonicalSerialize(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

/**
 * Returns a copy of a plain record with transient/occurrence-specific metadata keys
 * (`severity`, line/column coordinates, timestamps, `scanId`, `scannerFingerprints`, etc.)
 * recursively excluded, without mutating the original input.
 */
export function stripUnstableIdentityFields(
  value: unknown,
  seen = new WeakSet<object>()
): unknown {
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError("Cannot sanitize circular array reference.");
    }
    seen.add(value);
    const mapped = value.map((item) => stripUnstableIdentityFields(item, seen));
    seen.delete(value);
    return mapped;
  }
  if (!isPlainObject(value)) {
    return value;
  }
  if (seen.has(value)) {
    throw new TypeError("Cannot sanitize circular object reference.");
  }
  seen.add(value);
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value)) {
    if (UNSTABLE_IDENTITY_KEYS.has(key) || val === undefined) {
      continue;
    }
    out[key] = stripUnstableIdentityFields(val, seen);
  }
  seen.delete(value);
  return out;
}

/**
 * Explicit field-specific Unicode NFC normalization for metadata fields that require it.
 * Never applied globally by `canonicalizeValue` or `canonicalSerialize`.
 */
export function normalizeUnicodeNfc(value: string): string {
  return value.normalize("NFC");
}

/**
 * Normalizes a repository-relative file path for fingerprinting across OSes
 * while strictly preserving path case and exact Unicode code points (e.g., `src/AuthService.js`).
 */
export function normalizePathForFingerprint(
  filePath: string | null | undefined
): string {
  if (typeof filePath !== "string") return "unknown";
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.toLowerCase() === "unknown") return "unknown";

  const posix = trimmed
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "");

  return posix || "unknown";
}

/**
 * Normalizes a rule identifier while preserving case and exact Unicode code points
 * for known rule IDs and unifying null/blank/`"unknown-rule"` variants to `"UNKNOWN-RULE"`.
 */
export function normalizeRuleIdForFingerprint(
  ruleId: string | null | undefined
): string {
  if (typeof ruleId !== "string") return "UNKNOWN-RULE";
  const trimmed = ruleId.trim();
  if (!trimmed || trimmed.toLowerCase() === "unknown-rule") {
    return "UNKNOWN-RULE";
  }
  return trimmed;
}

/**
 * Normalizes an identifier or source text fragment without altering its case or Unicode form.
 */
export function normalizeIdentifierForFingerprint(
  value: string | null | undefined
): string {
  if (typeof value !== "string") return "";
  return value.trim();
}

/**
 * @deprecated Use `normalizePathForFingerprint` or `normalizeIdentifierForFingerprint`.
 * Preserves case and Unicode form while normalizing POSIX slashes and whitespace.
 */
export function normalizeFingerprintValue(value: string): string {
  return (value ?? "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/");
}

/**
 * Extracts `Package: <name>` from Trivy's evidence.message (trimmed, case preserved),
 * or returns null when absent (e.g., Trivy IaC / Dockerfile / YAML misconfigurations).
 */
export function extractPackageName(message?: string): string | null {
  if (typeof message !== "string" || !message) {
    return null;
  }

  const match = message.match(/^Package:\s*([^\r\n]+)/im);
  const extracted = match?.[1] ? normalizeIdentifierForFingerprint(match[1]) : "";
  return extracted.length > 0 ? extracted : null;
}

/**
 * Computes a domain-separated, versioned SHA-256 hex digest over the canonical serialization
 * of `{ domain, payload }`. Ensures code and issue namespaces can never collide.
 */
export function hashCanonicalPayload(
  domain: FingerprintDomain | string,
  payload: unknown
): string {
  if (typeof domain !== "string" || !domain.trim()) {
    throw new TypeError("Fingerprint domain must be a non-empty string.");
  }
  const canonicalInput = canonicalSerialize({
    domain: domain.trim(),
    payload,
  });
  return createHash("sha256").update(canonicalInput, "utf8").digest("hex");
}

/** Computes a SHA-256 code/dependency fingerprint under domain `"rs-code-v2"`. */
export function hashCodePayload(payload: unknown): string {
  return hashCanonicalPayload(CODE_FINGERPRINT_DOMAIN, payload);
}

/** Computes a SHA-256 underlying issue fingerprint under domain `"rs-issue-v2"`. */
export function hashIssuePayload(payload: unknown): string {
  return hashCanonicalPayload(ISSUE_FINGERPRINT_DOMAIN, payload);
}

/**
 * Computes a deterministic SHA-256 hex digest over the canonical JSON serialization of `parts`.
 */
export function sha256Json(parts: unknown[]): string {
  return createHash("sha256")
    .update(canonicalSerialize(parts), "utf8")
    .digest("hex");
}
