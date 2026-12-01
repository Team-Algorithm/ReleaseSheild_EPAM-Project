import { createHash } from "node:crypto";

/**
 * Normalizes paths and identifiers across operating systems for deterministic hashing:
 * trims whitespace, converts backslashes to POSIX forward slashes, collapses duplicates, and lowercases.
 */
export function normalizeFingerprintValue(value: string): string {
  return (value ?? "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .toLowerCase();
}

/**
 * Extracts and canonicalizes `Package: <name>` from Trivy's evidence.message, or returns null when absent
 * (e.g., Trivy IaC / Dockerfile / YAML misconfigurations).
 */
export function extractPackageName(message?: string): string | null {
  if (typeof message !== "string" || !message) {
    return null;
  }

  const match = message.match(/^Package:\s*([^\r\n]+)/im);
  const extracted = match?.[1] ? normalizeFingerprintValue(match[1]) : "";
  return extracted.length > 0 ? extracted : null;
}

/**
 * Computes a deterministic SHA-256 hex digest over a JSON-encoded tuple of fingerprint components.
 */
export function sha256Json(parts: unknown[]): string {
  return createHash("sha256")
    .update(JSON.stringify(parts), "utf8")
    .digest("hex");
}
