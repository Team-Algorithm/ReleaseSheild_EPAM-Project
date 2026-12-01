import * as fs from "node:fs/promises";
import path from "node:path";
import {
  computeDeduplicationStatistics,
  type DeduplicatedIssue,
  type DeduplicationResult,
  type IssueOccurrence,
} from "../Deduplication/deduplicate.js";
import { FINGERPRINT_SCHEMA_VERSION } from "../Fingerprinting/canonicalize.js";
import type {
  FingerprintedFinding,
  FingerprintVersion,
} from "../Fingerprinting/types.js";
import {
  normalizeTitle,
  type NormalizedLocation,
} from "../Normalization/normalize.js";
import { sanitizeEvidenceForDb } from "./evidence-sanitizer.js";
import {
  DEFAULT_DATABASE_READY_OUTPUT_PATH,
  type DatabaseReadyIssue,
  type DatabaseReadyOccurrence,
  type DatabaseReadyOutput,
} from "./types.js";

export interface BuildDatabaseReadyOptions {
  /** Primary repository identity for the scan output header. */
  repoId?: string;
  /** Fingerprint schema version (defaults to `"rs-v2"`). */
  fingerprintVersion?: FingerprintVersion;
  /** Optional ISO-8601 timestamp override for deterministic tests. */
  generatedAt?: string;
}

function cloneSafeRecord<T extends Record<string, unknown>>(
  value: T | null | undefined
): T | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  return { ...value };
}

function buildIssueMetadata(
  issue: DeduplicatedIssue,
  representative?: FingerprintedFinding
): Record<string, unknown> {
  const metadata: Record<string, unknown> = {};
  const existing = issue.metadata;

  if (existing && typeof existing === "object") {
    for (const [key, val] of Object.entries(existing)) {
      if (val !== undefined && typeof val === "object" && val !== null) {
        metadata[key] = Array.isArray(val) ? [...val] : { ...(val as Record<string, unknown>) };
      } else if (val !== undefined) {
        metadata[key] = val;
      }
    }
  }

  if (metadata.fingerprintVersion === undefined && representative?.fingerprintVersion !== undefined) {
    metadata.fingerprintVersion = representative.fingerprintVersion;
  }
  if (
    metadata.codeFingerprintStatus === undefined &&
    representative?.codeFingerprintStatus !== undefined
  ) {
    metadata.codeFingerprintStatus = representative.codeFingerprintStatus;
  }
  if (
    metadata.codeFingerprintSource === undefined &&
    representative?.codeFingerprintSource !== undefined
  ) {
    metadata.codeFingerprintSource = representative.codeFingerprintSource;
  }
  if (
    metadata.issueFingerprintStatus === undefined &&
    representative?.issueFingerprintStatus !== undefined
  ) {
    metadata.issueFingerprintStatus = representative.issueFingerprintStatus;
  }
  if (
    metadata.fingerprintDiagnostics === undefined &&
    representative?.fingerprintDiagnostics !== undefined
  ) {
    metadata.fingerprintDiagnostics = cloneSafeRecord(
      representative.fingerprintDiagnostics as Record<string, unknown>
    );
  }
  if (
    metadata.packageMetadata === undefined &&
    representative?.packageMetadata !== undefined
  ) {
    metadata.packageMetadata = representative.packageMetadata
      ? { ...representative.packageMetadata }
      : null;
  }
  if (metadata.ruleMetadata === undefined && representative?.ruleMetadata !== undefined) {
    metadata.ruleMetadata = representative.ruleMetadata
      ? {
          ...representative.ruleMetadata,
          ...(Array.isArray(representative.ruleMetadata.tags)
            ? { tags: [...representative.ruleMetadata.tags] }
            : {}),
        }
      : null;
  }

  if (metadata.fingerprintVersion === undefined) {
    metadata.fingerprintVersion = FINGERPRINT_SCHEMA_VERSION;
  }

  return metadata;
}

function toDatabaseReadyLocations(
  occ: IssueOccurrence
): NormalizedLocation[] {
  if (!Array.isArray(occ.locations)) {
    return [];
  }
  return occ.locations.map((loc) => ({ ...loc }));
}

function toDatabaseReadyIssue(
  issue: DeduplicatedIssue,
  representative?: FingerprintedFinding
): DatabaseReadyIssue {
  const firstOcc = issue.occurrences[0];
  const scanner =
    issue.scanner ?? representative?.scanner ?? firstOcc?.scanner ?? "semgrep";
  const ruleId =
    issue.ruleId !== undefined
      ? issue.ruleId
      : (representative?.ruleId ?? firstOcc?.ruleId ?? null);
  const filePath =
    issue.filePath ??
    representative?.filePath ??
    firstOcc?.filePath ??
    "unknown";
  const codeFingerprint =
    issue.codeFingerprint !== undefined
      ? issue.codeFingerprint
      : (representative?.codeFingerprint ?? firstOcc?.codeFingerprint ?? null);
  const occurrenceCount = issue.occurrences.length;

  return {
    issueFingerprint: issue.fingerprint,
    repoId: issue.repoId,
    codeFingerprint,
    scanner,
    ruleId,
    title: issue.title,
    normalizedTitle: issue.normalizedTitle ?? normalizeTitle(issue.title),
    severity: issue.severity,
    filePath,
    duplicateCount: Math.max(0, occurrenceCount - 1),
    occurrenceCount,
    evidence: sanitizeEvidenceForDb(
      scanner,
      firstOcc?.evidence ?? representative?.evidence ?? null,
      {
        ruleId,
        filePath,
        normalizedTitle: issue.normalizedTitle ?? representative?.normalizedTitle,
        packageMetadata: representative?.packageMetadata,
        ruleMetadata: representative?.ruleMetadata,
      }
    ),
    metadata: buildIssueMetadata(issue, representative),
  };
}

function toDatabaseReadyOccurrence(
  parentIssue: DeduplicatedIssue,
  occ: IssueOccurrence
): DatabaseReadyOccurrence {
  return {
    repoId: parentIssue.repoId,
    issueFingerprint: parentIssue.fingerprint,
    codeFingerprint: occ.codeFingerprint ?? null,
    scanner: occ.scanner,
    ruleId: occ.ruleId ?? null,
    filePath: occ.filePath,
    startLine: occ.startLine ?? null,
    endLine: occ.endLine ?? null,
    startColumn: occ.startColumn ?? null,
    endColumn: occ.endColumn ?? null,
    locations: toDatabaseReadyLocations(occ),
    severity: occ.severity,
    evidence: sanitizeEvidenceForDb(occ.scanner, occ.evidence, {
      ruleId: occ.ruleId,
      filePath: occ.filePath,
      normalizedTitle: parentIssue.normalizedTitle,
    }),
    scanRef: occ.scanRef ?? null,
  };
}

/**
 * Maps a `DeduplicationResult` into the canonical `rs-db-v1` database-ready
 * output contract containing deduplicated issues and all preserved occurrences.
 */
export function buildDatabaseReadyOutput(
  deduplicationResult: DeduplicationResult,
  options: BuildDatabaseReadyOptions = {}
): DatabaseReadyOutput {
  const summary = computeDeduplicationStatistics(deduplicationResult);
  const primaryRepoId =
    options.repoId ??
    deduplicationResult.issues[0]?.repoId ??
    deduplicationResult.uniqueFindings[0]?.repoId ??
    "unknown-repo";

  const issues: DatabaseReadyIssue[] = [];
  const occurrences: DatabaseReadyOccurrence[] = [];

  for (let i = 0; i < deduplicationResult.issues.length; i++) {
    const issue = deduplicationResult.issues[i];
    const rep =
      deduplicationResult.uniqueFindings[i]?.issueFingerprint ===
        issue.fingerprint &&
      deduplicationResult.uniqueFindings[i]?.repoId === issue.repoId
        ? deduplicationResult.uniqueFindings[i]
        : deduplicationResult.uniqueFindings.find(
            (f) =>
              f.repoId === issue.repoId &&
              f.issueFingerprint === issue.fingerprint
          );

    issues.push(toDatabaseReadyIssue(issue, rep));
    for (const occ of issue.occurrences) {
      occurrences.push(toDatabaseReadyOccurrence(issue, occ));
    }
  }

  return {
    schemaVersion: "rs-db-v1",
    fingerprintVersion:
      options.fingerprintVersion ?? FINGERPRINT_SCHEMA_VERSION,
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    repoId: primaryRepoId,
    summary,
    issues,
    occurrences,
  };
}

/**
 * Atomically writes `DatabaseReadyOutput` to `database-ready-findings.json`.
 */
export async function writeDatabaseReadyOutput(
  outputPath: string = DEFAULT_DATABASE_READY_OUTPUT_PATH,
  output: DatabaseReadyOutput
): Promise<string> {
  const resolved = path.resolve(outputPath);
  const dir = path.dirname(resolved);
  await fs.mkdir(dir, { recursive: true });

  const randomSuffix = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const tempPath = `${resolved}.${randomSuffix}.db.tmp`;
  const jsonContent = `${JSON.stringify(output, null, 2)}\n`;

  try {
    await fs.writeFile(tempPath, jsonContent, "utf8");
    await fs.rename(tempPath, resolved);
    return outputPath;
  } catch (err) {
    try {
      await fs.unlink(tempPath);
    } catch {
      // Ignore cleanup failure so original error surfaces
    }
    throw err;
  }
}
