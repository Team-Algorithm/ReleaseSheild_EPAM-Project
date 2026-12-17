import { readFile } from "node:fs/promises";
import path from "node:path";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  deduplicateWithStats,
  type DeduplicatedIssue,
  type FingerprintedFinding,
} from "../Deduplication/deduplicate.js";
import type { IssueRecord, ToolResult } from "../types.js";
import { sanitizeEvidenceForDb } from "./evidence-sanitizer.js";
import { authenticateAndResolveContext } from "./authentication.js";
import {
  createAuthenticatedSupabaseClient,
  getSupabaseConfig,
  isDummySupabaseConfig,
} from "./supabase-client.js";
import type {
  DeduplicatedJsonShape,
  PersistDeduplicatedInput,
  PersistenceAdapter,
  PersistenceResult,
} from "./types.js";

function toPositiveIntOrNull(value: number | null | undefined): number | null {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
    return null;
  }
  return value;
}

function computeScanStatus(
  toolResults: ToolResult[]
): "completed" | "partial" | "failed" {
  if (toolResults.length === 0) {
    return "completed";
  }
  const anyDone = toolResults.some((t) => t.status === "done");
  const anyFailed = toolResults.some((t) => t.status === "failed");

  if (anyDone && anyFailed) return "partial";
  if (anyDone) return "completed";
  return "failed";
}

/**
 * Reads real deduplicated issues from deduplicated-findings.json after it is created.
 * Supports both FingerprintedFinding[] (written by writeDeduplicatedFindings)
 * and full DeduplicationResult ({ issues: DeduplicatedIssue[] }).
 */
export async function readIssuesFromDeduplicatedFile(
  deduplicatedFilePath: string
): Promise<DeduplicatedIssue[]> {
  const resolved = path.resolve(deduplicatedFilePath);
  const raw = await readFile(resolved, "utf8");
  const parsed = JSON.parse(raw) as DeduplicatedJsonShape;

  if (Array.isArray(parsed)) {
    return deduplicateWithStats(parsed as FingerprintedFinding[]).issues;
  }

  if (parsed && typeof parsed === "object") {
    if (Array.isArray(parsed.issues)) {
      return parsed.issues;
    }
    if (Array.isArray(parsed.uniqueFindings)) {
      return deduplicateWithStats(parsed.uniqueFindings).issues;
    }
  }

  return [];
}

export class SupabasePersistenceAdapter implements PersistenceAdapter {
  private readonly clientFactory?: (
    targetPath: string
  ) => { client: SupabaseClient; isDummy: boolean };

  constructor(
    clientFactory?: (
      targetPath: string
    ) => { client: SupabaseClient; isDummy: boolean }
  ) {
    this.clientFactory = clientFactory;
  }

  async persistFromDeduplicatedFile(
    input: PersistDeduplicatedInput
  ): Promise<PersistenceResult> {
    const config = getSupabaseConfig(input.targetPath);

    let client: SupabaseClient;
    if (this.clientFactory) {
      const created = this.clientFactory(input.targetPath);
      if (created.isDummy) {
        return {
          persisted: false,
          skipped: true,
          issuesUpserted: 0,
          occurrencesInserted: 0,
          error: "Supabase URL/Key not configured (using dummy placeholders)",
        };
      }
      client = created.client;
    } else {
      if (isDummySupabaseConfig(config)) {
        return {
          persisted: false,
          skipped: true,
          issuesUpserted: 0,
          occurrencesInserted: 0,
          error: "Supabase URL/Key not configured (using dummy placeholders)",
        };
      }
      client = createAuthenticatedSupabaseClient(config);
    }

    // Resolve repository, user, and organization
    if (!input.organizationName || !input.userName) {
      return {
        persisted: false,
        skipped: true,
        issuesUpserted: 0,
        occurrencesInserted: 0,
        error: "Organization name and user name are required to persist scan findings. Run /scan <repo> <organization> <user>",
      };
    }

    let repositoryId: string;
    let userId: string;

    try {
      const authCtx = await authenticateAndResolveContext(client, {
        organizationName: input.organizationName,
        userName: input.userName,
        targetPath: input.targetPath,
      });
      if (!authCtx.allowed) {
        return {
          persisted: false,
          issuesUpserted: 0,
          occurrencesInserted: 0,
          error: authCtx.message ?? "User not authorized for this organization scan",
        };
      }
      repositoryId = authCtx.repositoryId;
      userId = authCtx.userId;
    } catch (authErr) {
      return {
        persisted: false,
        issuesUpserted: 0,
        occurrencesInserted: 0,
        error: authErr instanceof Error ? authErr.message : String(authErr),
      };
    }

    // Read real scan findings from deduplicated-findings.json
    const issues =
      input.issuesOverride ??
      (await readIssuesFromDeduplicatedFile(input.deduplicatedFilePath));

    const scanStatus = computeScanStatus(input.toolResults);

    // 1. Insert scan row in security.scans
    const { data: scanRow, error: scanError } = await client
      .schema("security")
      .from("scans")
      .insert({
        repository_id: repositoryId,
        user_id: userId,
        commit_sha: config.commitSha,
        branch_name: config.branchName,
        status: "running",
      })
      .select("id")
      .single();

    if (scanError || !scanRow?.id) {
      return {
        persisted: false,
        issuesUpserted: 0,
        occurrencesInserted: 0,
        error: scanError?.message ?? "Failed to create scan record in security.scans",
      };
    }

    const scanId = String(scanRow.id);
    let issuesUpserted = 0;
    let occurrencesInserted = 0;

    // 2. Upsert each deduplicated issue into security.issues and insert occurrences
    for (const issue of issues) {
      const { data: existingIssue } = await client
        .schema("security")
        .from("issues")
        .select("id, status")
        .eq("repository_id", repositoryId)
        .eq("fingerprint", issue.fingerprint)
        .maybeSingle();

      let issueId: string;

      if (existingIssue?.id) {
        const nextStatus =
          existingIssue.status === "fixed" ? "reopened" : existingIssue.status;
        const { error: updateErr } = await client
          .schema("security")
          .from("issues")
          .update({
            severity: issue.severity,
            status: nextStatus,
            last_seen_at: new Date().toISOString(),
          })
          .eq("id", existingIssue.id);

        if (updateErr) {
          return {
            persisted: false,
            scanId,
            issuesUpserted,
            occurrencesInserted,
            error: updateErr.message,
          };
        }
        issueId = String(existingIssue.id);
      } else {
        const { data: insertedIssue, error: insertErr } = await client
          .schema("security")
          .from("issues")
          .insert({
            repository_id: repositoryId,
            fingerprint: issue.fingerprint,
            title: issue.title,
            severity: issue.severity,
          })
          .select("id")
          .single();

        if (insertErr || !insertedIssue?.id) {
          return {
            persisted: false,
            scanId,
            issuesUpserted,
            occurrencesInserted,
            error: insertErr?.message ?? "Failed to insert into security.issues",
          };
        }
        issueId = String(insertedIssue.id);
      }

      issuesUpserted++;

      if (issue.occurrences.length > 0) {
        const occurrenceRows = issue.occurrences.map((occ) => ({
          issue_id: issueId,
          scan_id: scanId,
          scanner: occ.scanner,
          rule_id: occ.ruleId,
          file_path: occ.filePath,
          start_line: toPositiveIntOrNull(occ.startLine),
          end_line: toPositiveIntOrNull(occ.endLine),
          start_column: toPositiveIntOrNull(occ.startColumn),
          end_column: toPositiveIntOrNull(occ.endColumn),
          severity: occ.severity,
          code_fingerprint: occ.codeFingerprint,
          evidence: sanitizeEvidenceForDb(occ.scanner, occ.evidence),
        }));

        const { error: occErr } = await client
          .schema("security")
          .from("issue_occurrences")
          .insert(occurrenceRows);

        if (occErr) {
          return {
            persisted: false,
            scanId,
            issuesUpserted,
            occurrencesInserted,
            error: occErr.message,
          };
        }
        occurrencesInserted += occurrenceRows.length;
      }
    }

    // 3. Mark scan completed / partial
    const { error: finalizeErr } = await client
      .schema("security")
      .from("scans")
      .update({
        status: scanStatus,
        completed_at: new Date().toISOString(),
      })
      .eq("id", scanId);

    if (finalizeErr) {
      return {
        persisted: false,
        scanId,
        issuesUpserted,
        occurrencesInserted,
        error: finalizeErr.message,
      };
    }

    return {
      persisted: true,
      scanId,
      issuesUpserted,
      occurrencesInserted,
    };
  }

  /**
   * Fetches a single issue and its latest occurrence from Supabase (`security.issues`
   * + `security.issue_occurrences`) by issue ID or fingerprint.
   * Throws an Error when the database is unconfigured or unreachable so callers abort early.
   */
  async getIssueById(
    issueId: string,
    targetPath: string = process.cwd()
  ): Promise<IssueRecord | null> {
    const trimmedId = issueId.trim();
    if (!trimmedId) {
      throw new Error("An issueId is required.");
    }

    const config = getSupabaseConfig(targetPath);
    let client: SupabaseClient;

    if (this.clientFactory) {
      const created = this.clientFactory(targetPath);
      if (created.isDummy) {
        throw new Error(
          "Database is unreachable: Supabase URL/Key not configured (using dummy placeholders)."
        );
      }
      client = created.client;
    } else {
      if (isDummySupabaseConfig(config)) {
        throw new Error(
          "Database is unreachable: Supabase URL/Key not configured (using dummy placeholders)."
        );
      }
      client = createAuthenticatedSupabaseClient(config);
    }

    const isUuid =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        trimmedId
      );

    const issueQuery = client
      .schema("security")
      .from("issues")
      .select("id, fingerprint, title, severity");

    const { data: issueRow, error: issueErr } = isUuid
      ? await issueQuery.eq("id", trimmedId).maybeSingle()
      : await issueQuery.eq("fingerprint", trimmedId).maybeSingle();

    if (issueErr) {
      throw new Error(`Database error while fetching issue: ${issueErr.message}`);
    }

    if (!issueRow) {
      return null;
    }

    const { data: occRows, error: occErr } = await client
      .schema("security")
      .from("issue_occurrences")
      .select("scanner, rule_id, file_path, start_line, end_line, evidence")
      .eq("issue_id", issueRow.id)
      .order("created_at", { ascending: false })
      .limit(5);

    if (occErr) {
      throw new Error(
        `Database error while fetching occurrences for issue ${issueRow.id}: ${occErr.message}`
      );
    }

    const occurrences = (occRows ?? []).map((row) => ({
      scanner: typeof row.scanner === "string" ? row.scanner : undefined,
      rule_id: typeof row.rule_id === "string" ? row.rule_id : null,
      file_path: typeof row.file_path === "string" ? row.file_path : undefined,
      start_line:
        typeof row.start_line === "number" ? row.start_line : null,
      end_line: typeof row.end_line === "number" ? row.end_line : null,
      evidence:
        row.evidence && typeof row.evidence === "object"
          ? (row.evidence as { message?: string })
          : null,
    }));

    return {
      id: String(issueRow.id),
      issueId: String(issueRow.id),
      fingerprint:
        typeof issueRow.fingerprint === "string"
          ? issueRow.fingerprint
          : undefined,
      title: typeof issueRow.title === "string" ? issueRow.title : undefined,
      severity:
        typeof issueRow.severity === "string" ? issueRow.severity : undefined,
      ...(occurrences[0] ?? {}),
      occurrences,
    };
  }
}

export const defaultPersistenceAdapter = new SupabasePersistenceAdapter();

export async function fetchIssueById(
  issueId: string,
  targetPath?: string
): Promise<IssueRecord | null> {
  return defaultPersistenceAdapter.getIssueById(issueId, targetPath);
}
