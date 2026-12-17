import type { SupabaseClient } from "@supabase/supabase-js";
import type {
  ArtifactReference,
  PatchProposal,
  VerificationGateResult,
  VerificationResult,
} from "../types.js";
import {
  createAuthenticatedSupabaseClient,
  getSupabaseConfig,
  isDummySupabaseConfig,
} from "./supabase-client.js";
import {
  HIGH_ENTROPY_THRESHOLD,
  ISSUE_ENTROPY_MIN_LENGTH,
  redactText,
} from "../Remediation/redactor.js";

export interface RemediationAuditInput {
  issueId: string;
  repositoryId?: string;
  idempotencyKey: string;
  correlationId: string;
  proposal: PatchProposal;
  verification?: VerificationResult;
  artifactRefs?: ArtifactReference[];
  fallbackUsed?: boolean;
  targetPath?: string;
}

export interface RemediationPersistenceResult {
  persisted: boolean;
  jobId?: string;
  attemptId?: string;
  patchId?: string;
  warning?: string;
}

function sanitizeText(value: string): string {
  return redactText(value, {
    minEntropyLength: ISSUE_ENTROPY_MIN_LENGTH,
    entropyThreshold: HIGH_ENTROPY_THRESHOLD,
    highEntropyPlaceholder: "[REDACTED_HIGH_ENTROPY_SECRET]",
  }).redactedText;
}

/**
 * Persists remediation jobs, attempts, patches, independent gate validation_runs,
 * and sanitized audit events into the Sprint 3 schema without overwriting security.issues.status.
 */
export class RemediationRepository {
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

  private resolveClient(targetPath: string): SupabaseClient | null {
    if (this.clientFactory) {
      const created = this.clientFactory(targetPath);
      return created.isDummy ? null : created.client;
    }
    const config = getSupabaseConfig(targetPath);
    if (isDummySupabaseConfig(config)) {
      return null;
    }
    return createAuthenticatedSupabaseClient(config);
  }

  async checkReadiness(
    targetPath: string = process.cwd()
  ): Promise<{ ready: boolean; reason?: string }> {
    const client = this.resolveClient(targetPath);
    if (!client) {
      return {
        ready: false,
        reason: "Supabase URL/Key not configured (using dummy placeholders).",
      };
    }
    try {
      const { error } = await client
        .schema("security")
        .from("issues")
        .select("id")
        .limit(1);
      if (error) {
        return { ready: false, reason: error.message };
      }
      return { ready: true };
    } catch (err) {
      return {
        ready: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  /**
   * Idempotently records remediation job, attempt, patch proposal, 4 gate runs,
   * and audit event. Never throws away completed verification results if DB fails:
   * returns { persisted: false, warning } cleanly.
   */
  async persistRemediationOutcome(
    input: RemediationAuditInput
  ): Promise<RemediationPersistenceResult> {
    const targetPath = input.targetPath ?? process.cwd();
    const client = this.resolveClient(targetPath);
    if (!client) {
      return {
        persisted: false,
        warning:
          "Database persistence skipped: Supabase URL/Key not configured.",
      };
    }

    try {
      // Resolve repository_id from issue if omitted
      let repositoryId = input.repositoryId;
      if (!repositoryId) {
        const { data: issueRow, error: issueErr } = await client
          .schema("security")
          .from("issues")
          .select("repository_id")
          .eq("id", input.issueId)
          .maybeSingle();

        if (issueErr || !issueRow?.repository_id) {
          return {
            persisted: false,
            warning:
              issueErr?.message ??
              `Could not resolve repository_id for issue "${input.issueId}".`,
          };
        }
        repositoryId = String(issueRow.repository_id);
      }

      const jobStatus = input.verification
        ? input.verification.status === "verified_safe" ||
          input.verification.status === "verified_local"
          ? "completed"
          : "failed"
        : "completed";

      // 1. Upsert job idempotently by idempotency_key
      const { data: jobRow, error: jobErr } = await client
        .schema("security")
        .from("remediation_jobs")
        .upsert(
          {
            issue_id: input.issueId,
            repository_id: repositoryId,
            idempotency_key: input.idempotencyKey,
            status: jobStatus,
            updated_at: new Date().toISOString(),
          },
          { onConflict: "idempotency_key" }
        )
        .select("id")
        .single();

      if (jobErr || !jobRow?.id) {
        return {
          persisted: false,
          warning: jobErr?.message ?? "Failed to upsert security.remediation_jobs.",
        };
      }
      const jobId = String(jobRow.id);

      // 2. Upsert attempt #1 idempotently per (job_id, attempt_number)
      const attemptStatus = input.verification ? "verified" : "proposed";
      const { data: attemptRow, error: attemptErr } = await client
        .schema("security")
        .from("remediation_attempts")
        .upsert(
          {
            job_id: jobId,
            attempt_number: 1,
            correlation_id: input.correlationId,
            provider_used: input.proposal.providerUsed,
            model_used: input.proposal.modelUsed ?? null,
            is_mock: Boolean(input.proposal.isMock),
            fallback_used: Boolean(input.fallbackUsed),
            status: attemptStatus,
          },
          { onConflict: "job_id,attempt_number" }
        )
        .select("id")
        .single();

      if (attemptErr || !attemptRow?.id) {
        return {
          persisted: false,
          jobId,
          warning:
            attemptErr?.message ?? "Failed to upsert security.remediation_attempts.",
        };
      }
      const attemptId = String(attemptRow.id);

      // 3. Upsert sanitized patch proposal (verification_status kept separate from security.issues.status!)
      const primaryRef = input.artifactRefs?.[0]?.artifactId ?? null;
      const { data: patchRow, error: patchErr } = await client
        .schema("security")
        .from("remediation_patches")
        .upsert(
          {
            attempt_id: attemptId,
            issue_id: input.issueId,
            unified_diff: sanitizeText(input.proposal.unifiedDiff),
            rationale: sanitizeText(input.proposal.rationale),
            confidence: input.proposal.confidence,
            risk_level: input.proposal.riskLevel ?? null,
            artifact_ref: primaryRef,
            verification_status: input.verification?.status ?? "not_verified",
          },
          { onConflict: "attempt_id" }
        )
        .select("id")
        .single();

      if (patchErr || !patchRow?.id) {
        return {
          persisted: false,
          jobId,
          attemptId,
          warning:
            patchErr?.message ?? "Failed to upsert security.remediation_patches.",
        };
      }
      const patchId = String(patchRow.id);

      // 4. Persist all 4 independent validation gates
      if (input.verification) {
        const gates: VerificationGateResult[] = [
          input.verification.patchGate,
          input.verification.rescanGate,
          input.verification.buildGate,
          input.verification.testGate,
        ];
        const gateRows = gates.map((g) => ({
          patch_id: patchId,
          gate: g.gate,
          status: g.status,
          exit_code: g.exitCode,
          duration_ms: g.durationMs,
          sandbox_mode: input.verification!.sandboxMode,
          scan_scope: input.verification!.scanScope,
          failure_reason: g.failureReason ? sanitizeText(g.failureReason) : null,
          evidence_ref: g.evidenceRef ?? primaryRef,
          sanitized_logs: g.sanitizedLogs.map(sanitizeText),
        }));

        const { error: gateErr } = await client
          .schema("security")
          .from("validation_runs")
          .upsert(gateRows, { onConflict: "patch_id,gate" });

        if (gateErr) {
          return {
            persisted: false,
            jobId,
            attemptId,
            patchId,
            warning: gateErr.message,
          };
        }
      }

      // 5. Append sanitized audit event
      await client.schema("security").from("remediation_events").insert({
        job_id: jobId,
        attempt_id: attemptId,
        event_type: input.verification
          ? `verification.${input.verification.status}`
          : "patch.proposed",
        payload: {
          correlationId: input.correlationId,
          providerUsed: input.proposal.providerUsed,
          isMock: Boolean(input.proposal.isMock),
          artifactRefs: (input.artifactRefs ?? []).map((r) => r.artifactId),
        },
      });

      return { persisted: true, jobId, attemptId, patchId };
    } catch (err) {
      return {
        persisted: false,
        warning: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

export const defaultRemediationRepository = new RemediationRepository();
