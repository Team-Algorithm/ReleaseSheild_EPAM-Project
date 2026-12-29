import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  GITLEAKS_HARD_BLOCK_MESSAGE,
  HIGH_ENTROPY_THRESHOLD,
  ISSUE_ENTROPY_MIN_LENGTH,
  LocalPrivateArtifactStore,
  LLMProviderError,
  PatchValidationError,
  RedactionBlockedError,
  assertSafeDiffRelativePath,
  buildAndValidatePatch,
  generateRawFix,
  redactSourceContent,
  redactText,
  type IssueRecord,
  type LLMProviderMode,
  type PatchProposal,
} from '@releaseshield/core';
import { pool } from '../db/pool.js';
import { decryptToken } from '../utils/crypto.js';

const MAX_REMOTE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB cap for single-file GitHub fetch

export class RemediationServiceError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'RemediationServiceError';
  }
}

interface AuthorizedOccurrence {
  occurrenceId: string;
  issueId: string;
  repositoryId: string;
  organisationId: string | null;
  ownerName: string;
  repoName: string;
  isPrivate: boolean;
  commitHash: string;
  branchName: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  ruleId: string;
  title: string;
  message: string | null;
  crossScanFingerprint: string | null;
  scanner: string;
  userRole: string;
}

export interface AiSuggestionResponse {
  status: 'not_generated' | 'proposed' | 'verified' | 'approved';
  cached: boolean;
  occurrence_id: string;
  issue_id: string;
  patch_id?: string;
  unified_diff?: string;
  rationale?: string;
  confidence?: number;
  risk_level?: string | null;
  verification_status?: string;
  human_approved?: boolean;
  provider_used?: string;
  model_used?: string | null;
  is_mock?: boolean;
  artifact_ref?: string | null;
  redactions_applied?: Array<{ type: string; count: number }>;
  validation_runs?: Array<{
    gate: string;
    status: string;
    exit_code: number | null;
    duration_ms: number;
    failure_reason: string | null;
  }>;
  pr_number?: number | null;
  pr_url?: string | null;
  pr_branch?: string | null;
  pr_head_sha?: string | null;
  created_at?: string;
  applied_at?: string | null;
}

function sanitizeDbText(value: string): string {
  return redactText(value, {
    minEntropyLength: ISSUE_ENTROPY_MIN_LENGTH,
    entropyThreshold: HIGH_ENTROPY_THRESHOLD,
    highEntropyPlaceholder: '[REDACTED_HIGH_ENTROPY_SECRET]',
  }).redactedText;
}

async function authorizeAndLoadOccurrence(
  userId: string,
  occurrenceId: string,
): Promise<AuthorizedOccurrence> {
  const occRes = await pool.query<{
    occurrence_id: string;
    issue_id: string;
    repository_id: string;
    organisation_id: string | null;
    owner_name: string;
    repo_name: string;
    is_private: boolean;
    commit_hash: string;
    branch_name: string;
    file_path: string;
    start_line: number | null;
    end_line: number | null;
    normalized_rule_id: string;
    title: string;
    message: string | null;
    cross_scan_fingerprint: string | null;
    tool_name: string | null;
  }>(
    `SELECT io.occurrence_id, io.issue_id, i.repository_id, r.organisation_id,
            r.owner_name, r.name AS repo_name, r.is_private,
            s.commit_hash, s.branch_name,
            io.file_path, io.start_line, io.end_line,
            i.normalized_rule_id, io.title, io.message, io.cross_scan_fingerprint,
            sc.tool_name
     FROM issue_occurrences io
     JOIN issues i ON i.id = io.issue_id
     JOIN scans s ON s.scan_id = io.scan_id
     JOIN repositories r ON r.repository_id = i.repository_id
     LEFT JOIN scanners sc ON sc.occurrence_id = io.occurrence_id
     WHERE io.occurrence_id = $1
     ORDER BY sc.scanner_id ASC
     LIMIT 1`,
    [occurrenceId],
  );

  if ((occRes.rowCount ?? 0) === 0) {
    throw new RemediationServiceError(404, 'OCCURRENCE_NOT_FOUND', 'Finding occurrence not found');
  }

  const row = occRes.rows[0];

  const permRes = await pool.query<{ repo_role: string | null; is_org_owner: boolean }>(
    `SELECT
       (SELECT role FROM repo_permissions WHERE user_id = $1 AND repository_id = $2 LIMIT 1) AS repo_role,
       ($3::uuid IS NOT NULL AND EXISTS (
         SELECT 1 FROM org_memberships
         WHERE user_id = $1 AND organisation_id = $3 AND role = 'owner'
       )) AS is_org_owner`,
    [userId, row.repository_id, row.organisation_id],
  );

  const perm = permRes.rows[0];
  const hasAccess = Boolean(perm?.repo_role || perm?.is_org_owner);
  if (!hasAccess) {
    throw new RemediationServiceError(
      403,
      'FORBIDDEN',
      'You do not have permission to access remediation for this repository',
    );
  }

  return {
    occurrenceId: row.occurrence_id,
    issueId: row.issue_id,
    repositoryId: row.repository_id,
    organisationId: row.organisation_id,
    ownerName: row.owner_name,
    repoName: row.repo_name,
    isPrivate: row.is_private,
    commitHash: row.commit_hash,
    branchName: row.branch_name,
    filePath: row.file_path,
    startLine: row.start_line,
    endLine: row.end_line,
    ruleId: row.normalized_rule_id,
    title: row.title,
    message: row.message,
    crossScanFingerprint: row.cross_scan_fingerprint,
    scanner: (row.tool_name || 'semgrep').toLowerCase(),
    userRole: perm.is_org_owner ? 'owner' : (perm.repo_role ?? 'read'),
  };
}

async function lookupCachedPatch(
  issueId: string,
  occurrenceId: string,
  crossScanFingerprint: string | null,
): Promise<AiSuggestionResponse | null> {
  const patchRes = await pool.query<{
    id: string;
    issue_id: string;
    unified_diff: string;
    rationale: string;
    confidence: string | number;
    risk_level: string | null;
    artifact_ref: string | null;
    verification_status: string;
    human_approved: boolean;
    applied_at: string | null;
    created_at: string;
    pr_number: number | null;
    pr_url: string | null;
    pr_branch: string | null;
    pr_head_sha: string | null;
    provider_used: string;
    model_used: string | null;
    is_mock: boolean;
  }>(
    `SELECT rp.id, rp.issue_id, rp.unified_diff, rp.rationale, rp.confidence,
            rp.risk_level, rp.artifact_ref, rp.verification_status,
            rp.human_approved, rp.applied_at, rp.created_at,
            rp.pr_number, rp.pr_url, rp.pr_branch, rp.pr_head_sha,
            ra.provider_used, ra.model_used, ra.is_mock
     FROM remediation_patches rp
     JOIN remediation_attempts ra ON ra.id = rp.attempt_id
     WHERE (
       rp.issue_id = $1
       OR ($2::text IS NOT NULL AND rp.issue_id IN (
         SELECT issue_id FROM issue_occurrences WHERE cross_scan_fingerprint = $2
       ))
     )
       AND rp.verification_status <> 'verification_failed'
     ORDER BY rp.created_at DESC
     LIMIT 1`,
    [issueId, crossScanFingerprint],
  );

  if ((patchRes.rowCount ?? 0) === 0) {
    return null;
  }

  const p = patchRes.rows[0];
  const runsRes = await pool.query<{
    gate: string;
    status: string;
    exit_code: number | null;
    duration_ms: number;
    failure_reason: string | null;
  }>(
    `SELECT gate, status, exit_code, duration_ms, failure_reason
     FROM validation_runs
     WHERE patch_id = $1
     ORDER BY created_at ASC`,
    [p.id],
  );

  return {
    status:
      p.verification_status === 'verified_safe' || p.verification_status === 'verified_local'
        ? 'verified'
        : p.human_approved
          ? 'approved'
          : 'proposed',
    cached: true,
    occurrence_id: occurrenceId,
    issue_id: p.issue_id,
    patch_id: p.id,
    unified_diff: p.unified_diff,
    rationale: p.rationale,
    confidence: Number(p.confidence),
    risk_level: p.risk_level,
    verification_status: p.verification_status,
    human_approved: p.human_approved,
    provider_used: p.provider_used,
    model_used: p.model_used,
    is_mock: p.is_mock,
    artifact_ref: p.artifact_ref,
    validation_runs: runsRes.rows,
    pr_number: p.pr_number,
    pr_url: p.pr_url,
    pr_branch: p.pr_branch,
    pr_head_sha: p.pr_head_sha,
    created_at: p.created_at,
    applied_at: p.applied_at,
  };
}

async function fetchSingleFileFromGitHub(params: {
  userId: string;
  owner: string;
  repo: string;
  filePath: string;
  commitHash: string;
  isPrivate: boolean;
  fetchFn?: typeof fetch;
}): Promise<string> {
  const safePath = assertSafeDiffRelativePath(params.filePath.replace(/\\/g, '/'));
  const userRes = await pool.query<{ encrypted_github_token: string | null }>(
    `SELECT encrypted_github_token FROM users WHERE user_id = $1`,
    [params.userId],
  );

  const encrypted = userRes.rows[0]?.encrypted_github_token;
  let token: string | null = null;
  if (encrypted) {
    token = decryptToken(encrypted);
  } else if (params.isPrivate) {
    throw new RemediationServiceError(
      401,
      'GITHUB_TOKEN_MISSING',
      'GitHub OAuth token is required to fetch source code from a private repository',
    );
  }

  const encodedPath = safePath.split('/').map(encodeURIComponent).join('/');
  const ref =
    params.commitHash && params.commitHash !== 'unknown'
      ? `?ref=${encodeURIComponent(params.commitHash)}`
      : '';
  const url = `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/contents/${encodedPath}${ref}`;

  const fetchImpl = params.fetchFn ?? fetch;
  const res = await fetchImpl(url, {
    headers: {
      Accept: 'application/vnd.github.raw+json',
      'User-Agent': 'ReleaseShield-Backend',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });

  if (!res.ok) {
    throw new RemediationServiceError(
      res.status === 404 ? 404 : 502,
      'GITHUB_FETCH_FAILED',
      `Failed to fetch "${safePath}" from GitHub (HTTP ${res.status})`,
    );
  }

  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_REMOTE_FILE_BYTES) {
    throw new RemediationServiceError(
      413,
      'SOURCE_FILE_TOO_LARGE',
      `Target file "${safePath}" exceeds ${MAX_REMOTE_FILE_BYTES} bytes limit`,
    );
  }

  return text;
}

export async function getCachedAiSuggestion(
  userId: string,
  occurrenceId: string,
): Promise<AiSuggestionResponse> {
  const occ = await authorizeAndLoadOccurrence(userId, occurrenceId);

  if (occ.scanner === 'gitleaks') {
    throw new RemediationServiceError(422, 'REDACTION_BLOCKED', GITLEAKS_HARD_BLOCK_MESSAGE);
  }

  const cached = await lookupCachedPatch(occ.issueId, occ.occurrenceId, occ.crossScanFingerprint);
  if (cached) {
    return cached;
  }

  return {
    status: 'not_generated',
    cached: false,
    occurrence_id: occ.occurrenceId,
    issue_id: occ.issueId,
  };
}

export interface GenerateAiSuggestionOptions {
  mode?: LLMProviderMode;
  fallbackToLocal?: boolean;
  force?: boolean;
  sourceContentOverride?: string;
  fetchFn?: typeof fetch;
}

export async function generateAiSuggestionForOccurrence(
  userId: string,
  occurrenceId: string,
  options: GenerateAiSuggestionOptions = {},
): Promise<AiSuggestionResponse> {
  const occ = await authorizeAndLoadOccurrence(userId, occurrenceId);

  if (occ.scanner === 'gitleaks') {
    throw new RemediationServiceError(422, 'REDACTION_BLOCKED', GITLEAKS_HARD_BLOCK_MESSAGE);
  }

  if (!options.force) {
    const cached = await lookupCachedPatch(occ.issueId, occ.occurrenceId, occ.crossScanFingerprint);
    if (cached) {
      return cached;
    }
  }

  const sourceContent =
    options.sourceContentOverride ??
    (await fetchSingleFileFromGitHub({
      userId,
      owner: occ.ownerName,
      repo: occ.repoName,
      filePath: occ.filePath,
      commitHash: occ.commitHash,
      isPrivate: occ.isPrivate,
      fetchFn: options.fetchFn,
    }));

  const issueRecord: IssueRecord = {
    id: occ.issueId,
    issueId: occ.issueId,
    scanner: occ.scanner,
    ruleId: occ.ruleId,
    filePath: occ.filePath,
    startLine: occ.startLine,
    endLine: occ.endLine,
    message: occ.message ?? occ.title,
  };

  let ctx;
  try {
    ctx = redactSourceContent(issueRecord, sourceContent);
  } catch (err) {
    if (err instanceof RedactionBlockedError) {
      throw new RemediationServiceError(422, 'REDACTION_BLOCKED', err.message);
    }
    throw err;
  }

  const mode: LLMProviderMode = options.mode ?? 'cloud';
  let rawFix;
  try {
    rawFix = await generateRawFix(ctx, {
      mode,
      fallbackToLocal: Boolean(options.fallbackToLocal),
    });
  } catch (err) {
    if (err instanceof LLMProviderError) {
      const status =
        err.code === 'PROVIDER_CONFIG_MISSING'
          ? 503
          : err.code === 'PROVIDER_TIMEOUT'
            ? 504
            : 502;
      throw new RemediationServiceError(status, err.code, err.message);
    }
    throw err;
  }

  // Validate unified diff against a minimal 1-file temp repo (fast <50ms check)
  const tempRepo = await mkdtemp(path.join(tmpdir(), 'releaseshield-be-check-'));
  let validated: PatchProposal;
  try {
    const safeRel = assertSafeDiffRelativePath(occ.filePath.replace(/\\/g, '/'));
    const targetFile = path.join(tempRepo, safeRel);
    await mkdir(path.dirname(targetFile), { recursive: true });
    await writeFile(targetFile, sourceContent, 'utf8');

    validated = await buildAndValidatePatch(
      ctx,
      {
        rawText: rawFix.rawText,
        providerUsed: rawFix.providerUsed,
        modelUsed: rawFix.modelUsed,
        isMock: rawFix.isMock,
        correlationId: rawFix.correlationId,
      },
      tempRepo,
    );
  } catch (err) {
    if (err instanceof PatchValidationError) {
      throw new RemediationServiceError(422, err.code, err.message);
    }
    throw err;
  } finally {
    await rm(tempRepo, { recursive: true, force: true });
  }

  const store = new LocalPrivateArtifactStore();
  const artifact = await store.putSanitizedJson('patch_proposal', validated);

  const sanitizedDiff = sanitizeDbText(validated.unifiedDiff);
  const sanitizedRationale = sanitizeDbText(validated.rationale);
  const idempotencyKey = `fix_${occ.issueId}_${rawFix.correlationId}`;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const jobRes = await client.query<{ id: string }>(
      `INSERT INTO remediation_jobs (issue_id, repository_id, requested_by, idempotency_key, status)
       VALUES ($1, $2, $3, $4, 'completed')
       ON CONFLICT (idempotency_key)
       DO UPDATE SET status = EXCLUDED.status, updated_at = NOW()
       RETURNING id`,
      [occ.issueId, occ.repositoryId, userId, idempotencyKey],
    );
    const jobId = jobRes.rows[0].id;

    const attemptRes = await client.query<{ id: string }>(
      `INSERT INTO remediation_attempts (
         job_id, attempt_number, correlation_id, provider_used, model_used,
         is_mock, fallback_used, status
       )
       VALUES ($1, 1, $2, $3, $4, $5, $6, 'proposed')
       ON CONFLICT (job_id, attempt_number)
       DO UPDATE SET correlation_id = EXCLUDED.correlation_id,
                     provider_used = EXCLUDED.provider_used,
                     model_used = EXCLUDED.model_used,
                     is_mock = EXCLUDED.is_mock,
                     fallback_used = EXCLUDED.fallback_used,
                     status = EXCLUDED.status
       RETURNING id`,
      [
        jobId,
        rawFix.correlationId,
        validated.providerUsed,
        validated.modelUsed ?? null,
        Boolean(validated.isMock),
        Boolean(rawFix.fallbackUsed),
      ],
    );
    const attemptId = attemptRes.rows[0].id;

    const patchRes = await client.query<{ id: string; created_at: string }>(
      `INSERT INTO remediation_patches (
         attempt_id, issue_id, unified_diff, rationale, confidence,
         risk_level, artifact_ref, verification_status, human_approved
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'not_verified', FALSE)
       ON CONFLICT (attempt_id)
       DO UPDATE SET unified_diff = EXCLUDED.unified_diff,
                     rationale = EXCLUDED.rationale,
                     confidence = EXCLUDED.confidence,
                     risk_level = EXCLUDED.risk_level,
                     artifact_ref = EXCLUDED.artifact_ref
       RETURNING id, created_at`,
      [
        attemptId,
        occ.issueId,
        sanitizedDiff,
        sanitizedRationale,
        validated.confidence,
        validated.riskLevel ?? null,
        artifact.artifactId,
      ],
    );

    await client.query(
      `INSERT INTO remediation_events (job_id, attempt_id, event_type, payload)
       VALUES ($1, $2, 'patch.proposed', $3::jsonb)`,
      [
        jobId,
        attemptId,
        JSON.stringify({
          occurrenceId: occ.occurrenceId,
          correlationId: rawFix.correlationId,
          providerUsed: validated.providerUsed,
          isMock: Boolean(validated.isMock),
          artifactId: artifact.artifactId,
        }),
      ],
    );

    await client.query('COMMIT');

    return {
      status: 'proposed',
      cached: false,
      occurrence_id: occ.occurrenceId,
      issue_id: occ.issueId,
      patch_id: patchRes.rows[0].id,
      unified_diff: sanitizedDiff,
      rationale: sanitizedRationale,
      confidence: validated.confidence,
      risk_level: validated.riskLevel ?? null,
      verification_status: 'not_verified',
      human_approved: false,
      provider_used: validated.providerUsed,
      model_used: validated.modelUsed ?? null,
      is_mock: Boolean(validated.isMock),
      artifact_ref: artifact.artifactId,
      redactions_applied: ctx.redactionsApplied,
      validation_runs: [],
      created_at: patchRes.rows[0].created_at,
      applied_at: null,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function approvePatch(
  userId: string,
  patchId: string,
): Promise<{ patch_id: string; human_approved: boolean; applied_at: string }> {
  const lookupRes = await pool.query<{
    id: string;
    attempt_id: string;
    job_id: string;
    repository_id: string;
    organisation_id: string | null;
  }>(
    `SELECT rp.id, rp.attempt_id, ra.job_id, rj.repository_id, r.organisation_id
     FROM remediation_patches rp
     JOIN remediation_attempts ra ON ra.id = rp.attempt_id
     JOIN remediation_jobs rj ON rj.id = ra.job_id
     JOIN repositories r ON r.repository_id = rj.repository_id
     WHERE rp.id = $1`,
    [patchId],
  );

  if ((lookupRes.rowCount ?? 0) === 0) {
    throw new RemediationServiceError(404, 'PATCH_NOT_FOUND', 'Remediation patch not found');
  }

  const row = lookupRes.rows[0];
  const permRes = await pool.query<{ repo_role: string | null; is_org_owner: boolean }>(
    `SELECT
       (SELECT role FROM repo_permissions WHERE user_id = $1 AND repository_id = $2 LIMIT 1) AS repo_role,
       ($3::uuid IS NOT NULL AND EXISTS (
         SELECT 1 FROM org_memberships
         WHERE user_id = $1 AND organisation_id = $3 AND role = 'owner'
       )) AS is_org_owner`,
    [userId, row.repository_id, row.organisation_id],
  );

  const perm = permRes.rows[0];
  const canApprove =
    Boolean(perm?.is_org_owner) ||
    perm?.repo_role === 'admin' ||
    perm?.repo_role === 'write';

  if (!canApprove) {
    throw new RemediationServiceError(
      403,
      'FORBIDDEN',
      'Write/admin repository access or organization ownership is required to approve patches',
    );
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const updated = await client.query<{ id: string; human_approved: boolean; applied_at: string }>(
      `UPDATE remediation_patches
       SET human_approved = TRUE, applied_at = COALESCE(applied_at, NOW())
       WHERE id = $1
       RETURNING id, human_approved, applied_at`,
      [patchId],
    );

    await client.query(
      `INSERT INTO remediation_events (job_id, attempt_id, event_type, payload)
       VALUES ($1, $2, 'patch.approved', $3::jsonb)`,
      [row.job_id, row.attempt_id, JSON.stringify({ patchId, approvedBy: userId })],
    );

    await client.query('COMMIT');
    return {
      patch_id: updated.rows[0].id,
      human_approved: updated.rows[0].human_approved,
      applied_at: updated.rows[0].applied_at,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export function applyUnifiedDiffInMemory(originalContent: string, unifiedDiff: string): string {
  const usesCrlf = originalContent.includes('\r\n');
  const fileLines = originalContent.replace(/\r\n?/g, '\n').split('\n');
  const diffLines = unifiedDiff.replace(/\r\n?/g, '\n').split('\n');

  const hunkHeaderRe = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/;
  let idx = 0;
  let deltaOffset = 0;

  while (idx < diffLines.length) {
    const match = diffLines[idx].match(hunkHeaderRe);
    if (!match) {
      idx++;
      continue;
    }

    const oldStart = Number(match[1]);
    idx++;

    const oldSeq: string[] = [];
    const newSeq: string[] = [];

    while (idx < diffLines.length && !hunkHeaderRe.test(diffLines[idx])) {
      const line = diffLines[idx];
      if (
        (line === '' && idx === diffLines.length - 1) ||
        line.startsWith('\\ No newline at end of file')
      ) {
        idx++;
        continue;
      }
      if (line.startsWith('--- ') || line.startsWith('+++ ')) {
        break;
      }
      if (line.startsWith(' ')) {
        const text = line.slice(1);
        oldSeq.push(text);
        newSeq.push(text);
      } else if (line.startsWith('-')) {
        oldSeq.push(line.slice(1));
      } else if (line.startsWith('+')) {
        const text = line.slice(1);
        if (/\[REDACTED_[A-Z0-9_]+\]/.test(text)) {
          throw new RemediationServiceError(
            422,
            'REDACTION_PLACEHOLDER_IN_PATCH',
            'Refusing to commit a patch containing [REDACTED_*] placeholders to GitHub',
          );
        }
        newSeq.push(text);
      } else {
        throw new RemediationServiceError(
          422,
          'INVALID_PATCH',
          `Unsupported diff line during in-memory apply: "${line}"`,
        );
      }
      idx++;
    }

    const expectedIdx = Math.max(0, oldStart - 1 + deltaOffset);
    const matchesAt = (startIdx: number): boolean => {
      if (startIdx < 0 || startIdx + oldSeq.length > fileLines.length) return false;
      for (let i = 0; i < oldSeq.length; i++) {
        const fileLine = fileLines[startIdx + i];
        const expected = oldSeq[i];
        if (fileLine === expected) continue;
        if (/\[REDACTED_[A-Z0-9_]+\]/.test(expected) && sanitizeDbText(fileLine) === expected) {
          continue;
        }
        return false;
      }
      return true;
    };

    let applyIdx = -1;
    if (matchesAt(expectedIdx)) {
      applyIdx = expectedIdx;
    } else {
      const candidates: number[] = [];
      for (let d = 1; d <= 5; d++) {
        if (matchesAt(expectedIdx - d)) candidates.push(expectedIdx - d);
        if (matchesAt(expectedIdx + d)) candidates.push(expectedIdx + d);
      }
      if (candidates.length === 1) {
        applyIdx = candidates[0];
      }
    }

    if (applyIdx === -1) {
      throw new RemediationServiceError(
        409,
        'PATCH_CONFLICT',
        `Target file content at line ${oldStart} has changed on GitHub since the scan; regenerate the AI suggestion.`,
      );
    }

    fileLines.splice(applyIdx, oldSeq.length, ...newSeq);
    deltaOffset += newSeq.length - oldSeq.length;
  }

  const joined = fileLines.join('\n');
  return usesCrlf ? joined.replace(/\n/g, '\r\n') : joined;
}

async function githubJsonRequest<T>(
  fetchImpl: typeof fetch,
  url: string,
  token: string | null,
  init: RequestInit = {},
): Promise<T> {
  const res = await fetchImpl(url, {
    ...init,
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'ReleaseShield-Backend',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init.headers ?? {}),
    },
  });

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new RemediationServiceError(
      res.status === 404 ? 404 : res.status === 401 || res.status === 403 ? res.status : 502,
      'GITHUB_API_ERROR',
      `GitHub API request failed (${res.status}): ${text.slice(0, 240)}`,
    );
  }

  return (await res.json()) as T;
}

export interface CreatePrResponse {
  patch_id: string;
  already_exists: boolean;
  pr_number: number;
  pr_url: string;
  pr_branch: string;
  pr_head_sha: string;
  verification_status: string;
}

export async function createPullRequestForPatch(
  userId: string,
  patchId: string,
  options: { draft?: boolean; fetchFn?: typeof fetch } = {},
): Promise<CreatePrResponse> {
  const lookupRes = await pool.query<{
    id: string;
    attempt_id: string;
    job_id: string;
    issue_id: string;
    unified_diff: string;
    rationale: string;
    confidence: string | number;
    human_approved: boolean;
    verification_status: string;
    pr_number: number | null;
    pr_url: string | null;
    pr_branch: string | null;
    pr_head_sha: string | null;
    repository_id: string;
    organisation_id: string | null;
    owner_name: string;
    repo_name: string;
    default_branch: string;
    normalized_rule_id: string;
    file_path: string | null;
    branch_name: string | null;
  }>(
    `SELECT rp.id, rp.attempt_id, ra.job_id, rp.issue_id,
            rp.unified_diff, rp.rationale, rp.confidence,
            rp.human_approved, rp.verification_status,
            rp.pr_number, rp.pr_url, rp.pr_branch, rp.pr_head_sha,
            rj.repository_id, r.organisation_id, r.owner_name, r.name AS repo_name, r.default_branch,
            i.normalized_rule_id,
            io.file_path, s.branch_name
     FROM remediation_patches rp
     JOIN remediation_attempts ra ON ra.id = rp.attempt_id
     JOIN remediation_jobs rj ON rj.id = ra.job_id
     JOIN repositories r ON r.repository_id = rj.repository_id
     JOIN issues i ON i.id = rp.issue_id
     LEFT JOIN issue_occurrences io ON io.issue_id = rp.issue_id
     LEFT JOIN scans s ON s.scan_id = io.scan_id
     WHERE rp.id = $1
     ORDER BY io.created_at DESC NULLS LAST
     LIMIT 1`,
    [patchId],
  );

  if ((lookupRes.rowCount ?? 0) === 0) {
    throw new RemediationServiceError(404, 'PATCH_NOT_FOUND', 'Remediation patch not found');
  }

  const row = lookupRes.rows[0];
  const permRes = await pool.query<{ repo_role: string | null; is_org_owner: boolean }>(
    `SELECT
       (SELECT role FROM repo_permissions WHERE user_id = $1 AND repository_id = $2 LIMIT 1) AS repo_role,
       ($3::uuid IS NOT NULL AND EXISTS (
         SELECT 1 FROM org_memberships
         WHERE user_id = $1 AND organisation_id = $3 AND role = 'owner'
       )) AS is_org_owner`,
    [userId, row.repository_id, row.organisation_id],
  );

  const perm = permRes.rows[0];
  const canCreatePr =
    Boolean(perm?.is_org_owner) || perm?.repo_role === 'admin' || perm?.repo_role === 'write';
  if (!canCreatePr) {
    throw new RemediationServiceError(
      403,
      'FORBIDDEN',
      'Write/admin repository access or organization ownership is required to open a PR',
    );
  }

  if (!row.human_approved) {
    throw new RemediationServiceError(
      409,
      'PATCH_NOT_APPROVED',
      'Patch must be approved by a human reviewer before creating a Pull Request',
    );
  }

  if (row.pr_number && row.pr_url && row.pr_branch && row.pr_head_sha) {
    return {
      patch_id: row.id,
      already_exists: true,
      pr_number: row.pr_number,
      pr_url: row.pr_url,
      pr_branch: row.pr_branch,
      pr_head_sha: row.pr_head_sha,
      verification_status: row.verification_status,
    };
  }

  const userRes = await pool.query<{ encrypted_github_token: string | null }>(
    `SELECT encrypted_github_token FROM users WHERE user_id = $1`,
    [userId],
  );
  const encryptedToken = userRes.rows[0]?.encrypted_github_token;
  if (!encryptedToken) {
    throw new RemediationServiceError(
      401,
      'GITHUB_TOKEN_MISSING',
      'GitHub OAuth token is required to create branches and Pull Requests on GitHub',
    );
  }
  const token = decryptToken(encryptedToken);

  const diffMatch = row.unified_diff.match(/^\+\+\+\s+b\/(.+)$/m);
  const targetRelPath = assertSafeDiffRelativePath(
    (diffMatch?.[1] ?? row.file_path ?? '').trim().replace(/\\/g, '/'),
  );
  const fetchImpl = options.fetchFn ?? fetch;
  const repoBaseUrl = `https://api.github.com/repos/${encodeURIComponent(row.owner_name)}/${encodeURIComponent(row.repo_name)}`;

  const baseBranch = row.branch_name || row.default_branch || 'main';
  const refData = await githubJsonRequest<{ object: { sha: string } }>(
    fetchImpl,
    `${repoBaseUrl}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
    token,
  );
  const baseSha = refData.object.sha;

  const encodedPath = targetRelPath.split('/').map(encodeURIComponent).join('/');
  const fileData = await githubJsonRequest<{ content: string; encoding: string; sha: string }>(
    fetchImpl,
    `${repoBaseUrl}/contents/${encodedPath}?ref=${encodeURIComponent(baseSha)}`,
    token,
  );

  const originalContent = Buffer.from(
    fileData.content.replace(/\n/g, ''),
    'base64',
  ).toString('utf8');
  const updatedContent = applyUnifiedDiffInMemory(originalContent, row.unified_diff);

  const fixBranch = `releaseshield/fix-${patchId.slice(0, 8)}-${Date.now()}`;
  await githubJsonRequest<{ ref: string }>(fetchImpl, `${repoBaseUrl}/git/refs`, token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ref: `refs/heads/${fixBranch}`,
      sha: baseSha,
    }),
  });

  const updateRes = await githubJsonRequest<{ commit: { sha: string } }>(
    fetchImpl,
    `${repoBaseUrl}/contents/${encodedPath}`,
    token,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: `fix(security): remediate ${row.normalized_rule_id} via ReleaseShield`,
        content: Buffer.from(updatedContent, 'utf8').toString('base64'),
        sha: fileData.sha,
        branch: fixBranch,
      }),
    },
  );
  const headSha = updateRes.commit.sha;

  const prRes = await githubJsonRequest<{ number: number; html_url: string }>(
    fetchImpl,
    `${repoBaseUrl}/pulls`,
    token,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: `fix(security): ${row.normalized_rule_id} in ${targetRelPath}`,
        body: [
          '### ReleaseShield Automated Security Remediation',
          '',
          `- **Rule:** \`${row.normalized_rule_id}\``,
          `- **File:** \`${targetRelPath}\``,
          `- **Confidence:** ${Math.round(Number(row.confidence) * 100)}%`,
          `- **Rationale:** ${row.rationale}`,
          '',
          '> Cloud verification runs automatically via GitHub Actions on this PR.',
        ].join('\n'),
        head: fixBranch,
        base: baseBranch,
        draft: options.draft ?? true,
      }),
    },
  );

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `UPDATE remediation_patches
       SET pr_number = $1,
           pr_url = $2,
           pr_branch = $3,
           pr_head_sha = $4,
           verification_status = 'pending_ci'
       WHERE id = $5`,
      [prRes.number, prRes.html_url, fixBranch, headSha, patchId],
    );

    await client.query(
      `INSERT INTO validation_runs (
         patch_id, gate, status, exit_code, duration_ms, sandbox_mode, scan_scope, sanitized_logs
       )
       VALUES ($1, 'github_actions_ci', 'running', NULL, 0, 'github_actions', 'cloud_pr', $2::jsonb)
       ON CONFLICT (patch_id, gate)
       DO UPDATE SET status = 'running', sandbox_mode = 'github_actions', sanitized_logs = EXCLUDED.sanitized_logs`,
      [patchId, JSON.stringify({ pr_number: prRes.number, pr_url: prRes.html_url, head_sha: headSha })],
    );

    await client.query(
      `INSERT INTO remediation_events (job_id, attempt_id, event_type, payload)
       VALUES ($1, $2, 'patch.pr_created', $3::jsonb)`,
      [
        row.job_id,
        row.attempt_id,
        JSON.stringify({
          patchId,
          prNumber: prRes.number,
          prUrl: prRes.html_url,
          fixBranch,
          headSha,
          createdBy: userId,
        }),
      ],
    );
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }

  return {
    patch_id: patchId,
    already_exists: false,
    pr_number: prRes.number,
    pr_url: prRes.html_url,
    pr_branch: fixBranch,
    pr_head_sha: headSha,
    verification_status: 'pending_ci',
  };
}

export interface CloudCheckRunSummary {
  name: string;
  status: string;
  conclusion: string | null;
  html_url: string | null;
}

export interface CloudVerificationStatusResponse {
  patch_id: string;
  verification_status: string;
  pr_number: number | null;
  pr_url: string | null;
  pr_branch: string | null;
  pr_head_sha: string | null;
  sandbox_mode: 'github_actions';
  check_runs: CloudCheckRunSummary[];
}

export async function getCloudVerificationStatus(
  userId: string,
  patchId: string,
  options: { fetchFn?: typeof fetch } = {},
): Promise<CloudVerificationStatusResponse> {
  const lookupRes = await pool.query<{
    id: string;
    verification_status: string;
    pr_number: number | null;
    pr_url: string | null;
    pr_branch: string | null;
    pr_head_sha: string | null;
    repository_id: string;
    organisation_id: string | null;
    owner_name: string;
    repo_name: string;
    is_private: boolean;
  }>(
    `SELECT rp.id, rp.verification_status, rp.pr_number, rp.pr_url, rp.pr_branch, rp.pr_head_sha,
            rj.repository_id, r.organisation_id, r.owner_name, r.name AS repo_name, r.is_private
     FROM remediation_patches rp
     JOIN remediation_attempts ra ON ra.id = rp.attempt_id
     JOIN remediation_jobs rj ON rj.id = ra.job_id
     JOIN repositories r ON r.repository_id = rj.repository_id
     WHERE rp.id = $1`,
    [patchId],
  );

  if ((lookupRes.rowCount ?? 0) === 0) {
    throw new RemediationServiceError(404, 'PATCH_NOT_FOUND', 'Remediation patch not found');
  }

  const row = lookupRes.rows[0];
  const permRes = await pool.query<{ repo_role: string | null; is_org_owner: boolean }>(
    `SELECT
       (SELECT role FROM repo_permissions WHERE user_id = $1 AND repository_id = $2 LIMIT 1) AS repo_role,
       ($3::uuid IS NOT NULL AND EXISTS (
         SELECT 1 FROM org_memberships
         WHERE user_id = $1 AND organisation_id = $3 AND role = 'owner'
       )) AS is_org_owner`,
    [userId, row.repository_id, row.organisation_id],
  );

  const perm = permRes.rows[0];
  if (!perm?.repo_role && !perm?.is_org_owner) {
    throw new RemediationServiceError(
      403,
      'FORBIDDEN',
      'You do not have permission to inspect verification status for this repository',
    );
  }

  if (!row.pr_head_sha || !row.pr_number) {
    return {
      patch_id: row.id,
      verification_status: row.verification_status,
      pr_number: row.pr_number,
      pr_url: row.pr_url,
      pr_branch: row.pr_branch,
      pr_head_sha: row.pr_head_sha,
      sandbox_mode: 'github_actions',
      check_runs: [],
    };
  }

  const userRes = await pool.query<{ encrypted_github_token: string | null }>(
    `SELECT encrypted_github_token FROM users WHERE user_id = $1`,
    [userId],
  );
  const encrypted = userRes.rows[0]?.encrypted_github_token;
  let token: string | null = null;
  if (encrypted) {
    token = decryptToken(encrypted);
  } else if (row.is_private) {
    throw new RemediationServiceError(
      401,
      'GITHUB_TOKEN_MISSING',
      'GitHub OAuth token is required to poll CI check runs on a private repository',
    );
  }

  const fetchImpl = options.fetchFn ?? fetch;
  const checkRunsRes = await githubJsonRequest<{
    total_count: number;
    check_runs: Array<{
      name: string;
      status: string;
      conclusion: string | null;
      html_url: string | null;
    }>;
  }>(
    fetchImpl,
    `https://api.github.com/repos/${encodeURIComponent(row.owner_name)}/${encodeURIComponent(row.repo_name)}/commits/${encodeURIComponent(row.pr_head_sha)}/check-runs`,
    token,
  );

  const checkRuns: CloudCheckRunSummary[] = (checkRunsRes.check_runs ?? []).map((c) => ({
    name: c.name,
    status: c.status,
    conclusion: c.conclusion,
    html_url: c.html_url,
  }));

  const failingConclusions = new Set([
    'failure',
    'timed_out',
    'cancelled',
    'action_required',
    'stale',
    'startup_failure',
  ]);
  const passingConclusions = new Set(['success', 'neutral', 'skipped']);

  let nextVerificationStatus = 'pending_ci';
  let runStatus = 'running';
  let exitCode: number | null = null;
  let failureReason: string | null = null;

  if (checkRuns.length > 0 && checkRuns.every((c) => c.status === 'completed')) {
    const failed = checkRuns.find((c) => c.conclusion && failingConclusions.has(c.conclusion));
    if (failed) {
      nextVerificationStatus = 'verification_failed';
      runStatus = 'failed';
      exitCode = 1;
      failureReason = `GitHub Actions check "${failed.name}" finished with "${failed.conclusion}"`;
    } else if (checkRuns.every((c) => c.conclusion && passingConclusions.has(c.conclusion))) {
      nextVerificationStatus = 'verified_safe';
      runStatus = 'passed';
      exitCode = 0;
    }
  }

  await pool.query(
    `UPDATE remediation_patches SET verification_status = $1 WHERE id = $2`,
    [nextVerificationStatus, row.id],
  );

  await pool.query(
    `INSERT INTO validation_runs (
       patch_id, gate, status, exit_code, duration_ms, sandbox_mode, scan_scope, failure_reason, sanitized_logs
     )
     VALUES ($1, 'github_actions_ci', $2, $3, 0, 'github_actions', 'cloud_pr', $4, $5::jsonb)
     ON CONFLICT (patch_id, gate)
     DO UPDATE SET status = EXCLUDED.status,
                   exit_code = EXCLUDED.exit_code,
                   failure_reason = EXCLUDED.failure_reason,
                   sanitized_logs = EXCLUDED.sanitized_logs`,
    [
      row.id,
      runStatus,
      exitCode,
      failureReason,
      JSON.stringify({ check_runs: checkRuns }),
    ],
  );

  return {
    patch_id: row.id,
    verification_status: nextVerificationStatus,
    pr_number: row.pr_number,
    pr_url: row.pr_url,
    pr_branch: row.pr_branch,
    pr_head_sha: row.pr_head_sha,
    sandbox_mode: 'github_actions',
    check_runs: checkRuns,
  };
}
