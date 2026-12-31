import { pool } from '../db/pool.js';
import type { GitHubOidcClaims } from '../types/auth.js';
import type { CompleteScanInput, StartScanInput } from '../types/scans.js';

export class ScanIngestionError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = 'ScanIngestionError';
  }
}

export async function startScan(
  oidc: GitHubOidcClaims,
  body: StartScanInput,
): Promise<{ scan_id: string; repository_id: string }> {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    let organisationId: string | null = null;

    if (oidc.githubOrgId !== null) {
      if (body.is_org) {
        const orgRes = await client.query<{ organisation_id: string }>(
          `INSERT INTO organizations (github_org_id, name)
           VALUES ($1, $2)
           ON CONFLICT (github_org_id)
           DO UPDATE SET name = EXCLUDED.name
           RETURNING organisation_id`,
          [oidc.githubOrgId, oidc.ownerName],
        );
        organisationId = orgRes.rows[0].organisation_id;
      } else {
        const existingOrg = await client.query<{ organisation_id: string }>(
          `SELECT organisation_id FROM organizations WHERE github_org_id = $1`,
          [oidc.githubOrgId],
        );
        if ((existingOrg.rowCount ?? 0) > 0) {
          organisationId = existingOrg.rows[0].organisation_id;
        }
      }
    }

    const repoRes = await client.query<{ repository_id: string }>(
      `INSERT INTO repositories (
         github_repo_id, organisation_id, owner_name, name, default_branch, is_private
       )
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (github_repo_id)
       DO UPDATE SET
         organisation_id = COALESCE(EXCLUDED.organisation_id, repositories.organisation_id),
         owner_name = EXCLUDED.owner_name,
         name = EXCLUDED.name,
         default_branch = COALESCE(NULLIF($5, ''), repositories.default_branch),
         is_private = EXCLUDED.is_private
       RETURNING repository_id`,
      [
        oidc.githubRepoId,
        organisationId,
        oidc.ownerName,
        oidc.repoName,
        body.default_branch ?? 'main',
        body.is_private ?? false,
      ],
    );

    const repositoryId = repoRes.rows[0].repository_id;

    const scanRes = await client.query<{ scan_id: string }>(
      `INSERT INTO scans (
         repository_id, branch_name, commit_hash, commit_message,
         pushed_by, github_run_id, run_url, status,
         issue_count, occurrence_count, high_count, medium_count, low_count
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'running', 0, 0, 0, 0, 0)
       RETURNING scan_id`,
      [
        repositoryId,
        oidc.branchName,
        oidc.commitHash || 'unknown',
        body.commit_message ?? null,
        oidc.pushedBy || null,
        oidc.githubRunId || null,
        oidc.runUrl || null,
      ],
    );

    await client.query('COMMIT');
    return {
      scan_id: scanRes.rows[0].scan_id,
      repository_id: repositoryId,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function completeScan(
  scanId: string,
  oidc: GitHubOidcClaims,
  body: CompleteScanInput,
): Promise<{
  scan_id: string;
  status: 'completed';
  issue_count: number;
  occurrence_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
}> {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const scanLookup = await client.query<{
      scan_id: string;
      repository_id: string;
      branch_name: string;
      status: string;
      github_repo_id: string;
    }>(
      `SELECT s.scan_id, s.repository_id, s.branch_name, s.status, r.github_repo_id
       FROM scans s
       JOIN repositories r ON r.repository_id = s.repository_id
       WHERE s.scan_id = $1
       FOR UPDATE OF s`,
      [scanId],
    );

    if ((scanLookup.rowCount ?? 0) === 0) {
      throw new ScanIngestionError(404, 'Scan not found');
    }

    const scan = scanLookup.rows[0];
    if (Number(scan.github_repo_id) !== oidc.githubRepoId) {
      throw new ScanIngestionError(403, 'OIDC token repository does not match scan');
    }

    if (scan.status !== 'running') {
      throw new ScanIngestionError(409, `Scan is already in '${scan.status}' state`);
    }

    const incomingCrossFingerprints = new Set<string>();
    for (const issue of body.issues) {
      for (const occ of issue.occurrences) {
        if (occ.cross_scan_fingerprint) {
          incomingCrossFingerprints.add(occ.cross_scan_fingerprint);
        }
      }
    }

    // Mark previously open occurrences on this same (repository_id, branch_name)
    // that are no longer present in this scan as resolved.
    const fpArray = Array.from(incomingCrossFingerprints);
    if (fpArray.length > 0) {
      await client.query(
        `UPDATE issue_occurrences io
         SET status = 'resolved'
         FROM scans s
         WHERE io.scan_id = s.scan_id
           AND s.repository_id = $1
           AND s.branch_name = $2
           AND io.status IN ('open', 'unresolved')
           AND io.cross_scan_fingerprint IS NOT NULL
           AND NOT (io.cross_scan_fingerprint = ANY($3::text[]))`,
        [scan.repository_id, scan.branch_name, fpArray],
      );
    } else {
      await client.query(
        `UPDATE issue_occurrences io
         SET status = 'resolved'
         FROM scans s
         WHERE io.scan_id = s.scan_id
           AND s.repository_id = $1
           AND s.branch_name = $2
           AND io.status IN ('open', 'unresolved')`,
        [scan.repository_id, scan.branch_name],
      );
    }

    let issueCount = 0;
    let occurrenceCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;

    for (const incomingIssue of body.issues) {
      if (incomingIssue.occurrences.length === 0) continue;
      issueCount += 1;

      const existingIssue = await client.query<{ id: string }>(
        `SELECT id FROM issues
         WHERE repository_id = $1 AND normalized_rule_id = $2
         LIMIT 1`,
        [scan.repository_id, incomingIssue.normalized_rule_id],
      );

      let issueId: string;
      if ((existingIssue.rowCount ?? 0) > 0) {
        issueId = existingIssue.rows[0].id;
        await client.query(
          `UPDATE issues SET status = 'open', severity = $2 WHERE id = $1`,
          [issueId, incomingIssue.severity],
        );
      } else {
        const insertedIssue = await client.query<{ id: string }>(
          `INSERT INTO issues (repository_id, normalized_rule_id, severity, status)
           VALUES ($1, $2, $3, 'open')
           RETURNING id`,
          [scan.repository_id, incomingIssue.normalized_rule_id, incomingIssue.severity],
        );
        issueId = insertedIssue.rows[0].id;
      }

      for (const occ of incomingIssue.occurrences) {
        occurrenceCount += 1;
        if (occ.severity === 'high') highCount += 1;
        else if (occ.severity === 'medium') mediumCount += 1;
        else lowCount += 1;

        const insertedOcc = await client.query<{ occurrence_id: string }>(
          `INSERT INTO issue_occurrences (
             issue_id, scan_id, file_path,
             start_line, end_line, start_column, end_column,
             severity, title, message,
             code_fingerprint, fingerprint, cross_scan_fingerprint,
             status, evidence, author_name, author_email
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'open', $14, $15, $16)
           RETURNING occurrence_id`,
          [
            issueId,
            scanId,
            occ.file_path,
            occ.start_line ?? null,
            occ.end_line ?? null,
            occ.start_column ?? occ.start_col ?? null,
            occ.end_column ?? occ.end_col ?? null,
            occ.severity,
            occ.title,
            occ.message ?? occ.description ?? incomingIssue.description ?? null,
            occ.code_fingerprint ?? null,
            occ.fingerprint ?? null,
            occ.cross_scan_fingerprint ?? null,
            occ.evidence ?? null,
            occ.author_name ?? null,
            occ.author_email ?? null,
          ],
        );

        const occurrenceId = insertedOcc.rows[0].occurrence_id;
        const uniqueTools = Array.from(new Set(occ.tools));
        for (const toolName of uniqueTools) {
          await client.query(
            `INSERT INTO scanners (occurrence_id, tool_name) VALUES ($1, $2)`,
            [occurrenceId, toolName],
          );
        }
      }
    }

    // Close logical issues in this repo that no longer have any open occurrences
    await client.query(
      `UPDATE issues i
       SET status = 'resolved'
       WHERE i.repository_id = $1
         AND i.status = 'open'
         AND NOT EXISTS (
           SELECT 1 FROM issue_occurrences io
           WHERE io.issue_id = i.id AND io.status IN ('open', 'unresolved')
         )`,
      [scan.repository_id],
    );

    await client.query(
      `UPDATE scans
       SET status = 'completed',
           issue_count = $2,
           occurrence_count = $3,
           high_count = $4,
           medium_count = $5,
           low_count = $6,
           completed_at = NOW()
       WHERE scan_id = $1`,
      [scanId, issueCount, occurrenceCount, highCount, mediumCount, lowCount],
    );

    await client.query('COMMIT');
    return {
      scan_id: scanId,
      status: 'completed',
      issue_count: issueCount,
      occurrence_count: occurrenceCount,
      high_count: highCount,
      medium_count: mediumCount,
      low_count: lowCount,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function failScan(
  scanId: string,
  oidc: GitHubOidcClaims,
  errorMessage?: string,
): Promise<{ scan_id: string; status: 'failed' }> {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const scanLookup = await client.query<{
      scan_id: string;
      status: string;
      github_repo_id: string;
    }>(
      `SELECT s.scan_id, s.status, r.github_repo_id
       FROM scans s
       JOIN repositories r ON r.repository_id = s.repository_id
       WHERE s.scan_id = $1
       FOR UPDATE OF s`,
      [scanId],
    );

    if ((scanLookup.rowCount ?? 0) === 0) {
      throw new ScanIngestionError(404, 'Scan not found');
    }

    const scan = scanLookup.rows[0];
    if (Number(scan.github_repo_id) !== oidc.githubRepoId) {
      throw new ScanIngestionError(403, 'OIDC token repository does not match scan');
    }

    if (scan.status !== 'running') {
      throw new ScanIngestionError(409, `Scan is already in '${scan.status}' state`);
    }

    await client.query(
      `UPDATE scans
       SET status = 'failed',
           error_message = $2,
           completed_at = NOW()
       WHERE scan_id = $1`,
      [scanId, errorMessage ?? 'Scanner execution failed'],
    );

    await client.query('COMMIT');
    return { scan_id: scanId, status: 'failed' };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function markTimedOutScans(timeoutMinutes = 30): Promise<number> {
  const res = await pool.query(
    `UPDATE scans
     SET status = 'timed_out',
         error_message = COALESCE(error_message, 'Scan exceeded execution timeout'),
         completed_at = NOW()
     WHERE status = 'running'
       AND started_at < NOW() - make_interval(mins => $1)`,
    [timeoutMinutes],
  );
  return res.rowCount ?? 0;
}
