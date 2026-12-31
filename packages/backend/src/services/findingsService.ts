import { pool } from '../db/pool.js';

export class FindingsAccessError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = 'FindingsAccessError';
  }
}

export interface FindingsFilters {
  severity?: 'high' | 'medium' | 'low';
  status?: 'open' | 'resolved' | 'unresolved';
  tool?: string;
  page: number;
  limit: number;
}

export async function getScanFindingsForUser(
  userId: string,
  scanId: string,
  filters: FindingsFilters,
) {
  const scanRes = await pool.query<{
    scan_id: string;
    repository_id: string;
    organisation_id: string | null;
    owner_name: string;
    repo_name: string;
    branch_name: string;
    commit_hash: string;
    commit_message: string | null;
    pushed_by: string | null;
    run_url: string | null;
    status: string;
    issue_count: number;
    occurrence_count: number;
    high_count: number;
    medium_count: number;
    low_count: number;
    started_at: string;
    completed_at: string | null;
  }>(
    `SELECT s.scan_id, s.repository_id, r.organisation_id, r.owner_name, r.name AS repo_name,
            s.branch_name, s.commit_hash, s.commit_message, s.pushed_by, s.run_url,
            s.status, s.issue_count, s.occurrence_count,
            s.high_count, s.medium_count, s.low_count,
            s.started_at, s.completed_at
     FROM scans s
     JOIN repositories r ON r.repository_id = s.repository_id
     WHERE s.scan_id = $1`,
    [scanId],
  );

  if ((scanRes.rowCount ?? 0) === 0) {
    throw new FindingsAccessError(404, 'Scan not found');
  }

  const scan = scanRes.rows[0];

  const authRes = await pool.query<{ allowed: boolean }>(
    `SELECT (
       EXISTS (
         SELECT 1 FROM repo_permissions
         WHERE user_id = $1 AND repository_id = $2
       )
       OR (
         $3::uuid IS NOT NULL AND EXISTS (
           SELECT 1 FROM org_memberships
           WHERE user_id = $1 AND organisation_id = $3 AND role = 'owner'
         )
       )
     ) AS allowed`,
    [userId, scan.repository_id, scan.organisation_id],
  );

  if (!authRes.rows[0]?.allowed) {
    throw new FindingsAccessError(403, 'You do not have permission to view findings for this repository');
  }

  const whereClauses: string[] = ['io.scan_id = $1'];
  const params: unknown[] = [scanId];
  let idx = 2;

  if (filters.severity) {
    whereClauses.push(`io.severity = $${idx++}`);
    params.push(filters.severity);
  }

  if (filters.status) {
    whereClauses.push(`io.status = $${idx++}`);
    params.push(filters.status);
  }

  if (filters.tool) {
    whereClauses.push(
      `EXISTS (SELECT 1 FROM scanners sc_filter WHERE sc_filter.occurrence_id = io.occurrence_id AND sc_filter.tool_name = $${idx++})`,
    );
    params.push(filters.tool);
  }

  const whereSql = whereClauses.join(' AND ');

  const countRes = await pool.query<{ total: string }>(
    `SELECT COUNT(*)::text AS total FROM issue_occurrences io WHERE ${whereSql}`,
    params,
  );
  const total = Number(countRes.rows[0]?.total ?? 0);

  const offset = (filters.page - 1) * filters.limit;
  const dataParams = [...params, filters.limit, offset];

  const findingsRes = await pool.query(
    `SELECT io.occurrence_id, io.issue_id, i.normalized_rule_id,
            io.file_path, io.start_line, io.end_line, io.start_column, io.end_column,
            io.severity, io.title, io.message, io.status,
            io.code_fingerprint, io.fingerprint, io.cross_scan_fingerprint,
            io.evidence, io.author_name, io.author_email, io.created_at,
            COALESCE(
              ARRAY_AGG(DISTINCT sc.tool_name) FILTER (WHERE sc.tool_name IS NOT NULL),
              '{}'
            ) AS tools
     FROM issue_occurrences io
     JOIN issues i ON i.id = io.issue_id
     LEFT JOIN scanners sc ON sc.occurrence_id = io.occurrence_id
     WHERE ${whereSql}
     GROUP BY io.occurrence_id, i.normalized_rule_id
     ORDER BY
       CASE io.severity WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
       io.file_path ASC,
       io.start_line ASC NULLS LAST
     LIMIT $${idx} OFFSET $${idx + 1}`,
    dataParams,
  );

  return {
    scan,
    pagination: {
      page: filters.page,
      limit: filters.limit,
      total,
      total_pages: Math.ceil(total / filters.limit),
    },
    findings: findingsRes.rows,
  };
}
