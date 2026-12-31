import { pool } from '../db/pool.js';

export interface OrgOverviewRepo {
  repository_id: string;
  github_repo_id: number;
  owner_name: string;
  name: string;
  default_branch: string;
  is_private: boolean;
  latest_scans: Array<{
    scan_id: string;
    branch_name: string;
    commit_hash: string;
    pushed_by: string | null;
    status: string;
    run_url: string | null;
    high_count: number;
    medium_count: number;
    low_count: number;
    total_occurrences: number;
    started_at: string;
    completed_at: string | null;
  }>;
}

export async function getOrgOverview(orgId: string) {
  const orgRes = await pool.query<{
    organisation_id: string;
    github_org_id: string;
    name: string;
    created_at: string;
  }>(
    `SELECT organisation_id, github_org_id, name, created_at
     FROM organizations
     WHERE organisation_id = $1`,
    [orgId],
  );

  if ((orgRes.rowCount ?? 0) === 0) {
    return null;
  }

  const org = orgRes.rows[0];

  const reposRes = await pool.query<{
    repository_id: string;
    github_repo_id: string;
    owner_name: string;
    name: string;
    default_branch: string;
    is_private: boolean;
  }>(
    `SELECT repository_id, github_repo_id, owner_name, name, default_branch, is_private
     FROM repositories
     WHERE organisation_id = $1
     ORDER BY name ASC`,
    [orgId],
  );

  const repoIds = reposRes.rows.map((r) => r.repository_id);
  const latestScansByRepo = new Map<string, OrgOverviewRepo['latest_scans']>();

  let totalHigh = 0;
  let totalMedium = 0;
  let totalLow = 0;

  if (repoIds.length > 0) {
    const scansRes = await pool.query<{
      repository_id: string;
      scan_id: string;
      branch_name: string;
      commit_hash: string;
      pushed_by: string | null;
      status: string;
      run_url: string | null;
      high_count: number;
      medium_count: number;
      low_count: number;
      occurrence_count: number;
      started_at: string;
      completed_at: string | null;
    }>(
      `SELECT repository_id, scan_id, branch_name, commit_hash, pushed_by,
              status, run_url, high_count, medium_count, low_count,
              occurrence_count, started_at, completed_at
       FROM (
         SELECT s.*,
                ROW_NUMBER() OVER (
                  PARTITION BY s.repository_id, s.branch_name
                  ORDER BY s.started_at DESC
                ) AS rn
         FROM scans s
         WHERE s.repository_id = ANY($1::uuid[])
       ) ranked
       WHERE rn = 1
       ORDER BY started_at DESC`,
      [repoIds],
    );

    for (const s of scansRes.rows) {
      const list = latestScansByRepo.get(s.repository_id) ?? [];
      list.push({
        scan_id: s.scan_id,
        branch_name: s.branch_name,
        commit_hash: s.commit_hash,
        pushed_by: s.pushed_by,
        status: s.status,
        run_url: s.run_url,
        high_count: s.high_count,
        medium_count: s.medium_count,
        low_count: s.low_count,
        total_occurrences: s.occurrence_count,
        started_at: s.started_at,
        completed_at: s.completed_at,
      });
      latestScansByRepo.set(s.repository_id, list);

      if (s.status === 'completed') {
        totalHigh += s.high_count;
        totalMedium += s.medium_count;
        totalLow += s.low_count;
      }
    }
  }

  const repositories: OrgOverviewRepo[] = reposRes.rows.map((r) => ({
    repository_id: r.repository_id,
    github_repo_id: Number(r.github_repo_id),
    owner_name: r.owner_name,
    name: r.name,
    default_branch: r.default_branch,
    is_private: r.is_private,
    latest_scans: latestScansByRepo.get(r.repository_id) ?? [],
  }));

  return {
    organization: {
      organisation_id: org.organisation_id,
      github_org_id: Number(org.github_org_id),
      name: org.name,
      created_at: org.created_at,
    },
    summary: {
      total_repositories: repositories.length,
      scanned_repositories: repositories.filter((r) => r.latest_scans.length > 0).length,
      high_count: totalHigh,
      medium_count: totalMedium,
      low_count: totalLow,
      total_issues: totalHigh + totalMedium + totalLow,
    },
    repositories,
  };
}

export async function getOrgIssuesByDeveloper(
  orgId: string,
  filters: { severity?: 'high' | 'medium' | 'low'; repositoryId?: string },
) {
  const whereExtra: string[] = [];
  const params: unknown[] = [orgId];
  let idx = 2;

  if (filters.severity) {
    whereExtra.push(`io.severity = $${idx++}`);
    params.push(filters.severity);
  }

  if (filters.repositoryId) {
    whereExtra.push(`r.repository_id = $${idx++}`);
    params.push(filters.repositoryId);
  }

  const extraSql = whereExtra.length > 0 ? `AND ${whereExtra.join(' AND ')}` : '';

  const rowsRes = await pool.query<{
    occurrence_id: string;
    issue_id: string;
    normalized_rule_id: string;
    scan_id: string;
    repository_id: string;
    repository_name: string;
    branch_name: string;
    commit_hash: string;
    pushed_by: string | null;
    file_path: string;
    start_line: number | null;
    end_line: number | null;
    severity: string;
    title: string;
    author_name: string | null;
    author_email: string | null;
    cross_scan_fingerprint: string | null;
    tools: string[];
  }>(
    `WITH latest_completed_scans AS (
       SELECT scan_id, repository_id, branch_name, commit_hash, pushed_by
       FROM (
         SELECT s.*,
                ROW_NUMBER() OVER (
                  PARTITION BY s.repository_id, s.branch_name
                  ORDER BY s.completed_at DESC NULLS LAST, s.started_at DESC
                ) AS rn
         FROM scans s
         JOIN repositories r ON r.repository_id = s.repository_id
         WHERE r.organisation_id = $1
           AND s.status = 'completed'
       ) ranked
       WHERE rn = 1
     )
     SELECT io.occurrence_id, io.issue_id, i.normalized_rule_id,
            lcs.scan_id, r.repository_id, r.name AS repository_name,
            lcs.branch_name, lcs.commit_hash, lcs.pushed_by,
            io.file_path, io.start_line, io.end_line,
            io.severity, io.title, io.author_name, io.author_email,
            io.cross_scan_fingerprint,
            COALESCE(
              ARRAY_AGG(DISTINCT sc.tool_name) FILTER (WHERE sc.tool_name IS NOT NULL),
              '{}'
            ) AS tools
     FROM latest_completed_scans lcs
     JOIN repositories r ON r.repository_id = lcs.repository_id
     JOIN issue_occurrences io ON io.scan_id = lcs.scan_id
     JOIN issues i ON i.id = io.issue_id
     LEFT JOIN scanners sc ON sc.occurrence_id = io.occurrence_id
     WHERE io.status IN ('open', 'unresolved')
       ${extraSql}
     GROUP BY io.occurrence_id, i.normalized_rule_id,
              lcs.scan_id, r.repository_id, r.name,
              lcs.branch_name, lcs.commit_hash, lcs.pushed_by
     ORDER BY
       CASE io.severity WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
       r.name ASC,
       io.file_path ASC`,
    params,
  );

  interface DevBucket {
    author_email: string;
    author_name: string;
    high_count: number;
    medium_count: number;
    low_count: number;
    total_count: number;
    occurrences: typeof rowsRes.rows;
  }

  const devMap = new Map<string, DevBucket>();

  for (const row of rowsRes.rows) {
    const emailKey = row.author_email || 'unknown';
    let bucket = devMap.get(emailKey);
    if (!bucket) {
      bucket = {
        author_email: emailKey,
        author_name: row.author_name || row.author_email || 'Unknown Author',
        high_count: 0,
        medium_count: 0,
        low_count: 0,
        total_count: 0,
        occurrences: [],
      };
      devMap.set(emailKey, bucket);
    }

    bucket.total_count += 1;
    if (row.severity === 'high') bucket.high_count += 1;
    else if (row.severity === 'medium') bucket.medium_count += 1;
    else bucket.low_count += 1;

    bucket.occurrences.push(row);
  }

  const developers = Array.from(devMap.values()).sort((a, b) => {
    if (b.high_count !== a.high_count) return b.high_count - a.high_count;
    return b.total_count - a.total_count;
  });

  return {
    organisation_id: orgId,
    developer_count: developers.length,
    developers,
  };
}
