import { pool } from '../db/pool.js';
import { decryptToken } from '../utils/crypto.js';
import { markTimedOutScans } from './scanIngestion.js';

const SYNC_TTL_MS = 10 * 60 * 1000; // 10 minutes

interface GitHubRepoItem {
  id: number;
  name: string;
  private: boolean;
  default_branch: string;
  owner: {
    id: number;
    login: string;
    type: 'User' | 'Organization' | string;
  };
  permissions?: {
    admin?: boolean;
    maintain?: boolean;
    push?: boolean;
    pull?: boolean;
  };
}

function mapGitHubRole(perms?: GitHubRepoItem['permissions']): 'admin' | 'write' | 'read' {
  if (perms?.admin || perms?.maintain) return 'admin';
  if (perms?.push) return 'write';
  return 'read';
}

async function fetchAccessibleGitHubRepos(accessToken: string): Promise<GitHubRepoItem[]> {
  const allRepos: GitHubRepoItem[] = [];

  for (let page = 1; page <= 3; page++) {
    const url =
      `https://api.github.com/user/repos?per_page=100&page=${page}` +
      `&affiliation=owner,collaborator,organization_member&sort=updated`;

    const res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'ReleaseShield-Backend',
      },
    });

    if (!res.ok) {
      throw new Error(`GitHub /user/repos failed with status ${res.status}`);
    }

    const batch = (await res.json()) as GitHubRepoItem[];
    allRepos.push(...batch);
    if (batch.length < 100) break;
  }

  return allRepos;
}

export async function syncUserRepoPermissions(
  userId: string,
  forceSync = false,
): Promise<void> {
  if (!forceSync) {
    const recentCheck = await pool.query<{ latest_sync: Date | null }>(
      `SELECT MAX(synced_at) AS latest_sync FROM repo_permissions WHERE user_id = $1`,
      [userId],
    );
    const latest = recentCheck.rows[0]?.latest_sync;
    if (latest && Date.now() - new Date(latest).getTime() < SYNC_TTL_MS) {
      return;
    }
  }

  const userRes = await pool.query<{ encrypted_github_token: string | null }>(
    `SELECT encrypted_github_token FROM users WHERE user_id = $1`,
    [userId],
  );
  const encryptedToken = userRes.rows[0]?.encrypted_github_token;
  if (!encryptedToken) return;

  const accessToken = decryptToken(encryptedToken);
  const repos = await fetchAccessibleGitHubRepos(accessToken);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    for (const ghRepo of repos) {
      let organisationId: string | null = null;

      if (ghRepo.owner.type === 'Organization') {
        const orgRes = await client.query<{ organisation_id: string }>(
          `INSERT INTO organizations (github_org_id, name)
           VALUES ($1, $2)
           ON CONFLICT (github_org_id)
           DO UPDATE SET name = EXCLUDED.name
           RETURNING organisation_id`,
          [ghRepo.owner.id, ghRepo.owner.login],
        );
        organisationId = orgRes.rows[0].organisation_id;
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
           default_branch = EXCLUDED.default_branch,
           is_private = EXCLUDED.is_private
         RETURNING repository_id`,
        [
          ghRepo.id,
          organisationId,
          ghRepo.owner.login,
          ghRepo.name,
          ghRepo.default_branch || 'main',
          ghRepo.private,
        ],
      );

      const repositoryId = repoRes.rows[0].repository_id;
      const role = mapGitHubRole(ghRepo.permissions);

      await client.query(
        `INSERT INTO repo_permissions (user_id, repository_id, role, synced_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (user_id, repository_id)
         DO UPDATE SET role = EXCLUDED.role, synced_at = NOW()`,
        [userId, repositoryId, role],
      );
    }

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export interface ScanSummaryItem {
  scan_id: string;
  branch_name: string;
  commit_hash: string;
  commit_message: string | null;
  pushed_by: string | null;
  run_url: string | null;
  status: string;
  error_message: string | null;
  issue_count: number;
  occurrence_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  started_at: string;
  completed_at: string | null;
}

export interface RepoWithBranches {
  repository_id: string;
  github_repo_id: number;
  organisation_id: string | null;
  owner_name: string;
  name: string;
  default_branch: string;
  is_private: boolean;
  role: string;
  has_scans: boolean;
  branches: Array<{
    branch_name: string;
    scans: ScanSummaryItem[];
  }>;
}

export async function listUserReposWithRecentScans(
  userId: string,
  options: { forceSync?: boolean; scansPerBranch?: number } = {},
): Promise<RepoWithBranches[]> {
  try {
    await syncUserRepoPermissions(userId, options.forceSync ?? false);
  } catch (err) {
    console.warn('GitHub repo sync failed, falling back to cached permissions:', err);
  }

  await markTimedOutScans().catch(() => 0);

  const scansLimit = Math.min(Math.max(options.scansPerBranch ?? 5, 1), 10);

  const reposRes = await pool.query<{
    repository_id: string;
    github_repo_id: string;
    organisation_id: string | null;
    owner_name: string;
    name: string;
    default_branch: string;
    is_private: boolean;
    role: string;
  }>(
    `SELECT r.repository_id, r.github_repo_id, r.organisation_id, r.owner_name,
            r.name, r.default_branch, r.is_private, rp.role
     FROM repo_permissions rp
     JOIN repositories r ON r.repository_id = rp.repository_id
     WHERE rp.user_id = $1
     ORDER BY r.owner_name ASC, r.name ASC`,
    [userId],
  );

  if ((reposRes.rowCount ?? 0) === 0) {
    return [];
  }

  const repoIds = reposRes.rows.map((r) => r.repository_id);

  const scansRes = await pool.query<
    ScanSummaryItem & { repository_id: string }
  >(
    `SELECT repository_id, scan_id, branch_name, commit_hash, commit_message,
            pushed_by, run_url, status, error_message,
            issue_count, occurrence_count, high_count, medium_count, low_count,
            started_at, completed_at
     FROM (
       SELECT s.*,
              ROW_NUMBER() OVER (
                PARTITION BY s.repository_id, s.branch_name
                ORDER BY s.started_at DESC
              ) AS rn
       FROM scans s
       WHERE s.repository_id = ANY($1::uuid[])
     ) ranked
     WHERE rn <= $2
     ORDER BY started_at DESC`,
    [repoIds, scansLimit],
  );

  const scansByRepo = new Map<string, Map<string, ScanSummaryItem[]>>();

  for (const row of scansRes.rows) {
    let branchMap = scansByRepo.get(row.repository_id);
    if (!branchMap) {
      branchMap = new Map();
      scansByRepo.set(row.repository_id, branchMap);
    }

    let list = branchMap.get(row.branch_name);
    if (!list) {
      list = [];
      branchMap.set(row.branch_name, list);
    }

    list.push({
      scan_id: row.scan_id,
      branch_name: row.branch_name,
      commit_hash: row.commit_hash,
      commit_message: row.commit_message,
      pushed_by: row.pushed_by,
      run_url: row.run_url,
      status: row.status,
      error_message: row.error_message,
      issue_count: row.issue_count,
      occurrence_count: row.occurrence_count,
      high_count: row.high_count,
      medium_count: row.medium_count,
      low_count: row.low_count,
      started_at: row.started_at,
      completed_at: row.completed_at,
    });
  }

  return reposRes.rows.map((repo) => {
    const branchMap = scansByRepo.get(repo.repository_id);
    const branches = branchMap
      ? Array.from(branchMap.entries())
          .sort(([a], [b]) => {
            if (a === repo.default_branch) return -1;
            if (b === repo.default_branch) return 1;
            return a.localeCompare(b);
          })
          .map(([branch_name, scans]) => ({ branch_name, scans }))
      : [];

    return {
      repository_id: repo.repository_id,
      github_repo_id: Number(repo.github_repo_id),
      organisation_id: repo.organisation_id,
      owner_name: repo.owner_name,
      name: repo.name,
      default_branch: repo.default_branch,
      is_private: repo.is_private,
      role: repo.role,
      has_scans: branches.length > 0,
      branches,
    };
  });
}
