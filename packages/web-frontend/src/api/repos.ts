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

export interface RepoBranch {
  branch_name: string;
  scans: ScanSummaryItem[];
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
  branches: RepoBranch[];
}

interface ReposResponse {
  repositories: RepoWithBranches[];
}

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '');

export async function fetchUserRepos(limit = 10): Promise<RepoWithBranches[]> {
  const response = await fetch(`${API_BASE_URL}/api/v1/repos?limit=${limit}`, {
    credentials: 'include',
  });

  if (!response.ok) {
    throw new Error(`Failed to load repositories (${response.status})`);
  }

  const data = (await response.json()) as ReposResponse;
  return data.repositories;
}
