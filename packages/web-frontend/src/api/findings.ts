export type FindingSeverity = 'high' | 'medium' | 'low';
export type FindingStatus = 'open' | 'resolved' | 'unresolved';

export interface ScanFindingsHeader {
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
}

export interface FindingItem {
  occurrence_id: string;
  issue_id: string;
  normalized_rule_id: string;
  file_path: string;
  start_line: number | null;
  end_line: number | null;
  start_column: number | null;
  end_column: number | null;
  severity: FindingSeverity;
  title: string;
  message: string | null;
  status: FindingStatus;
  code_fingerprint: string | null;
  fingerprint: string | null;
  cross_scan_fingerprint: string | null;
  evidence: string | null;
  author_name: string | null;
  author_email: string | null;
  created_at: string;
  tools: string[];
}

export interface FindingsPagination {
  page: number;
  limit: number;
  total: number;
  total_pages: number;
}

export interface FindingsResponse {
  scan: ScanFindingsHeader;
  pagination: FindingsPagination;
  findings: FindingItem[];
}

export interface FindingsQueryParams {
  severity?: FindingSeverity;
  status?: FindingStatus;
  tool?: string;
  page?: number;
  limit?: number;
}

export class FindingsApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'FindingsApiError';
    this.status = status;
  }
}

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '');

export async function fetchScanFindings(
  scanId: string,
  params: FindingsQueryParams = {},
): Promise<FindingsResponse> {
  const query = new URLSearchParams();
  if (params.severity) query.set('severity', params.severity);
  if (params.status) query.set('status', params.status);
  if (params.tool) query.set('tool', params.tool);
  query.set('page', String(params.page ?? 1));
  query.set('limit', String(params.limit ?? 50));

  const response = await fetch(
    `${API_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}/findings?${query.toString()}`,
    { credentials: 'include' },
  );

  if (!response.ok) {
    let message = `Failed to load scan findings (${response.status})`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // keep default error message
    }
    throw new FindingsApiError(response.status, message);
  }

  return (await response.json()) as FindingsResponse;
}
