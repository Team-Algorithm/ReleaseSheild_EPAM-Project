import type { RepoWithBranches, ScanSummaryItem } from '../../api/repos';

export function getLatestScan(scans: ScanSummaryItem[]): ScanSummaryItem | null {
  if (scans.length === 0) return null;
  return scans.reduce((latest, current) =>
    new Date(current.started_at).getTime() > new Date(latest.started_at).getTime()
      ? current
      : latest,
  );
}

export function getLatestRepoScan(repo: RepoWithBranches): ScanSummaryItem | null {
  const branchLatest = repo.branches
    .map((branch) => getLatestScan(branch.scans))
    .filter((scan): scan is ScanSummaryItem => scan !== null);
  return getLatestScan(branchLatest);
}

export function formatStatusLabel(status: string): string {
  if (status === 'timed_out') return 'Timed out';
  return status.charAt(0).toUpperCase() + status.slice(1);
}

export function getStatusBadgeClass(status: string): string {
  if (status === 'completed' || status === 'resolved') return 'completed';
  if (status === 'running' || status === 'open') return 'running';
  if (status === 'failed' || status === 'timed_out' || status === 'unresolved') return 'failed';
  return 'idle';
}

export function formatScanDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
