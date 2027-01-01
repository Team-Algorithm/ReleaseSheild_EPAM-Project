import { useState, type RefObject } from 'react';
import { useNavigate } from 'react-router-dom';
import type { RepoWithBranches, ScanSummaryItem } from '../../api/repos';
import { StatProgressItem } from '../../components/StatProgressItem';
import { TabularData, type TableColumn } from '../../components/TabularData';
import {
  formatScanDate,
  formatStatusLabel,
  getLatestRepoScan,
  getStatusBadgeClass,
} from './scanUtils';

const ALL_SCANS_VALUE = '__all__';

interface ScannedRepoRow {
  repo: RepoWithBranches;
  latestScan: ScanSummaryItem | null;
}

function ChevronIcon({ open }: { open: boolean }) {
  return (
    <svg
      className={`rs-activity-chevron${open ? ' open' : ''}`}
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="m6 9 6 6 6-6" />
    </svg>
  );
}

export function RepositoriesPage({
  repositories,
  scopedRepos,
  scannedRepos,
  reposLoading,
  reposError,
  scannerRepoId,
  scannerBranchName,
  scannerScanId,
  onScannerRepoChange,
  onScannerBranchChange,
  onScannerScanChange,
  onClearFilters,
  scannerSectionRef,
}: {
  repositories: RepoWithBranches[];
  scopedRepos: RepoWithBranches[];
  scannedRepos: RepoWithBranches[];
  reposLoading: boolean;
  reposError: string;
  scannerRepoId: string;
  scannerBranchName: string;
  scannerScanId: string;
  onScannerRepoChange: (repoId: string) => void;
  onScannerBranchChange: (branchName: string) => void;
  onScannerScanChange: (scanId: string) => void;
  onClearFilters: () => void;
  scannerSectionRef: RefObject<HTMLDivElement | null>;
}) {
  const navigate = useNavigate();
  const [openScannerMenu, setOpenScannerMenu] = useState<'repo' | 'branch' | 'scan' | null>(null);

  const activeRepo = repositories.find((r) => r.repository_id === scannerRepoId) ?? null;
  const availableBranches = activeRepo ? activeRepo.branches : [];
  const activeBranch =
    availableBranches.find((b) => b.branch_name === scannerBranchName) ?? null;
  const availableScans = activeBranch ? activeBranch.scans : [];
  const activeScan = availableScans.find((s) => s.scan_id === scannerScanId) ?? null;

  const scannedRepoRows: ScannedRepoRow[] = scannedRepos.map((repo) => ({
    repo,
    latestScan: getLatestRepoScan(repo),
  }));

  const ownerCount = new Set(scannedRepos.map((repo) => repo.owner_name)).size;
  const totalIssues = scannedRepoRows.reduce(
    (sum, row) => sum + (row.latestScan?.issue_count ?? 0),
    0,
  );
  const reposWithIssues = scannedRepoRows.filter(
    (row) => (row.latestScan?.issue_count ?? 0) > 0,
  ).length;

  const repoPercent = scopedRepos.length > 0 ? (scannedRepos.length / scopedRepos.length) * 100 : 0;
  const ownerPercent = scannedRepos.length > 0 ? (ownerCount / scannedRepos.length) * 100 : 0;
  const issuePercent = scannedRepos.length > 0 ? (reposWithIssues / scannedRepos.length) * 100 : 0;

  const isAllScans = scannerScanId === ALL_SCANS_VALUE;
  const selectedScans = isAllScans ? availableScans : activeScan ? [activeScan] : [];

  const handleSelectRepoRow = ({ repo, latestScan }: ScannedRepoRow) => {
    onScannerRepoChange(repo.repository_id);
    onScannerBranchChange(latestScan?.branch_name ?? '');
    onScannerScanChange(latestScan?.scan_id ?? '');
    setOpenScannerMenu(null);
    scannerSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const repoColumns: TableColumn<ScannedRepoRow>[] = [
    { key: 'repo', header: 'Repository', render: ({ repo }) => repo.name },
    { key: 'owner', header: 'Owner', render: ({ repo }) => repo.owner_name },
    {
      key: 'branch',
      header: 'Latest Branch',
      render: ({ latestScan }) => latestScan?.branch_name ?? '—',
    },
    {
      key: 'pushedBy',
      header: 'Pushed By',
      render: ({ latestScan }) => latestScan?.pushed_by || '—',
    },
    {
      key: 'issues',
      header: 'Issues',
      render: ({ latestScan }) => (latestScan ? latestScan.issue_count : '—'),
    },
    {
      key: 'lastScan',
      header: 'Last Scan',
      render: ({ latestScan }) => (latestScan ? formatScanDate(latestScan.started_at) : '—'),
    },
    {
      key: 'status',
      header: 'Status',
      render: ({ latestScan }) =>
        latestScan ? (
          <span className={`rs-activity-status ${getStatusBadgeClass(latestScan.status)}`}>
            {formatStatusLabel(latestScan.status)}
          </span>
        ) : (
          '—'
        ),
    },
  ];

  const scanColumns: TableColumn<ScanSummaryItem>[] = [
    {
      key: 'scanId',
      header: 'Scan ID',
      render: (scan) => <span className="rs-scan-mono">{scan.scan_id.slice(0, 8)}</span>,
    },
    {
      key: 'commit',
      header: 'Commit',
      render: (scan) => (
        <span className="rs-scan-mono">
          {scan.commit_hash ? scan.commit_hash.slice(0, 7) : '—'}
        </span>
      ),
    },
    { key: 'message', header: 'Message', render: (scan) => scan.commit_message || '—' },
    { key: 'pushedBy', header: 'Pushed By', render: (scan) => scan.pushed_by || '—' },
    { key: 'issues', header: 'Issues', render: (scan) => scan.issue_count },
    { key: 'occurrences', header: 'Occurrences', render: (scan) => scan.occurrence_count },
    { key: 'high', header: 'High', render: (scan) => scan.high_count },
    { key: 'medium', header: 'Medium', render: (scan) => scan.medium_count },
    { key: 'low', header: 'Low', render: (scan) => scan.low_count },
    ...(isAllScans
      ? [
          {
            key: 'status',
            header: 'Status',
            render: (scan: ScanSummaryItem) => (
              <span className={`rs-activity-status ${getStatusBadgeClass(scan.status)}`}>
                {formatStatusLabel(scan.status)}
              </span>
            ),
          },
        ]
      : []),
  ];

  return (
    <section className="rs-scanners-section" aria-label="Repositories">
      <div className="rs-stat-progress-row">
        <StatProgressItem
          value={scannedRepos.length}
          label="Repositories"
          percent={repoPercent}
          color="#172554"
        />
        <StatProgressItem
          value={ownerCount}
          label="Owners"
          percent={ownerPercent}
          color="#2563EB"
        />
        <StatProgressItem
          value={totalIssues}
          label="Total Issues"
          percent={issuePercent}
          color="#60A5FA"
        />
      </div>

      <TabularData
        columns={repoColumns}
        rows={scannedRepoRows}
        getRowKey={({ repo }) => repo.repository_id}
        loading={reposLoading}
        loadingMessage="Loading repositories..."
        error={reposError}
        emptyMessage="No scanned repositories yet."
        selectedRowKey={scannerRepoId}
        onRowClick={handleSelectRepoRow}
      />

      <div ref={scannerSectionRef} style={{ marginTop: 28, scrollMarginTop: 20 }}>
        <div className="rs-scanners-header">
          <h2 className="rs-scanners-title">Scanner</h2>
          {(scannerRepoId || scannerBranchName || scannerScanId) && (
            <button
              type="button"
              className="rs-scanners-clear-btn"
              onClick={() => {
                onClearFilters();
                setOpenScannerMenu(null);
              }}
            >
              Clear filters
            </button>
          )}
        </div>

        <div className="rs-scanner-selectors">
          <div className="rs-scanner-select-wrap">
            <button
              type="button"
              className={`rs-scanner-select-btn${openScannerMenu === 'repo' ? ' open' : ''}`}
              onClick={() => setOpenScannerMenu((prev) => (prev === 'repo' ? null : 'repo'))}
              aria-expanded={openScannerMenu === 'repo'}
            >
              <span className="rs-scanner-select-text">
                {activeRepo ? `${activeRepo.owner_name}/${activeRepo.name}` : 'Select Repo'}
              </span>
              <ChevronIcon open={openScannerMenu === 'repo'} />
            </button>
            {openScannerMenu === 'repo' && (
              <div className="rs-scanner-dropdown-menu" role="menu">
                {scannedRepos.length === 0 ? (
                  <div className="rs-scanner-dropdown-empty">No scanned repositories found</div>
                ) : (
                  scannedRepos.map((repo) => (
                    <button
                      key={repo.repository_id}
                      type="button"
                      role="menuitem"
                      className={`rs-scanner-dropdown-item${scannerRepoId === repo.repository_id ? ' active' : ''}`}
                      onClick={() => {
                        onScannerRepoChange(repo.repository_id);
                        onScannerBranchChange('');
                        onScannerScanChange('');
                        setOpenScannerMenu(null);
                      }}
                    >
                      {repo.owner_name}/{repo.name}
                    </button>
                  ))
                )}
              </div>
            )}
          </div>

          <div className="rs-scanner-select-wrap">
            <button
              type="button"
              className={`rs-scanner-select-btn${openScannerMenu === 'branch' ? ' open' : ''}`}
              onClick={() => {
                if (!scannerRepoId) {
                  setOpenScannerMenu('repo');
                  return;
                }
                setOpenScannerMenu((prev) => (prev === 'branch' ? null : 'branch'));
              }}
              aria-expanded={openScannerMenu === 'branch'}
            >
              <span className="rs-scanner-select-text">
                {activeBranch ? activeBranch.branch_name : 'Select Branch'}
              </span>
              <ChevronIcon open={openScannerMenu === 'branch'} />
            </button>
            {openScannerMenu === 'branch' && (
              <div className="rs-scanner-dropdown-menu" role="menu">
                {availableBranches.length === 0 ? (
                  <div className="rs-scanner-dropdown-empty">No branches found</div>
                ) : (
                  availableBranches.map((branch) => (
                    <button
                      key={branch.branch_name}
                      type="button"
                      role="menuitem"
                      className={`rs-scanner-dropdown-item${scannerBranchName === branch.branch_name ? ' active' : ''}`}
                      onClick={() => {
                        onScannerBranchChange(branch.branch_name);
                        onScannerScanChange('');
                        setOpenScannerMenu(null);
                      }}
                    >
                      {branch.branch_name}
                    </button>
                  ))
                )}
              </div>
            )}
          </div>

          <div className="rs-scanner-select-wrap">
            <button
              type="button"
              className={`rs-scanner-select-btn${openScannerMenu === 'scan' ? ' open' : ''}`}
              onClick={() => {
                if (!scannerRepoId) {
                  setOpenScannerMenu('repo');
                  return;
                }
                if (!scannerBranchName) {
                  setOpenScannerMenu('branch');
                  return;
                }
                setOpenScannerMenu((prev) => (prev === 'scan' ? null : 'scan'));
              }}
              aria-expanded={openScannerMenu === 'scan'}
            >
              <span className="rs-scanner-select-text">
                {isAllScans && availableScans.length > 0
                  ? `All Scans (${availableScans.length})`
                  : activeScan
                    ? `Scan ${activeScan.scan_id.slice(0, 8)}`
                    : 'Select Scan'}
              </span>
              <ChevronIcon open={openScannerMenu === 'scan'} />
            </button>
            {openScannerMenu === 'scan' && (
              <div className="rs-scanner-dropdown-menu" role="menu">
                {availableScans.length === 0 ? (
                  <div className="rs-scanner-dropdown-empty">No scans found</div>
                ) : (
                  <>
                    <button
                      type="button"
                      role="menuitem"
                      className={`rs-scanner-dropdown-item${isAllScans ? ' active' : ''}`}
                      onClick={() => {
                        onScannerScanChange(ALL_SCANS_VALUE);
                        setOpenScannerMenu(null);
                      }}
                    >
                      Select All ({availableScans.length})
                    </button>
                    {availableScans.map((scan) => (
                      <button
                        key={scan.scan_id}
                        type="button"
                        role="menuitem"
                        className={`rs-scanner-dropdown-item${scannerScanId === scan.scan_id ? ' active' : ''}`}
                        onClick={() => {
                          onScannerScanChange(scan.scan_id);
                          setOpenScannerMenu(null);
                        }}
                      >
                        {scan.scan_id.slice(0, 8)} — {formatStatusLabel(scan.status)}
                      </button>
                    ))}
                  </>
                )}
              </div>
            )}
          </div>
        </div>

        {activeRepo && activeBranch && selectedScans.length > 0 ? (
          <TabularData
            columns={scanColumns}
            rows={selectedScans}
            getRowKey={(scan) => scan.scan_id}
            title={`${isAllScans ? 'Scan Results' : 'Scan Result'} — ${activeRepo.owner_name}/${activeRepo.name} / ${activeBranch.branch_name}`}
            headerRight={
              isAllScans ? (
                <span className="rs-activity-count">
                  {selectedScans.length} {selectedScans.length === 1 ? 'scan' : 'scans'}
                </span>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span
                    className={`rs-activity-status ${getStatusBadgeClass(selectedScans[0].status)}`}
                  >
                    {formatStatusLabel(selectedScans[0].status)}
                  </span>
                  <button
                    type="button"
                    className="rs-findings-open-btn"
                    onClick={() => navigate(`/dashboard/scans/${selectedScans[0].scan_id}`)}
                  >
                    View issues &rarr;
                  </button>
                </div>
              )
            }
            getRowTitle={() => 'Click to view all issues for this scan'}
            onRowClick={(scan) => navigate(`/dashboard/scans/${scan.scan_id}`)}
          />
        ) : (
          <div className="rs-scans-table-card">
            <p className="rs-activity-empty">
              Select a repository, branch, and scan above to view scan results.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
