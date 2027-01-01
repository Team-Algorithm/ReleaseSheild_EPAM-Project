import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  FindingsApiError,
  fetchScanFindings,
  type FindingItem,
  type FindingSeverity,
  type FindingStatus,
  type FindingsPagination,
  type ScanFindingsHeader,
} from '../../api/findings';
import { BrandLogo } from '../../components/BrandLogo';
import { StatProgressItem } from '../../components/StatProgressItem';
import { TabularData, type TableColumn } from '../../components/TabularData';
import { formatStatusLabel, getStatusBadgeClass } from './scanUtils';

const PAGE_LIMIT = 50;

function formatLocation(finding: FindingItem): string {
  if (finding.start_line === null) return finding.file_path;
  if (finding.end_line !== null && finding.end_line !== finding.start_line) {
    return `${finding.file_path}:${finding.start_line}-${finding.end_line}`;
  }
  return `${finding.file_path}:${finding.start_line}`;
}

export function IssuePage() {
  const { scanId = '' } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState<ScanFindingsHeader | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [pagination, setPagination] = useState<FindingsPagination>({
    page: 1,
    limit: PAGE_LIMIT,
    total: 0,
    total_pages: 0,
  });

  const [severity, setSeverity] = useState<FindingSeverity | ''>('');
  const [status, setStatus] = useState<FindingStatus | ''>('');
  const [tool, setTool] = useState('');
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!scanId) return;

    let cancelled = false;

    async function loadFindings() {
      setLoading(true);
      setError('');
      try {
        const data = await fetchScanFindings(scanId, {
          severity: severity || undefined,
          status: status || undefined,
          tool: tool || undefined,
          page,
          limit: PAGE_LIMIT,
        });
        if (cancelled) return;

        setScan(data.scan);
        setFindings(data.findings);
        setPagination(data.pagination);
        setExpandedId(null);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof FindingsApiError && err.status === 401) {
          navigate('/signin', { replace: true });
          return;
        }
        setError(err instanceof Error ? err.message : 'Unable to load scan findings.');
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadFindings();
    return () => {
      cancelled = true;
    };
  }, [scanId, severity, status, tool, page, navigate]);

  const displayError = !scanId ? 'Missing scan ID.' : error;
  const isLoading = Boolean(scanId) && loading;
  const hasNoIssues = scan !== null && scan.occurrence_count === 0;
  const hasFilters = Boolean(severity || status || tool);

  const totalOccurrences = scan?.occurrence_count ?? 0;
  const toPercent = (count: number) =>
    totalOccurrences > 0 ? (count / totalOccurrences) * 100 : 0;
  const hasPagination = !isLoading && !displayError && pagination.total_pages > 1;

  const columns: TableColumn<FindingItem>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (finding) => (
        <span className={`rs-sev-badge ${finding.severity}`}>
          {formatStatusLabel(finding.severity)}
        </span>
      ),
    },
    {
      key: 'rule',
      header: 'Rule',
      render: (finding) => <span className="rs-scan-mono">{finding.normalized_rule_id}</span>,
    },
    {
      key: 'title',
      header: 'Title',
      render: (finding) => <div className="rs-finding-title">{finding.title}</div>,
    },
    {
      key: 'location',
      header: 'File & Line',
      render: (finding) => (
        <span className="rs-scan-mono rs-finding-file">{formatLocation(finding)}</span>
      ),
    },
    {
      key: 'tool',
      header: 'Tool',
      render: (finding) => (finding.tools.length > 0 ? finding.tools.join(', ') : '—'),
    },
    {
      key: 'author',
      header: 'Author',
      render: (finding) => finding.author_name || finding.author_email || '—',
    },
    {
      key: 'status',
      header: 'Status',
      render: (finding) => (
        <span className={`rs-activity-status ${getStatusBadgeClass(finding.status)}`}>
          {formatStatusLabel(finding.status)}
        </span>
      ),
    },
  ];

  return (
    <div className="rs-dash-layout">
      <header className="rs-dash-topbar">
        <div className="rs-dash-topbar-left">
          <button
            type="button"
            className="rs-dash-logo-btn"
            onClick={() => navigate('/')}
            aria-label="releaseshield home"
          >
            <BrandLogo className="rs-dash-brand-box" />
          </button>
        </div>

        <button
          type="button"
          className="rs-dash-pill-btn"
          onClick={() => navigate('/dashboard')}
        >
          &larr; Back to Dashboard
        </button>
      </header>

      <main className="rs-findings-page" aria-label="Scan issues">
        <div className="rs-findings-header">
          <div>
            <nav className="rs-dash-breadcrumb" aria-label="Breadcrumb">
              <button
                type="button"
                className="rs-dash-breadcrumb-link"
                onClick={() => navigate('/dashboard')}
              >
                Dashboard
              </button>
              <span className="rs-dash-breadcrumb-sep" aria-hidden="true">
                &gt;
              </span>
              <button
                type="button"
                className="rs-dash-breadcrumb-link"
                onClick={() =>
                  navigate('/dashboard', {
                    state: {
                      tab: 'repositories',
                      repoId: scan?.repository_id ?? '',
                      branchName: scan?.branch_name ?? '',
                      scanId: scan?.scan_id ?? '',
                    },
                  })
                }
              >
                Repositories
              </button>
              <span className="rs-dash-breadcrumb-sep" aria-hidden="true">
                &gt;
              </span>
              <span className="rs-dash-breadcrumb-current">Scan {scanId.slice(0, 8)}</span>
            </nav>

            <h1 className="rs-dash-page-title">
              {scan ? `${scan.owner_name}/${scan.repo_name} / ${scan.branch_name}` : 'Scan Issues'}
            </h1>
          </div>

          {scan && (
            <span className={`rs-activity-status ${getStatusBadgeClass(scan.status)}`}>
              {formatStatusLabel(scan.status)}
            </span>
          )}
        </div>

        {scan && (
          <div className="rs-stat-progress-row">
            <StatProgressItem value={scan.high_count} label="High" percent={toPercent(scan.high_count)} color="#172554" />
            <StatProgressItem value={scan.medium_count} label="Medium" percent={toPercent(scan.medium_count)} color="#2563EB" />
            <StatProgressItem value={scan.low_count} label="Low" percent={toPercent(scan.low_count)} color="#60A5FA" />
          </div>
        )}

        <div className="rs-findings-filters" aria-label="Filter issues">
          <select
            className="rs-findings-select"
            aria-label="Filter by severity"
            value={severity}
            disabled={hasNoIssues}
            onChange={(e) => {
              setSeverity(e.target.value as FindingSeverity | '');
              setPage(1);
            }}
          >
            <option value="">All Severities</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            className="rs-findings-select"
            aria-label="Filter by status"
            value={status}
            disabled={hasNoIssues}
            onChange={(e) => {
              setStatus(e.target.value as FindingStatus | '');
              setPage(1);
            }}
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="resolved">Resolved</option>
            <option value="unresolved">Unresolved</option>
          </select>

          <select
            className="rs-findings-select"
            aria-label="Filter by tool"
            value={tool}
            disabled={hasNoIssues}
            onChange={(e) => {
              setTool(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Tools</option>
            <option value="trivy">Trivy</option>
            <option value="semgrep">Semgrep</option>
            <option value="gitleaks">Gitleaks</option>
          </select>

          {hasFilters && !hasNoIssues && (
            <button
              type="button"
              className="rs-scanners-clear-btn"
              onClick={() => {
                setSeverity('');
                setStatus('');
                setTool('');
                setPage(1);
              }}
            >
              Clear filters
            </button>
          )}
        </div>

        <TabularData
          columns={columns}
          rows={findings}
          getRowKey={(finding) => finding.occurrence_id}
          title={`Issues${!isLoading && !displayError ? ` (${pagination.total})` : ''}`}
          loading={isLoading}
          loadingMessage="Loading issues..."
          error={displayError}
          emptyMessage={
            hasFilters ? 'No issues match the selected filters.' : 'No issues found in this scan.'
          }
          selectedRowKey={expandedId}
          expandedRowKey={expandedId}
          onRowClick={(finding) =>
            setExpandedId((prev) =>
              prev === finding.occurrence_id ? null : finding.occurrence_id,
            )
          }
          renderExpandedRow={(finding) => (
            <div className="rs-finding-detail">
              <div>
                <strong>Message:</strong> {finding.message || 'No additional description provided.'}
              </div>
              <div className="rs-finding-detail-meta">
                <span>
                  <strong>Path:</strong>{' '}
                  <span className="rs-scan-mono">{formatLocation(finding)}</span>
                </span>
                {finding.author_email && (
                  <span>
                    <strong>Author Email:</strong> {finding.author_email}
                  </span>
                )}
                <span>
                  <strong>Occurrence ID:</strong>{' '}
                  <span className="rs-scan-mono">{finding.occurrence_id.slice(0, 8)}</span>
                </span>
              </div>
              {finding.evidence && (
                <pre className="rs-finding-evidence">{finding.evidence}</pre>
              )}
            </div>
          )}
          footer={
            hasPagination ? (
              <div className="rs-findings-pagination">
                <button
                  type="button"
                  className="rs-findings-page-btn"
                  disabled={pagination.page <= 1}
                  onClick={() => setPage((prev) => Math.max(1, prev - 1))}
                >
                  Previous
                </button>
                <span className="rs-findings-page-info">
                  Page {pagination.page} of {pagination.total_pages} ({pagination.total} total)
                </span>
                <button
                  type="button"
                  className="rs-findings-page-btn"
                  disabled={pagination.page >= pagination.total_pages}
                  onClick={() => setPage((prev) => Math.min(pagination.total_pages, prev + 1))}
                >
                  Next
                </button>
              </div>
            ) : undefined
          }
        />
      </main>
    </div>
  );
}
