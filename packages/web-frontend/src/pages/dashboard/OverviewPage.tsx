import { useState } from 'react';
import type { RepoWithBranches } from '../../api/repos';
import {
  formatStatusLabel,
  getLatestScan,
  getStatusBadgeClass,
} from './scanUtils';

const CHART_W = 360;
const CHART_H = 176;
const PAD_LEFT = 32;
const PAD_RIGHT = 16;
const PAD_TOP = 14;
const PAD_BOTTOM = 26;
const INNER_W = CHART_W - PAD_LEFT - PAD_RIGHT;
const INNER_H = CHART_H - PAD_TOP - PAD_BOTTOM;

function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function buildLinePath(pts: { x: number; y: number }[]): string {
  return pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
}

function buildAreaPath(pts: { x: number; y: number }[]): string {
  const baseline = PAD_TOP + INNER_H;
  return `${buildLinePath(pts)} L ${pts[pts.length - 1].x} ${baseline} L ${pts[0].x} ${baseline} Z`;
}

function renderCardMessage(message: string, isError = false) {
  return (
    <p
      className="rs-activity-empty"
      style={{ color: isError ? '#fecaca' : 'rgba(238,240,255,0.82)' }}
    >
      {message}
    </p>
  );
}

export function OverviewPage({
  recentRepos,
  scopedRepos,
  reposLoading,
  reposError,
  statsReady,
  activeRepoCount,
  onSelectBranch,
}: {
  recentRepos: RepoWithBranches[];
  scopedRepos: RepoWithBranches[];
  reposLoading: boolean;
  reposError: string;
  statsReady: boolean;
  activeRepoCount: number;
  onSelectBranch: (repo: RepoWithBranches, branchName: string, scanId: string) => void;
}) {
  const [expandedRepoId, setExpandedRepoId] = useState<string | null>(null);
  const [hoveredSeverity, setHoveredSeverity] = useState<{
    label: string;
    value: number;
    color: string;
  } | null>(null);

  const scopedScans = scopedRepos.flatMap((r) =>
    r.branches.flatMap((b) =>
      b.scans.map((scan) => ({
        ...scan,
        repoLabel: `${r.owner_name}/${r.name}`,
      })),
    ),
  );
  const completedScans = scopedScans.filter((s) => s.status === 'completed');
  const failedCount = scopedScans.filter(
    (s) => s.status === 'failed' || s.status === 'timed_out',
  ).length;

  const totals = completedScans.reduce(
    (acc, s) => ({
      occurrences: acc.occurrences + (s.occurrence_count || 0),
      issues: acc.issues + (s.issue_count || 0),
      high: acc.high + (s.high_count || 0),
      medium: acc.medium + (s.medium_count || 0),
      low: acc.low + (s.low_count || 0),
    }),
    { occurrences: 0, issues: 0, high: 0, medium: 0, low: 0 },
  );

  const sorted = [...completedScans]
    .sort((a, b) => new Date(a.started_at).getTime() - new Date(b.started_at).getTime())
    .slice(-8);

  const maxVal = Math.max(...sorted.map((s) => s.occurrence_count || 0), 1);
  const step = INNER_W / Math.max(sorted.length - 1, 1);

  const toPoints = (vals: number[]) =>
    vals.map((v, i) => ({
      x: PAD_LEFT + i * step,
      y: PAD_TOP + INNER_H - (v / maxVal) * INNER_H,
    }));

  const rawPts = toPoints(sorted.map((s) => s.occurrence_count || 0));
  const highPts = toPoints(sorted.map((s) => s.high_count || 0));
  const yTicks = Array.from(new Set([0, Math.round(maxVal / 2), maxVal])).map((value) => ({
    y: PAD_TOP + INNER_H - (value / maxVal) * INNER_H,
    label: value,
  }));

  const sevSlices = [
    { label: 'High', value: totals.high, color: '#d98236' },
    { label: 'Medium', value: totals.medium, color: '#d9c14a' },
    { label: 'Low', value: totals.low, color: '#7bc062' },
  ];
  const totalFindings = totals.high + totals.medium + totals.low;
  const r = 68;
  const cx = 100;
  const cy = 100;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="rs-dash-overview rs-ov-activity-grid">
      <section className="rs-activity-card" aria-label="Recent Activity">
        <div className="rs-activity-header">
          <h2 className="rs-activity-title">Recent Activity</h2>
          {statsReady && (
            <span className="rs-activity-count">
              {activeRepoCount} {activeRepoCount === 1 ? 'repo' : 'repos'}
            </span>
          )}
        </div>

        {reposLoading ? (
          <p className="rs-activity-empty">Loading repositories...</p>
        ) : reposError ? (
          <p className="rs-activity-empty error">{reposError}</p>
        ) : recentRepos.length === 0 ? (
          <p className="rs-activity-empty">No repositories found.</p>
        ) : (
          <ul className="rs-activity-list">
            {recentRepos.map((repo) => {
              const isExpanded = expandedRepoId === repo.repository_id;
              const panelId = `repo-branches-${repo.repository_id}`;

              return (
                <li
                  key={repo.repository_id}
                  className={`rs-activity-repo${isExpanded ? ' expanded' : ''}`}
                >
                  <button
                    type="button"
                    className="rs-activity-repo-btn"
                    aria-expanded={isExpanded}
                    aria-controls={panelId}
                    onClick={() =>
                      setExpandedRepoId((prev) =>
                        prev === repo.repository_id ? null : repo.repository_id,
                      )
                    }
                  >
                    <span className="rs-activity-repo-name">
                      {repo.owner_name}/{repo.name}
                    </span>

                    <span className="rs-activity-repo-right">
                      <span className="rs-activity-meta">
                        {repo.branches.length > 0
                          ? `${repo.branches.length} ${repo.branches.length === 1 ? 'branch' : 'branches'}`
                          : 'No scans'}
                      </span>
                      <svg
                        className={`rs-activity-chevron${isExpanded ? ' open' : ''}`}
                        width="16"
                        height="16"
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
                    </span>
                  </button>

                  {isExpanded && (
                    <div
                      id={panelId}
                      className="rs-activity-branches"
                      role="region"
                      aria-label={`Branches for ${repo.owner_name}/${repo.name}`}
                    >
                      {repo.branches.length > 0 ? (
                        repo.branches.map((branch) => {
                          const branchScan = getLatestScan(branch.scans);

                          return (
                            <button
                              key={branch.branch_name}
                              type="button"
                              className="rs-activity-branch-row rs-activity-branch-btn"
                              onClick={() =>
                                onSelectBranch(
                                  repo,
                                  branch.branch_name,
                                  branchScan?.scan_id ?? '',
                                )
                              }
                            >
                              <span className="rs-activity-branch-name">
                                {branch.branch_name}
                              </span>
                              <span className="rs-activity-branch-right">
                                {branchScan && (
                                  <span
                                    className={`rs-activity-status ${getStatusBadgeClass(branchScan.status)}`}
                                  >
                                    {formatStatusLabel(branchScan.status)}
                                  </span>
                                )}
                                <span className="rs-activity-meta">
                                  {branch.scans.length}{' '}
                                  {branch.scans.length === 1 ? 'scan' : 'scans'}
                                </span>
                              </span>
                            </button>
                          );
                        })
                      ) : (
                        <div className="rs-activity-branch-row">
                          <span className="rs-activity-branch-name">
                            {repo.default_branch}
                          </span>
                          <span className="rs-activity-meta">No scans yet</span>
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <div className="rs-ov-right-col">
        <section className="rs-trend-card" aria-label="Scan and Severity Trend">
          <div className="rs-pulse-head">
            <div>
              <h2 className="rs-pulse-title">Scan Trend</h2>
              <p className="rs-pulse-sub">
                {reposLoading
                  ? 'Loading scans...'
                  : `${totals.occurrences} occurrences · ${totals.issues} unique · ${totals.high} high${failedCount > 0 ? ` · ${failedCount} failed` : ''}`}
              </p>
            </div>
          </div>

          {reposLoading ? (
            renderCardMessage('Loading scan trend...')
          ) : reposError ? (
            renderCardMessage(reposError, true)
          ) : sorted.length < 2 ? (
            renderCardMessage('Need at least 2 completed scans to show trends.')
          ) : (
            <>
              <svg
                className="rs-trend-svg"
                viewBox={`0 0 ${CHART_W} ${CHART_H}`}
                preserveAspectRatio="none"
                role="img"
                aria-label="Dual-layer scan occurrences and high severity trend chart"
              >
                <defs>
                  <linearGradient id="rsAreaRaw" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#818cf8" stopOpacity="0.65" />
                    <stop offset="100%" stopColor="#818cf8" stopOpacity="0.04" />
                  </linearGradient>
                  <linearGradient id="rsAreaHigh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#fbbf24" stopOpacity="0.7" />
                    <stop offset="100%" stopColor="#fbbf24" stopOpacity="0.04" />
                  </linearGradient>
                </defs>

                {yTicks.map((tick) => (
                  <g key={tick.label}>
                    <line
                      x1={PAD_LEFT}
                      x2={CHART_W - PAD_RIGHT}
                      y1={tick.y}
                      y2={tick.y}
                      stroke="rgba(255,255,255,0.14)"
                      strokeDasharray={tick.label === 0 ? undefined : '3 4'}
                    />
                    <text
                      x={PAD_LEFT - 6}
                      y={tick.y + 3}
                      textAnchor="end"
                      fill="rgba(238,240,255,0.72)"
                      fontSize="9.5"
                    >
                      {tick.label}
                    </text>
                  </g>
                ))}

                {rawPts.map((pt, i) => {
                  const showLabel =
                    sorted.length <= 4 ||
                    i === 0 ||
                    i === sorted.length - 1 ||
                    i === Math.floor((sorted.length - 1) / 2);
                  if (!showLabel) return null;
                  return (
                    <text
                      key={sorted[i].scan_id}
                      x={pt.x}
                      y={CHART_H - 6}
                      textAnchor="middle"
                      fill="rgba(238,240,255,0.75)"
                      fontSize="9"
                    >
                      {formatShortDate(sorted[i].started_at)}
                    </text>
                  );
                })}

                <path d={buildAreaPath(rawPts)} fill="url(#rsAreaRaw)" />
                <path d={buildLinePath(rawPts)} fill="none" stroke="#c7d2fe" strokeWidth="2.2" />

                <path d={buildAreaPath(highPts)} fill="url(#rsAreaHigh)" />
                <path d={buildLinePath(highPts)} fill="none" stroke="#fde68a" strokeWidth="2.2" />

                {rawPts.map((pt, i) => {
                  const scan = sorted[i];
                  return (
                    <circle key={scan.scan_id} cx={pt.x} cy={pt.y} r="3" fill="#e0e7ff">
                      <title>
                        {`${scan.repoLabel} / ${scan.branch_name} (${formatShortDate(scan.started_at)}): ${scan.occurrence_count} occurrences, ${scan.high_count} high`}
                      </title>
                    </circle>
                  );
                })}
              </svg>

              <div className="rs-trend-legend">
                <span>
                  <i className="rs-legend-dot raw" />
                  Occurrences
                </span>
                <span>
                  <i className="rs-legend-dot high" />
                  High Severity
                </span>
              </div>
            </>
          )}
        </section>

        <section className="rs-trend-card rs-severity-card" aria-label="Finding Severity">
          <div className="rs-sev-head">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M21.21 15.89A10 10 0 1 1 8 2.83" />
              <path d="M22 12A10 10 0 0 0 12 2v10z" />
            </svg>
            <h2 className="rs-pulse-title">Finding Severity</h2>
          </div>

          {reposLoading ? (
            renderCardMessage('Loading severities...')
          ) : reposError ? (
            renderCardMessage(reposError, true)
          ) : totalFindings === 0 ? (
            renderCardMessage('No findings recorded yet.')
          ) : (
            <>
              <div className="rs-sev-legend">
                {sevSlices.map((slice) => (
                  <span
                    key={slice.label}
                    className="rs-sev-legend-item"
                    onMouseEnter={() => setHoveredSeverity(slice)}
                    onMouseLeave={() => setHoveredSeverity(null)}
                  >
                    <i className="rs-sev-swatch" style={{ backgroundColor: slice.color }} />
                    {slice.label} ({slice.value})
                  </span>
                ))}
              </div>

              <div className="rs-sev-donut-wrap">
                <svg
                  viewBox="0 0 200 200"
                  className="rs-sev-donut-svg"
                  role="img"
                  aria-label="Finding severity distribution donut chart"
                >
                  {sevSlices.map((slice) => {
                    if (slice.value <= 0) return null;
                    const segLen = (slice.value / totalFindings) * circ;
                    const dashArray = `${segLen} ${circ - segLen}`;
                    const dashOffset = -offset;
                    offset += segLen;

                    return (
                      <circle
                        key={slice.label}
                        cx={cx}
                        cy={cy}
                        r={r}
                        fill="transparent"
                        stroke={slice.color}
                        strokeWidth={hoveredSeverity?.label === slice.label ? 36 : 32}
                        strokeDasharray={dashArray}
                        strokeDashoffset={dashOffset}
                        transform={`rotate(-90 ${cx} ${cy})`}
                        className="rs-sev-slice"
                        onMouseEnter={() => setHoveredSeverity(slice)}
                        onMouseLeave={() => setHoveredSeverity(null)}
                      />
                    );
                  })}
                  <text x={cx} y={cy - 4} textAnchor="middle" className="rs-sev-center-val">
                    {hoveredSeverity ? hoveredSeverity.value : totalFindings}
                  </text>
                  <text x={cx} y={cy + 14} textAnchor="middle" className="rs-sev-center-lbl">
                    {hoveredSeverity ? hoveredSeverity.label : 'Findings'}
                  </text>
                </svg>
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
