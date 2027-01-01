import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  fetchCurrentUser,
  getCachedUser,
  logoutUser,
  type AuthUser,
  type UserOrganization,
} from '../api/auth';
import {
  fetchUserRepos,
  type RepoWithBranches,
  type ScanSummaryItem,
} from '../api/repos';
import { BrandLogo } from '../components/BrandLogo';
import { StatProgressItem } from '../components/StatProgressItem';
import { DocumentationContent } from './DocumentationPage';

type DashboardTab = 'dashboard' | 'repositories' | 'documentation' | 'integrations';

interface DashboardLocationState {
  tab?: DashboardTab;
  repoId?: string;
  branchName?: string;
  scanId?: string;
}

const ALL_SCANS_VALUE = '__all__';

function getInitials(user: AuthUser): string {
  const display = (user.name || user.username).trim();
  const parts = display.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return display.slice(0, 2).toUpperCase();
}

function getLatestScan(scans: ScanSummaryItem[]): ScanSummaryItem | null {
  if (scans.length === 0) return null;
  return scans.reduce((latest, current) =>
    new Date(current.started_at).getTime() > new Date(latest.started_at).getTime()
      ? current
      : latest,
  );
}

function getLatestRepoScan(repo: RepoWithBranches): ScanSummaryItem | null {
  const branchLatest = repo.branches
    .map((branch) => getLatestScan(branch.scans))
    .filter((scan): scan is ScanSummaryItem => scan !== null);
  return getLatestScan(branchLatest);
}

function formatStatusLabel(status: string): string {
  if (status === 'timed_out') return 'Timed out';
  return status.charAt(0).toUpperCase() + status.slice(1);
}

function getStatusBadgeClass(status: string): string {
  if (status === 'completed') return 'completed';
  if (status === 'running') return 'running';
  if (status === 'failed' || status === 'timed_out') return 'failed';
  return 'idle';
}

function formatScanDate(iso: string): string {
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

function generateCliCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(8);
  window.crypto.getRandomValues(bytes);
  const part1 = Array.from(bytes.slice(0, 4), (b) => alphabet[b % alphabet.length]).join('');
  const part2 = Array.from(bytes.slice(4, 8), (b) => alphabet[b % alphabet.length]).join('');
  return `RS-CLI-${part1}-${part2}`;
}

export function DashboardPage() {
  const navigate = useNavigate();
  const locationState = useLocation().state as DashboardLocationState | null;
  const initialSession = getCachedUser();
  const [user, setUser] = useState<AuthUser | null>(initialSession?.user ?? null);
  const [organizations, setOrganizations] = useState<UserOrganization[]>(
    initialSession?.organizations ?? [],
  );
  const [repositories, setRepositories] = useState<RepoWithBranches[]>([]);
  const [reposLoading, setReposLoading] = useState(true);
  const [reposError, setReposError] = useState('');
  const [authLoading, setAuthLoading] = useState(!initialSession);
  const [authError, setAuthError] = useState('');
  const [logoutError, setLogoutError] = useState('');
  const [failedAvatarUrl, setFailedAvatarUrl] = useState<string | null>(null);

  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [selectedSpace, setSelectedSpace] = useState('My space');
  const [profileOpen, setProfileOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<DashboardTab>(
    locationState?.tab ?? 'dashboard',
  );
  const [cliCode, setCliCode] = useState<string>('');
  const [expandedRepoId, setExpandedRepoId] = useState<string | null>(null);
  const [selectedBranchFilter, setSelectedBranchFilter] = useState<{
    repoName: string;
    branchName: string;
    scanCount: number;
  } | null>(null);
  const [scannerRepoId, setScannerRepoId] = useState<string>(
    locationState?.repoId ?? '',
  );
  const [scannerBranchName, setScannerBranchName] = useState<string>(
    locationState?.branchName ?? '',
  );
  const [scannerScanId, setScannerScanId] = useState<string>(
    locationState?.scanId ?? '',
  );
  const [openScannerMenu, setOpenScannerMenu] = useState<'repo' | 'branch' | 'scan' | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchOpen, setSearchOpen] = useState(false);
  const [hoveredSeverity, setHoveredSeverity] = useState<{
    label: string;
    value: number;
    color: string;
  } | null>(null);

  const workspaceRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);
  const scannerSectionRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;

    async function loadSession() {
      try {
        const data = await fetchCurrentUser();
        if (cancelled) return;

        if (!data) {
          navigate('/signin', { replace: true });
          return;
        }

        setUser(data.user);
        setOrganizations(data.organizations);
      } catch (err) {
        if (cancelled) return;
        setAuthError(err instanceof Error ? err.message : 'Unable to verify session');
      } finally {
        if (!cancelled) {
          setAuthLoading(false);
        }
      }
    }

    loadSession();
    return () => {
      cancelled = true;
    };
  }, [navigate]);

  useEffect(() => {
    if (!user) return;
    let cancelled = false;

    async function loadRepos() {
      setReposLoading(true);
      setReposError('');
      try {
        const data = await fetchUserRepos(10);
        if (cancelled) return;
        setRepositories(data);
      } catch (err) {
        if (cancelled) return;
        setReposError(err instanceof Error ? err.message : 'Unable to load repositories');
      } finally {
        if (!cancelled) {
          setReposLoading(false);
        }
      }
    }

    loadRepos();
    return () => {
      cancelled = true;
    };
  }, [user]);

  useEffect(() => {
    const handleOutsideClick = (event: MouseEvent) => {
      const target = event.target as Node;
      if (workspaceRef.current && !workspaceRef.current.contains(target)) {
        setWorkspaceOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(target)) {
        setProfileOpen(false);
      }
    };

    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  const handleLogout = async () => {
    setLogoutError('');
    try {
      await logoutUser();
      setProfileOpen(false);
      navigate('/', { replace: true });
    } catch (err) {
      setLogoutError(err instanceof Error ? err.message : 'Failed to log out');
    }
  };

  if (authLoading) {
    return (
      <div className="rs-dash-layout" style={{ justifyContent: 'center', alignItems: 'center', color: '#eef0ff' }}>
        <p>Loading your dashboard...</p>
      </div>
    );
  }

  if (authError || !user) {
    return (
      <div className="rs-dash-layout" style={{ justifyContent: 'center', alignItems: 'center', textAlign: 'center', color: '#eef0ff' }}>
        <div>
          <p>{authError || 'Could not load your account.'}</p>
          <button
            type="button"
            className="rs-btn-primary"
            onClick={() => navigate('/signin')}
          >
            Back to Sign in
          </button>
        </div>
      </div>
    );
  }

  const displayName = user.name || user.username;
  const initials = getInitials(user);
  const avatarUrl = user.avatar_url?.trim() || null;
  const showAvatar = Boolean(avatarUrl && failedAvatarUrl !== avatarUrl);

  const selectedOrg = organizations.find((org) => org.name === selectedSpace);
  const scopedRepos = selectedOrg
    ? repositories.filter((repo) => repo.organisation_id === selectedOrg.organisation_id)
    : repositories;

  const activeRepoCount = scopedRepos.length;
  const branchCount = scopedRepos.reduce((sum, repo) => sum + repo.branches.length, 0);
  const scanCount = scopedRepos.reduce(
    (sum, repo) => sum + repo.branches.reduce((branchSum, branch) => branchSum + branch.scans.length, 0),
    0,
  );
  const statsReady = !reposLoading && !reposError;

  const recentRepos = [...scopedRepos].sort((a, b) => {
    const aTime = getLatestRepoScan(a)?.started_at;
    const bTime = getLatestRepoScan(b)?.started_at;
    if (aTime && bTime) {
      return new Date(bTime).getTime() - new Date(aTime).getTime();
    }
    if (aTime) return -1;
    if (bTime) return 1;
    return `${a.owner_name}/${a.name}`.localeCompare(`${b.owner_name}/${b.name}`);
  });

  const scannedRepos = recentRepos.filter((repo) => repo.has_scans);

  return (
    <div className="rs-dash-layout">
      {/* Unified Top Bar */}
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

        <div className="rs-dash-toolbar">
          <div className="rs-dash-search-wrap">
            <svg
              className="rs-dash-search-icon"
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.3-4.3" />
            </svg>
            <input
              type="search"
              className="rs-dash-search-input"
              placeholder="Search repo or branch..."
              aria-label="Search repositories and branches"
              value={searchQuery}
              onFocus={() => setSearchOpen(true)}
              onBlur={() => window.setTimeout(() => setSearchOpen(false), 160)}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setSearchOpen(true);
              }}
            />
            {searchOpen && searchQuery.trim().length > 0 && (() => {
              const q = searchQuery.trim().toLowerCase();
              const matches = repositories.flatMap((repo) => {
                const fullName = `${repo.owner_name}/${repo.name}`;
                const repoMatches = fullName.toLowerCase().includes(q);
                const branchHits = repo.branches
                  .filter(
                    (b) =>
                      repoMatches || b.branch_name.toLowerCase().includes(q),
                  )
                  .map((b) => ({
                    key: `${repo.repository_id}:${b.branch_name}`,
                    repo,
                    branchName: b.branch_name,
                    label: `${fullName} / ${b.branch_name}`,
                    sub: `${b.scans.length} ${b.scans.length === 1 ? 'scan' : 'scans'}`,
                  }));
                if (repoMatches && branchHits.length === 0) {
                  return [
                    {
                      key: repo.repository_id,
                      repo,
                      branchName: '',
                      label: fullName,
                      sub: 'No scans yet',
                    },
                  ];
                }
                return branchHits;
              }).slice(0, 8);

              return (
                <div className="rs-dash-search-results" role="listbox">
                  {matches.length === 0 ? (
                    <div className="rs-scanner-dropdown-empty">
                      No matches for &ldquo;{searchQuery.trim()}&rdquo;
                    </div>
                  ) : (
                    matches.map((item) => (
                      <button
                        key={item.key}
                        type="button"
                        role="option"
                        className="rs-scanner-dropdown-item"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          const targetBranch = item.repo.branches.find(
                            (b) => b.branch_name === item.branchName,
                          );
                          const latestBranchScan = targetBranch
                            ? getLatestScan(targetBranch.scans)
                            : null;
                          setScannerRepoId(item.repo.repository_id);
                          setScannerBranchName(item.branchName);
                          setScannerScanId(latestBranchScan?.scan_id ?? '');
                          if (item.branchName && targetBranch) {
                            setSelectedBranchFilter({
                              repoName: `${item.repo.owner_name}/${item.repo.name}`,
                              branchName: item.branchName,
                              scanCount: targetBranch.scans.length,
                            });
                          } else {
                            setSelectedBranchFilter(null);
                          }
                          setOpenScannerMenu(null);
                          setSearchQuery('');
                          setSearchOpen(false);
                          setActiveTab('repositories');
                          window.setTimeout(() => {
                            scannerSectionRef.current?.scrollIntoView({
                              behavior: 'smooth',
                              block: 'start',
                            });
                          }, 0);
                        }}
                      >
                        <div>{item.label}</div>
                        <div style={{ fontSize: '0.75rem', opacity: 0.65 }}>
                          {item.sub}
                        </div>
                      </button>
                    ))
                  )}
                </div>
              );
            })()}
          </div>

          <button
            type="button"
            className="rs-dash-icon-btn"
            aria-label="Alerts"
            title="Alerts"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
              <path d="M12 9v4" />
              <path d="M12 17h.01" />
            </svg>
          </button>

          <button
            type="button"
            className="rs-dash-icon-btn"
            aria-label="Messages"
            title="Messages"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <rect width="20" height="16" x="2" y="4" rx="2" />
              <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
            </svg>
          </button>

          <button
            type="button"
            className="rs-dash-icon-btn"
            aria-label="Settings"
            title="Settings"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
              <circle cx="12" cy="12" r="3" />
            </svg>
          </button>

          {/* Profile Avatar + Dropdown */}
          <div className="rs-dash-profile-wrap" ref={profileRef}>
            <button
              type="button"
              className="rs-dash-avatar-btn"
              onClick={() => setProfileOpen((prev) => !prev)}
              aria-expanded={profileOpen}
              aria-haspopup="menu"
              aria-label="Open profile menu"
            >
              {showAvatar && avatarUrl ? (
                <img
                  src={avatarUrl}
                  alt=""
                  className="rs-dash-avatar-img"
                  referrerPolicy="no-referrer"
                  onError={() => setFailedAvatarUrl(avatarUrl)}
                />
              ) : (
                initials
              )}
            </button>

            {profileOpen && (
              <div className="rs-dash-profile-menu" role="menu">
                <div className="rs-dash-profile-header">
                  <div className="rs-dash-profile-avatar-lg">
                    {showAvatar && avatarUrl ? (
                      <img
                        src={avatarUrl}
                        alt=""
                        className="rs-dash-avatar-img"
                        referrerPolicy="no-referrer"
                        onError={() => setFailedAvatarUrl(avatarUrl)}
                      />
                    ) : (
                      initials
                    )}
                  </div>
                  <div className="rs-dash-profile-meta">
                    <div className="rs-dash-profile-name">{displayName}</div>
                    <div className="rs-dash-profile-email">
                      {user.email || `@${user.username}`}
                    </div>
                  </div>
                </div>

                <div className="rs-dash-profile-list">
                  <button
                    type="button"
                    role="menuitem"
                    className="rs-dash-profile-item"
                    onClick={() => setProfileOpen(false)}
                  >
                    <svg
                      width="17"
                      height="17"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <circle cx="12" cy="8" r="4" />
                      <path d="M20 21a8 8 0 0 0-16 0" />
                    </svg>
                    <span>My profile</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="rs-dash-profile-item"
                    onClick={() => {
                      setActiveTab('integrations');
                      setProfileOpen(false);
                    }}
                  >
                    <svg
                      width="17"
                      height="17"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <path d="M12 22v-5" />
                      <path d="M9 8V2" />
                      <path d="M15 8V2" />
                      <path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z" />
                    </svg>
                    <span>Integrations</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="rs-dash-profile-item"
                    onClick={() => setProfileOpen(false)}
                  >
                    <svg
                      width="17"
                      height="17"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <circle cx="12" cy="12" r="10" />
                      <path d="M12 8v8" />
                      <path d="M8 12h8" />
                    </svg>
                    <span>Add new workspace</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    className="rs-dash-profile-item logout"
                    onClick={handleLogout}
                  >
                    <span>Logout</span>
                  </button>
                  {logoutError && (
                    <p style={{ margin: '6px 12px', fontSize: '0.8rem', color: '#dc2626' }}>
                      {logoutError}
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Page Title Row (between topbar and sidebar) */}
      <div className="rs-dash-title-row">
        <div className="rs-dash-title-group">
          <h1 className="rs-dash-page-title">Your Dashboard</h1>
          <nav className="rs-dash-breadcrumb" aria-label="Breadcrumb">
            <button
              type="button"
              className="rs-dash-breadcrumb-link"
              onClick={() => navigate('/')}
            >
              Home
            </button>
            <span className="rs-dash-breadcrumb-sep" aria-hidden="true">
              &gt;
            </span>
            <span className="rs-dash-breadcrumb-current">
              {activeTab === 'integrations'
                ? 'Integrations'
                : activeTab === 'repositories'
                  ? 'Repositories'
                  : activeTab === 'documentation'
                    ? 'Documentation'
                    : 'Overview'}
            </span>
          </nav>
        </div>

        {activeTab === 'dashboard' && (
          <div
            className="rs-dash-stats"
            aria-label="Repository summary"
            aria-busy={reposLoading}
            title={reposError || undefined}
          >
            <div className="rs-dash-stat">
              <span className="rs-dash-stat-label">Active Repos</span>
              <span className={`rs-dash-stat-value${reposLoading ? ' loading' : ''}`}>
                {statsReady ? activeRepoCount.toLocaleString() : '—'}
              </span>
            </div>

            <div className="rs-dash-stat">
              <span className="rs-dash-stat-label">Branches Across Repos</span>
              <span className={`rs-dash-stat-value${reposLoading ? ' loading' : ''}`}>
                {statsReady ? branchCount.toLocaleString() : '—'}
              </span>
            </div>

            <div className="rs-dash-stat">
              <span className="rs-dash-stat-label">Scans</span>
              <span className={`rs-dash-stat-value${reposLoading ? ' loading' : ''}`}>
                {statsReady ? scanCount.toLocaleString() : '—'}
              </span>
            </div>

            <div className="rs-dash-header-actions">
              <button
                type="button"
                className="rs-dash-pill-btn"
                onClick={() =>
                  window.open(
                    `https://github.com/${user.username}?tab=repositories`,
                    '_blank',
                    'noopener,noreferrer',
                  )
                }
              >
                <svg
                  width="15"
                  height="15"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M12 5v14" />
                  <path d="M5 12h14" />
                </svg>
                <span>Add Repo</span>
              </button>

              <button
                type="button"
                className="rs-dash-pill-btn rs-dash-pill-refresh"
                disabled={reposLoading}
                onClick={async () => {
                  setReposLoading(true);
                  setReposError('');
                  try {
                    const data = await fetchUserRepos(10);
                    setRepositories(data);
                  } catch (err) {
                    setReposError(
                      err instanceof Error ? err.message : 'Unable to load repositories',
                    );
                  } finally {
                    setReposLoading(false);
                  }
                }}
              >
                <svg
                  width="15"
                  height="15"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8" />
                  <path d="M21 3v5h-5" />
                </svg>
                <span>{reposLoading ? 'Refreshing...' : 'Refresh Scans'}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Body below header: collapsible hover sidebar + main canvas */}
      <div className="rs-dash-body">
        <aside
          className="rs-dash-sidebar"
          aria-label="Dashboard sidebar"
          onMouseLeave={() => setWorkspaceOpen(false)}
        >
          {/* Workspace Dropdown */}
          <div className="rs-dash-space-wrap" ref={workspaceRef}>
            <button
              type="button"
              className="rs-dash-space-trigger"
              onClick={() => setWorkspaceOpen((prev) => !prev)}
              aria-expanded={workspaceOpen}
              aria-haspopup="menu"
              aria-label={`Workspace: ${selectedSpace}`}
              title={selectedSpace}
            >
              <svg
                className="rs-dash-nav-icon"
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M3 21h18" />
                <path d="M5 21V7l7-4 7 4v14" />
                <path d="M9 10h1" />
                <path d="M14 10h1" />
                <path d="M9 14h1" />
                <path d="M14 14h1" />
              </svg>
              <span className="rs-dash-label rs-dash-space-label">
                <span>{selectedSpace}</span>
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="m6 9 6 6 6-6" />
                </svg>
              </span>
            </button>

            {workspaceOpen && (
              <div className="rs-dash-space-menu" role="menu">
                <button
                  type="button"
                  role="menuitem"
                  className={`rs-dash-space-item ${selectedSpace === 'My space' ? 'active' : ''
                    }`}
                  onClick={() => {
                    setSelectedSpace('My space');
                    setExpandedRepoId(null);
                    setWorkspaceOpen(false);
                  }}
                >
                  <span>My space</span>
                </button>
                {organizations.map((org) => (
                  <button
                    key={org.organisation_id}
                    type="button"
                    role="menuitem"
                    className={`rs-dash-space-item ${selectedSpace === org.name ? 'active' : ''
                      }`}
                    onClick={() => {
                      setSelectedSpace(org.name);
                      setExpandedRepoId(null);
                      setWorkspaceOpen(false);
                    }}
                  >
                    <span>{org.name}</span>
                  </button>
                ))}
                <button
                  type="button"
                  role="menuitem"
                  className="rs-dash-space-item"
                  onClick={() => {
                    setWorkspaceOpen(false);
                  }}
                >
                  <svg
                    width="15"
                    height="15"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <circle cx="12" cy="12" r="10" />
                    <path d="M12 8v8" />
                    <path d="M8 12h8" />
                  </svg>
                  <span>Create team</span>
                </button>
              </div>
            )}
          </div>

          {/* Sidebar Navigation */}
          <nav className="rs-dash-nav" aria-label="Sidebar navigation">
            <button
              type="button"
              className={`rs-dash-nav-item ${activeTab === 'dashboard' ? 'active' : ''}`}
              onClick={() => setActiveTab('dashboard')}
              title="Overview"
            >
              <svg
                className="rs-dash-nav-icon"
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <rect x="3" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="14" width="7" height="7" rx="1" />
                <rect x="3" y="14" width="7" height="7" rx="1" />
              </svg>
              <span className="rs-dash-label">Overview</span>
            </button>

            <button
              type="button"
              className={`rs-dash-nav-item ${activeTab === 'repositories' ? 'active' : ''}`}
              onClick={() => setActiveTab('repositories')}
              title="Repositories"
            >
              <svg
                className="rs-dash-nav-icon"
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20" />
                <path d="M8 7h6" />
                <path d="M8 11h8" />
              </svg>
              <span className="rs-dash-label">Repositories</span>
            </button>

            <button
              type="button"
              className={`rs-dash-nav-item ${activeTab === 'documentation' ? 'active' : ''}`}
              onClick={() => setActiveTab('documentation')}
              title="Documentation"
            >
              <svg
                className="rs-dash-nav-icon"
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20" />
              </svg>
              <span className="rs-dash-label">Documentation</span>
            </button>
          </nav>
        </aside>

        {/* Dashboard Canvas */}
        <main className="rs-dash-canvas" aria-label="Dashboard workspace">
          {activeTab === 'dashboard' && (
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
                  <p className="rs-activity-empty">
                    No repositories found.
                  </p>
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
                                      onClick={() => {
                                        setSelectedBranchFilter({
                                          repoName: `${repo.owner_name}/${repo.name}`,
                                          branchName: branch.branch_name,
                                          scanCount: branch.scans.length,
                                        });
                                        setScannerRepoId(repo.repository_id);
                                        setScannerBranchName(branch.branch_name);
                                        setScannerScanId(branchScan?.scan_id ?? '');
                                        setOpenScannerMenu(null);
                                        setActiveTab('repositories');
                                        window.setTimeout(() => {
                                          scannerSectionRef.current?.scrollIntoView({
                                            behavior: 'smooth',
                                            block: 'start',
                                          });
                                        }, 0);
                                      }}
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

              {/* Scan Trend & Finding Severity cards (real API data from scopedRepos) */}
              {(() => {
                const scopedScans = scopedRepos.flatMap((r) =>
                  r.branches.flatMap((b) =>
                    b.scans.map((scan) => ({
                      ...scan,
                      repoLabel: `${r.owner_name}/${r.name}`,
                    })),
                  ),
                );
                const completedScans = scopedScans.filter(
                  (s) => s.status === 'completed',
                );
                const failedCount = scopedScans.filter(
                  (s) => s.status === 'failed' || s.status === 'timed_out',
                ).length;

                const totalOccurrences = completedScans.reduce(
                  (sum, s) => sum + (s.occurrence_count || 0),
                  0,
                );
                const totalIssues = completedScans.reduce(
                  (sum, s) => sum + (s.issue_count || 0),
                  0,
                );
                const totalHigh = completedScans.reduce(
                  (sum, s) => sum + (s.high_count || 0),
                  0,
                );
                const totalMed = completedScans.reduce(
                  (sum, s) => sum + (s.medium_count || 0),
                  0,
                );
                const totalLow = completedScans.reduce(
                  (sum, s) => sum + (s.low_count || 0),
                  0,
                );

                const sorted = [...completedScans]
                  .sort(
                    (a, b) =>
                      new Date(a.started_at).getTime() -
                      new Date(b.started_at).getTime(),
                  )
                  .slice(-8);

                const chartRaw = sorted.map((s) => s.occurrence_count || 0);
                const chartHigh = sorted.map((s) => s.high_count || 0);
                const maxVal = Math.max(...chartRaw, 1);

                const w = 360;
                const h = 176;
                const padLeft = 32;
                const padRight = 16;
                const padTop = 14;
                const padBottom = 26;
                const innerW = w - padLeft - padRight;
                const innerH = h - padTop - padBottom;
                const step = innerW / Math.max(sorted.length - 1, 1);

                const toPoints = (vals: number[]) =>
                  vals.map((v, i) => ({
                    x: padLeft + i * step,
                    y: padTop + innerH - (v / maxVal) * innerH,
                  }));

                const buildLine = (pts: { x: number; y: number }[]) =>
                  pts
                    .map((p, i) =>
                      i === 0 ? `M ${p.x} ${p.y}` : `L ${p.x} ${p.y}`,
                    )
                    .join(' ');

                const buildArea = (pts: { x: number; y: number }[]) =>
                  `${buildLine(pts)} L ${pts[pts.length - 1].x} ${padTop + innerH} L ${pts[0].x} ${padTop + innerH} Z`;

                const rawPts = toPoints(chartRaw);
                const highPts = toPoints(chartHigh);
                const yTickValues = Array.from(
                  new Set([0, Math.round(maxVal / 2), maxVal]),
                );
                const yTicks = yTickValues.map((value) => ({
                  y: padTop + innerH - (value / maxVal) * innerH,
                  label: value,
                }));

                const formatShortDate = (iso: string) => {
                  const d = new Date(iso);
                  if (Number.isNaN(d.getTime())) return '';
                  return d.toLocaleDateString(undefined, {
                    month: 'short',
                    day: 'numeric',
                  });
                };

                const sevSlices = [
                  { label: 'High', value: totalHigh, color: '#d98236' },
                  { label: 'Medium', value: totalMed, color: '#d9c14a' },
                  { label: 'Low', value: totalLow, color: '#7bc062' },
                ];
                const totalFindings = totalHigh + totalMed + totalLow;
                const r = 68;
                const cx = 100;
                const cy = 100;
                const circ = 2 * Math.PI * r;
                let offset = 0;

                return (
                  <div className="rs-ov-right-col">
                    <section
                      className="rs-trend-card"
                      aria-label="Scan and Severity Trend"
                    >
                      <div className="rs-pulse-head">
                        <div>
                          <h2 className="rs-pulse-title">Scan Trend</h2>
                          <p className="rs-pulse-sub">
                            {reposLoading
                              ? 'Loading scans...'
                              : `${totalOccurrences} occurrences · ${totalIssues} unique · ${totalHigh} high${failedCount > 0 ? ` · ${failedCount} failed` : ''}`}
                          </p>
                        </div>
                      </div>

                      {reposLoading ? (
                        <p className="rs-activity-empty" style={{ color: 'rgba(238,240,255,0.8)' }}>
                          Loading scan trend...
                        </p>
                      ) : reposError ? (
                        <p className="rs-activity-empty" style={{ color: '#fecaca' }}>
                          {reposError}
                        </p>
                      ) : sorted.length < 2 ? (
                        <p className="rs-activity-empty" style={{ color: 'rgba(238,240,255,0.82)' }}>
                          Need at least 2 completed scans to show trends.
                        </p>
                      ) : (
                        <>
                          <svg
                            className="rs-trend-svg"
                            viewBox={`0 0 ${w} ${h}`}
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
                                  x1={padLeft}
                                  x2={w - padRight}
                                  y1={tick.y}
                                  y2={tick.y}
                                  stroke="rgba(255,255,255,0.14)"
                                  strokeDasharray={tick.label === 0 ? undefined : '3 4'}
                                />
                                <text
                                  x={padLeft - 6}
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
                                  y={h - 6}
                                  textAnchor="middle"
                                  fill="rgba(238,240,255,0.75)"
                                  fontSize="9"
                                >
                                  {formatShortDate(sorted[i].started_at)}
                                </text>
                              );
                            })}

                            <path d={buildArea(rawPts)} fill="url(#rsAreaRaw)" />
                            <path
                              d={buildLine(rawPts)}
                              fill="none"
                              stroke="#c7d2fe"
                              strokeWidth="2.2"
                            />

                            <path d={buildArea(highPts)} fill="url(#rsAreaHigh)" />
                            <path
                              d={buildLine(highPts)}
                              fill="none"
                              stroke="#fde68a"
                              strokeWidth="2.2"
                            />

                            {rawPts.map((pt, i) => {
                              const scan = sorted[i];
                              return (
                                <circle
                                  key={scan.scan_id}
                                  cx={pt.x}
                                  cy={pt.y}
                                  r="3"
                                  fill="#e0e7ff"
                                >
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

                    {/* Finding Severity Donut Chart (High / Medium / Low only) */}
                    <section
                      className="rs-trend-card rs-severity-card"
                      aria-label="Finding Severity"
                    >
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
                        <p className="rs-activity-empty" style={{ color: 'rgba(238,240,255,0.8)' }}>
                          Loading severities...
                        </p>
                      ) : reposError ? (
                        <p className="rs-activity-empty" style={{ color: '#fecaca' }}>
                          {reposError}
                        </p>
                      ) : totalFindings === 0 ? (
                        <p className="rs-activity-empty" style={{ color: 'rgba(238,240,255,0.82)' }}>
                          No findings recorded yet.
                        </p>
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
                                <i
                                  className="rs-sev-swatch"
                                  style={{ backgroundColor: slice.color }}
                                />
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
                              <text
                                x={cx}
                                y={cy - 4}
                                textAnchor="middle"
                                className="rs-sev-center-val"
                              >
                                {hoveredSeverity ? hoveredSeverity.value : totalFindings}
                              </text>
                              <text
                                x={cx}
                                y={cy + 14}
                                textAnchor="middle"
                                className="rs-sev-center-lbl"
                              >
                                {hoveredSeverity ? hoveredSeverity.label : 'Findings'}
                              </text>
                            </svg>
                          </div>
                        </>
                      )}
                    </section>
                  </div>
                );
              })()}
            </div>
          )}

          {activeTab === 'repositories' && (() => {
            const activeRepo = repositories.find((r) => r.repository_id === scannerRepoId) ?? null;
            const availableBranches = activeRepo ? activeRepo.branches : [];
            const activeBranch =
              availableBranches.find((b) => b.branch_name === scannerBranchName) ?? null;
            const availableScans = activeBranch ? activeBranch.scans : [];
            const activeScan =
              availableScans.find((s) => s.scan_id === scannerScanId) ?? null;

            const handleSelectRepoRow = (repo: RepoWithBranches) => {
              const latestScan = getLatestRepoScan(repo);
              const latestBranch = latestScan
                ? repo.branches.find((b) => b.branch_name === latestScan.branch_name)
                : undefined;

              setScannerRepoId(repo.repository_id);
              setScannerBranchName(latestScan?.branch_name ?? '');
              setScannerScanId(latestScan?.scan_id ?? '');
              setSelectedBranchFilter(
                latestScan && latestBranch
                  ? {
                      repoName: `${repo.owner_name}/${repo.name}`,
                      branchName: latestScan.branch_name,
                      scanCount: latestBranch.scans.length,
                    }
                  : null,
              );
              setOpenScannerMenu(null);
              scannerSectionRef.current?.scrollIntoView({
                behavior: 'smooth',
                block: 'start',
              });
            };

            const ownerCount = new Set(scannedRepos.map((repo) => repo.owner_name)).size;
            const totalIssues = scannedRepos.reduce(
              (sum, repo) => sum + (getLatestRepoScan(repo)?.issue_count ?? 0),
              0,
            );
            const reposWithIssues = scannedRepos.filter(
              (repo) => (getLatestRepoScan(repo)?.issue_count ?? 0) > 0,
            ).length;
            const repoPercent =
              scopedRepos.length > 0
                ? (scannedRepos.length / scopedRepos.length) * 100
                : 0;
            const ownerPercent =
              scannedRepos.length > 0
                ? (ownerCount / scannedRepos.length) * 100
                : 0;
            const issuePercent =
              scannedRepos.length > 0
                ? (reposWithIssues / scannedRepos.length) * 100
                : 0;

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

                <div className="rs-scans-table-card">
                  {reposLoading ? (
                    <p className="rs-activity-empty">Loading repositories...</p>
                  ) : reposError ? (
                    <p className="rs-activity-empty error">{reposError}</p>
                  ) : scannedRepos.length === 0 ? (
                    <p className="rs-activity-empty">No scanned repositories yet.</p>
                  ) : (
                    <div className="rs-scans-table-scroll">
                      <table className="rs-scans-table">
                        <thead>
                          <tr>
                            <th>Repository</th>
                            <th>Owner</th>
                            <th>Latest Branch</th>
                            <th>Pushed By</th>
                            <th>Issues</th>
                            <th>Last Scan</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {scannedRepos.map((repo) => {
                            const latestScan = getLatestRepoScan(repo);
                            const isSelected = scannerRepoId === repo.repository_id;
                            return (
                              <tr
                                key={repo.repository_id}
                                className={isSelected ? 'selected' : undefined}
                                onClick={() => handleSelectRepoRow(repo)}
                              >
                                <td>{repo.name}</td>
                                <td>{repo.owner_name}</td>
                                <td>{latestScan?.branch_name ?? '—'}</td>
                                <td>{latestScan?.pushed_by || '—'}</td>
                                <td>{latestScan ? latestScan.issue_count : '—'}</td>
                                <td>
                                  {latestScan ? formatScanDate(latestScan.started_at) : '—'}
                                </td>
                                <td>
                                  {latestScan ? (
                                    <span
                                      className={`rs-activity-status ${getStatusBadgeClass(latestScan.status)}`}
                                    >
                                      {formatStatusLabel(latestScan.status)}
                                    </span>
                                  ) : (
                                    '—'
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Scanner section right below Repositories table */}
                <div
                  ref={scannerSectionRef}
                  style={{ marginTop: 28, scrollMarginTop: 20 }}
                >
                  <div className="rs-scanners-header">
                    <h2 className="rs-scanners-title">Scanner</h2>
                    {(scannerRepoId || scannerBranchName || scannerScanId || selectedBranchFilter) && (
                      <button
                        type="button"
                        className="rs-scanners-clear-btn"
                        onClick={() => {
                          setScannerRepoId('');
                          setScannerBranchName('');
                          setScannerScanId('');
                          setSelectedBranchFilter(null);
                          setOpenScannerMenu(null);
                        }}
                      >
                        Clear filters
                      </button>
                    )}
                  </div>

                  {/* 3 thin selector dropdowns */}
                  <div className="rs-scanner-selectors">
                    {/* 1. Select Repo */}
                    <div className="rs-scanner-select-wrap">
                      <button
                        type="button"
                        className={`rs-scanner-select-btn${openScannerMenu === 'repo' ? ' open' : ''}`}
                        onClick={() =>
                          setOpenScannerMenu((prev) => (prev === 'repo' ? null : 'repo'))
                        }
                        aria-expanded={openScannerMenu === 'repo'}
                      >
                        <span className="rs-scanner-select-text">
                          {activeRepo
                            ? `${activeRepo.owner_name}/${activeRepo.name}`
                            : 'Select Repo'}
                        </span>
                        <svg
                          className={`rs-activity-chevron${openScannerMenu === 'repo' ? ' open' : ''}`}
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
                                className={`rs-scanner-dropdown-item${scannerRepoId === repo.repository_id ? ' active' : ''
                                  }`}
                                onClick={() => {
                                  setScannerRepoId(repo.repository_id);
                                  setScannerBranchName('');
                                  setScannerScanId('');
                                  setSelectedBranchFilter(null);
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

                    {/* 2. Select Branch */}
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
                        <svg
                          className={`rs-activity-chevron${openScannerMenu === 'branch' ? ' open' : ''}`}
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
                                className={`rs-scanner-dropdown-item${scannerBranchName === branch.branch_name ? ' active' : ''
                                  }`}
                                onClick={() => {
                                  setScannerBranchName(branch.branch_name);
                                  setScannerScanId('');
                                  setSelectedBranchFilter({
                                    repoName: `${activeRepo!.owner_name}/${activeRepo!.name}`,
                                    branchName: branch.branch_name,
                                    scanCount: branch.scans.length,
                                  });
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

                    {/* 3. Select Scan */}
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
                          {scannerScanId === ALL_SCANS_VALUE && availableScans.length > 0
                            ? `All Scans (${availableScans.length})`
                            : activeScan
                              ? `Scan ${activeScan.scan_id.slice(0, 8)}`
                              : 'Select Scan'}
                        </span>
                        <svg
                          className={`rs-activity-chevron${openScannerMenu === 'scan' ? ' open' : ''}`}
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
                                className={`rs-scanner-dropdown-item${scannerScanId === ALL_SCANS_VALUE ? ' active' : ''
                                  }`}
                                onClick={() => {
                                  setScannerScanId(ALL_SCANS_VALUE);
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
                                  className={`rs-scanner-dropdown-item${scannerScanId === scan.scan_id ? ' active' : ''
                                    }`}
                                  onClick={() => {
                                    setScannerScanId(scan.scan_id);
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

                  {/* Scan details from backend — single scan or all scans for the branch */}
                  {(() => {
                    const isAllScans = scannerScanId === ALL_SCANS_VALUE;
                    const selectedScans = isAllScans
                      ? availableScans
                      : activeScan
                        ? [activeScan]
                        : [];

                    if (!activeRepo || !activeBranch || selectedScans.length === 0) {
                      return (
                        <div className="rs-scans-table-card">
                          <p className="rs-activity-empty">
                            Select a repository, branch, and scan above to view scan results.
                          </p>
                        </div>
                      );
                    }

                    return (
                      <div className="rs-scans-table-card">
                        <div className="rs-scans-table-head">
                          <h3 className="rs-scans-table-title">
                            {isAllScans ? 'Scan Results' : 'Scan Result'} — {activeRepo.owner_name}/{activeRepo.name} / {activeBranch.branch_name}
                          </h3>
                          {isAllScans ? (
                            <span className="rs-activity-count">
                              {selectedScans.length}{' '}
                              {selectedScans.length === 1 ? 'scan' : 'scans'}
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
                          )}
                        </div>

                        <div className="rs-scans-table-scroll">
                          <table className="rs-scans-table">
                            <thead>
                              <tr>
                                <th>Scan ID</th>
                                <th>Commit</th>
                                <th>Message</th>
                                <th>Pushed By</th>
                                <th>Issues</th>
                                <th>Occurrences</th>
                                <th>High</th>
                                <th>Medium</th>
                                <th>Low</th>
                                {isAllScans && <th>Status</th>}
                              </tr>
                            </thead>
                            <tbody>
                              {selectedScans.map((scan) => (
                                <tr
                                  key={scan.scan_id}
                                  onClick={() => navigate(`/dashboard/scans/${scan.scan_id}`)}
                                  title="Click to view all issues for this scan"
                                >
                                  <td className="rs-scan-mono">{scan.scan_id.slice(0, 8)}</td>
                                  <td className="rs-scan-mono">
                                    {scan.commit_hash ? scan.commit_hash.slice(0, 7) : '—'}
                                  </td>
                                  <td>{scan.commit_message || '—'}</td>
                                  <td>{scan.pushed_by || '—'}</td>
                                  <td>{scan.issue_count}</td>
                                  <td>{scan.occurrence_count}</td>
                                  <td>{scan.high_count}</td>
                                  <td>{scan.medium_count}</td>
                                  <td>{scan.low_count}</td>
                                  {isAllScans && (
                                    <td>
                                      <span
                                        className={`rs-activity-status ${getStatusBadgeClass(scan.status)}`}
                                      >
                                        {formatStatusLabel(scan.status)}
                                      </span>
                                    </td>
                                  )}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    );
                  })()}
                </div>
              </section>
            );
          })()}

          {activeTab === 'documentation' && <DocumentationContent />}

          {activeTab === 'integrations' && (
            <section
              className="rs-integrations-page"
              aria-label="Integrations"
            >
              <h3 className="rs-integrations-title">
                Generate code for CLI tool
              </h3>

              <div className="rs-cli-code-box">
                <span className="rs-cli-code-value">{cliCode}</span>
                <button
                  type="button"
                  className="rs-ask-code-btn"
                  onClick={() => setCliCode(generateCliCode())}
                >
                  Ask for code
                </button>
              </div>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
