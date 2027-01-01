import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  fetchCurrentUser,
  getCachedUser,
  logoutUser,
  type AuthUser,
  type UserOrganization,
} from '../../api/auth';
import { fetchUserRepos, type RepoWithBranches } from '../../api/repos';
import { BrandLogo } from '../../components/BrandLogo';
import { DashboardDocsPage } from './DashboardDocsPage';
import { OverviewPage } from './OverviewPage';
import { RepositoriesPage } from './RepositoriesPage';
import { getLatestRepoScan, getLatestScan } from './scanUtils';

type DashboardTab = 'dashboard' | 'repositories' | 'documentation' | 'integrations';

const TAB_LABELS: Record<DashboardTab, string> = {
  dashboard: 'Overview',
  repositories: 'Repositories',
  documentation: 'Documentation',
  integrations: 'Integrations',
};

const CENTERED_LAYOUT_STYLE = {
  justifyContent: 'center',
  alignItems: 'center',
  textAlign: 'center' as const,
  color: '#eef0ff',
};

const NAV_ITEMS: { id: Exclude<DashboardTab, 'integrations'>; label: string; icon: ReactNode }[] = [
  {
    id: 'dashboard',
    label: 'Overview',
    icon: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="14" width="7" height="7" rx="1" />
        <rect x="3" y="14" width="7" height="7" rx="1" />
      </>
    ),
  },
  {
    id: 'repositories',
    label: 'Repositories',
    icon: (
      <>
        <path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20" />
        <path d="M8 7h6" />
        <path d="M8 11h8" />
      </>
    ),
  },
  {
    id: 'documentation',
    label: 'Documentation',
    icon: <path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20" />,
  },
];

interface DashboardLocationState {
  tab?: DashboardTab;
  repoId?: string;
  branchName?: string;
  scanId?: string;
}

function getInitials(user: AuthUser): string {
  const display = (user.name || user.username).trim();
  const parts = display.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return display.slice(0, 2).toUpperCase();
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
  const [activeTab, setActiveTab] = useState<DashboardTab>(locationState?.tab ?? 'dashboard');
  const [cliCode, setCliCode] = useState<string>('');
  const [scannerRepoId, setScannerRepoId] = useState<string>(locationState?.repoId ?? '');
  const [scannerBranchName, setScannerBranchName] = useState<string>(
    locationState?.branchName ?? '',
  );
  const [scannerScanId, setScannerScanId] = useState<string>(locationState?.scanId ?? '');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchOpen, setSearchOpen] = useState(false);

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

  const applyReposFetch = async (isCancelled?: () => boolean) => {
    try {
      const data = await fetchUserRepos(10);
      if (isCancelled?.()) return;
      setRepositories(data);
      setReposError('');
    } catch (err) {
      if (isCancelled?.()) return;
      setReposError(err instanceof Error ? err.message : 'Unable to load repositories');
    } finally {
      if (!isCancelled?.()) {
        setReposLoading(false);
      }
    }
  };

  const handleRefreshRepos = () => {
    setReposLoading(true);
    setReposError('');
    applyReposFetch();
  };

  useEffect(() => {
    if (!user) return;
    let cancelled = false;

    async function loadInitialRepos() {
      await applyReposFetch(() => cancelled);
    }

    loadInitialRepos();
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

  const openRepoBranchInRepositories = (
    repo: RepoWithBranches,
    branchName: string,
    scanId: string,
  ) => {
    setScannerRepoId(repo.repository_id);
    setScannerBranchName(branchName);
    setScannerScanId(scanId);
    setActiveTab('repositories');
    window.setTimeout(() => {
      scannerSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 0);
  };

  const clearScannerFilters = () => {
    setScannerRepoId('');
    setScannerBranchName('');
    setScannerScanId('');
  };

  const selectSpace = (spaceName: string) => {
    setSelectedSpace(spaceName);
    clearScannerFilters();
    setWorkspaceOpen(false);
  };

  if (authLoading) {
    return (
      <div className="rs-dash-layout" style={CENTERED_LAYOUT_STYLE}>
        <p>Loading your dashboard...</p>
      </div>
    );
  }

  if (authError || !user) {
    return (
      <div className="rs-dash-layout" style={CENTERED_LAYOUT_STYLE}>
        <div>
          <p>{authError || 'Could not load your account.'}</p>
          <button type="button" className="rs-btn-primary" onClick={() => navigate('/signin')}>
            Back to Sign in
          </button>
        </div>
      </div>
    );
  }

  const displayName = user.name || user.username;
  const initials = getInitials(user);
  const avatarUrl = user.avatar_url?.trim() || null;
  const avatarContent =
    avatarUrl && failedAvatarUrl !== avatarUrl ? (
      <img
        src={avatarUrl}
        alt=""
        className="rs-dash-avatar-img"
        referrerPolicy="no-referrer"
        onError={() => setFailedAvatarUrl(avatarUrl)}
      />
    ) : (
      initials
    );

  const selectedOrg = organizations.find((org) => org.name === selectedSpace);
  const scopedRepos = selectedOrg
    ? repositories.filter((repo) => repo.organisation_id === selectedOrg.organisation_id)
    : repositories;

  const activeRepoCount = scopedRepos.length;
  const branchCount = scopedRepos.reduce((sum, repo) => sum + repo.branches.length, 0);
  const scanCount = scopedRepos.reduce(
    (sum, repo) =>
      sum + repo.branches.reduce((branchSum, branch) => branchSum + branch.scans.length, 0),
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

  const searchQueryTrimmed = searchQuery.trim().toLowerCase();
  const searchMatches =
    searchOpen && searchQueryTrimmed.length > 0
      ? repositories
          .flatMap((repo) => {
            const fullName = `${repo.owner_name}/${repo.name}`;
            const repoMatches = fullName.toLowerCase().includes(searchQueryTrimmed);
            const branchHits = repo.branches
              .filter(
                (b) => repoMatches || b.branch_name.toLowerCase().includes(searchQueryTrimmed),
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
          })
          .slice(0, 8)
      : [];

  return (
    <div className="rs-dash-layout">
      {/* Unified Fixed Top Bar */}
      <header className="rs-dash-topbar">
        <div className="rs-dash-topbar-left">
          <button
            type="button"
            className="rs-dash-logo-btn"
            onClick={() => navigate('/')}
            aria-label="ReleaseShield home"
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
            {searchOpen && searchQueryTrimmed.length > 0 && (
              <div className="rs-dash-search-results" role="listbox">
                {searchMatches.length === 0 ? (
                  <div className="rs-scanner-dropdown-empty">
                    No matches for &ldquo;{searchQuery.trim()}&rdquo;
                  </div>
                ) : (
                  searchMatches.map((item) => (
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
                        setSearchQuery('');
                        setSearchOpen(false);
                        openRepoBranchInRepositories(
                          item.repo,
                          item.branchName,
                          latestBranchScan?.scan_id ?? '',
                        );
                      }}
                    >
                      <div>{item.label}</div>
                      <div style={{ fontSize: '0.75rem', opacity: 0.65 }}>{item.sub}</div>
                    </button>
                  ))
                )}
              </div>
            )}
          </div>

          <button type="button" className="rs-dash-icon-btn" aria-label="Alerts" title="Alerts">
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

          <div className="rs-dash-profile-wrap" ref={profileRef}>
            <button
              type="button"
              className="rs-dash-avatar-btn"
              onClick={() => setProfileOpen((prev) => !prev)}
              aria-expanded={profileOpen}
              aria-haspopup="menu"
              aria-label="Open profile menu"
            >
              {avatarContent}
            </button>

            {profileOpen && (
              <div className="rs-dash-profile-menu" role="menu">
                <div className="rs-dash-profile-header">
                  <div className="rs-dash-profile-avatar-lg">{avatarContent}</div>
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

      {/* Page Title Row */}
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
            <span className="rs-dash-breadcrumb-current">{TAB_LABELS[activeTab]}</span>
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
                onClick={handleRefreshRepos}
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

      {/* Body: fixed hover sidebar + active tab page */}
      <div className="rs-dash-body">
        <aside
          className="rs-dash-sidebar"
          aria-label="Dashboard sidebar"
          onMouseLeave={() => setWorkspaceOpen(false)}
        >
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
                  className={`rs-dash-space-item ${selectedSpace === 'My space' ? 'active' : ''}`}
                  onClick={() => selectSpace('My space')}
                >
                  <span>My space</span>
                </button>
                {organizations.map((org) => (
                  <button
                    key={org.organisation_id}
                    type="button"
                    role="menuitem"
                    className={`rs-dash-space-item ${selectedSpace === org.name ? 'active' : ''}`}
                    onClick={() => selectSpace(org.name)}
                  >
                    <span>{org.name}</span>
                  </button>
                ))}
                <button
                  type="button"
                  role="menuitem"
                  className="rs-dash-space-item"
                  onClick={() => setWorkspaceOpen(false)}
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

          <nav className="rs-dash-nav" aria-label="Sidebar navigation">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`rs-dash-nav-item ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
                title={item.label}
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
                  {item.icon}
                </svg>
                <span className="rs-dash-label">{item.label}</span>
              </button>
            ))}
          </nav>
        </aside>

        <main className="rs-dash-canvas" aria-label="Dashboard workspace">
          {activeTab === 'dashboard' && (
            <OverviewPage
              recentRepos={recentRepos}
              scopedRepos={scopedRepos}
              reposLoading={reposLoading}
              reposError={reposError}
              statsReady={statsReady}
              activeRepoCount={activeRepoCount}
              onSelectBranch={openRepoBranchInRepositories}
            />
          )}

          {activeTab === 'repositories' && (
            <RepositoriesPage
              repositories={repositories}
              scopedRepos={scopedRepos}
              scannedRepos={scannedRepos}
              reposLoading={reposLoading}
              reposError={reposError}
              scannerRepoId={scannerRepoId}
              scannerBranchName={scannerBranchName}
              scannerScanId={scannerScanId}
              onScannerRepoChange={setScannerRepoId}
              onScannerBranchChange={setScannerBranchName}
              onScannerScanChange={setScannerScanId}
              onClearFilters={clearScannerFilters}
              scannerSectionRef={scannerSectionRef}
            />
          )}

          {activeTab === 'documentation' && <DashboardDocsPage />}

          {activeTab === 'integrations' && (
            <section className="rs-integrations-page" aria-label="Integrations">
              <h3 className="rs-integrations-title">Generate code for CLI tool</h3>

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
