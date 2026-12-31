import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  fetchCurrentUser,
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

type DashboardTab = 'dashboard' | 'scanner' | 'integrations';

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
  const [user, setUser] = useState<AuthUser | null>(null);
  const [organizations, setOrganizations] = useState<UserOrganization[]>([]);
  const [repositories, setRepositories] = useState<RepoWithBranches[]>([]);
  const [reposLoading, setReposLoading] = useState(true);
  const [reposError, setReposError] = useState('');
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState('');
  const [logoutError, setLogoutError] = useState('');
  const [failedAvatarUrl, setFailedAvatarUrl] = useState<string | null>(null);

  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [selectedSpace, setSelectedSpace] = useState('My space');
  const [profileOpen, setProfileOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<DashboardTab>('dashboard');
  const [cliCode, setCliCode] = useState<string>('');
  const [expandedRepoId, setExpandedRepoId] = useState<string | null>(null);
  const [selectedBranchFilter, setSelectedBranchFilter] = useState<{
    repoName: string;
    branchName: string;
    scanCount: number;
  } | null>(null);
  const [scannerRepoId, setScannerRepoId] = useState<string>('');
  const [scannerBranchName, setScannerBranchName] = useState<string>('');
  const [scannerScanId, setScannerScanId] = useState<string>('');
  const [openScannerMenu, setOpenScannerMenu] = useState<'repo' | 'branch' | 'scan' | null>(null);

  const workspaceRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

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
          <button
            type="button"
            className="rs-dash-icon-btn"
            aria-label="Search"
            title="Search"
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
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.3-4.3" />
            </svg>
          </button>

          <button
            type="button"
            className="rs-dash-docs-btn"
            onClick={() => navigate('/')}
          >
            Docs
          </button>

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
                : activeTab === 'scanner'
                  ? 'Scanner'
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
              className={`rs-dash-nav-item ${activeTab === 'scanner' ? 'active' : ''}`}
              onClick={() => {
                setSelectedBranchFilter(null);
                setActiveTab('scanner');
              }}
              title="Scanner"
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
                <path d="M3 7V5a2 2 0 0 1 2-2h2" />
                <path d="M17 3h2a2 2 0 0 1 2 2v2" />
                <path d="M21 17v2a2 2 0 0 1-2 2h-2" />
                <path d="M7 21H5a2 2 0 0 1-2-2v-2" />
                <line x1="7" x2="17" y1="12" y2="12" />
              </svg>
              <span className="rs-dash-label">Scanner</span>
            </button>

            <button
              type="button"
              className="rs-dash-nav-item"
              onClick={() => navigate('/docs')}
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
            <div className="rs-dash-overview">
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
                                        setScannerScanId('');
                                        setOpenScannerMenu(null);
                                        setActiveTab('scanner');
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
            </div>
          )}

          {activeTab === 'scanner' && (() => {
            const activeRepo = repositories.find((r) => r.repository_id === scannerRepoId) ?? null;
            const availableBranches = activeRepo ? activeRepo.branches : [];
            const activeBranch =
              availableBranches.find((b) => b.branch_name === scannerBranchName) ?? null;
            const availableScans = activeBranch ? activeBranch.scans : [];
            const activeScan =
              availableScans.find((s) => s.scan_id === scannerScanId) ?? null;

            const allDisplayedScans = scannerScanId && activeScan
              ? [{ repo: activeRepo!, branchName: scannerBranchName, scan: activeScan }]
              : activeBranch && activeRepo
                ? activeBranch.scans.map((scan) => ({
                  repo: activeRepo,
                  branchName: activeBranch.branch_name,
                  scan,
                }))
                : activeRepo
                  ? activeRepo.branches.flatMap((b) =>
                    b.scans.map((scan) => ({
                      repo: activeRepo,
                      branchName: b.branch_name,
                      scan,
                    })),
                  )
                  : repositories.flatMap((r) =>
                    r.branches.flatMap((b) =>
                      b.scans.map((scan) => ({
                        repo: r,
                        branchName: b.branch_name,
                        scan,
                      })),
                    ),
                  );

            return (
              <section className="rs-scanners-section" aria-label="Scanners">
                <div className="rs-scanners-header">
                  <div>
                    <h2 className="rs-scanners-title">Scanners</h2>
                    <p className="rs-scanners-sub">
                      {selectedBranchFilter
                        ? `${selectedBranchFilter.repoName} / ${selectedBranchFilter.branchName}`
                        : activeRepo
                          ? `${activeRepo.owner_name}/${activeRepo.name}${activeBranch ? ` / ${activeBranch.branch_name}` : ''}`
                          : 'All repositories & branches'}
                    </p>
                  </div>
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
                        {repositories.length === 0 ? (
                          <div className="rs-scanner-dropdown-empty">No repositories found</div>
                        ) : (
                          repositories.map((repo) => (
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
                        {activeScan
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
                          availableScans.map((scan) => (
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
                          ))
                        )}
                      </div>
                    )}
                  </div>
                </div>

                {/* Scan details from backend — shown ONLY when all 3 boxes are selected */}
                {activeRepo && activeBranch && activeScan ? (
                  <div className="rs-scans-table-card">
                    <div className="rs-scans-table-head">
                      <h3 className="rs-scans-table-title">
                        Scan Result — {activeRepo.owner_name}/{activeRepo.name} / {activeBranch.branch_name}
                      </h3>
                      <span
                        className={`rs-activity-status ${getStatusBadgeClass(activeScan.status)}`}
                      >
                        {formatStatusLabel(activeScan.status)}
                      </span>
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
                          </tr>
                        </thead>
                        <tbody>
                          <tr>
                            <td className="rs-scan-mono">{activeScan.scan_id.slice(0, 8)}</td>
                            <td className="rs-scan-mono">
                              {activeScan.commit_hash ? activeScan.commit_hash.slice(0, 7) : '—'}
                            </td>
                            <td>{activeScan.commit_message || '—'}</td>
                            <td>{activeScan.pushed_by || '—'}</td>
                            <td>{activeScan.issue_count}</td>
                            <td>{activeScan.occurrence_count}</td>
                            <td>{activeScan.high_count}</td>
                            <td>{activeScan.medium_count}</td>
                            <td>{activeScan.low_count}</td>
                          </tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : (
                  <div className="rs-scans-table-card">
                    <p className="rs-activity-empty">
                      Select a repository, branch, and scan above to view scan results.
                    </p>
                  </div>
                )}
              </section>
            );
          })()}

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
