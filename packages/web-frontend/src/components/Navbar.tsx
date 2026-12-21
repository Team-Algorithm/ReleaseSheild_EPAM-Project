import { BrandLogo } from './BrandLogo';

export interface NavbarProps {
  onNavigateDashboard: () => void;
  onNavigateDocs: () => void;
  onSignIn: () => void;
}

export function Navbar({
  onNavigateDashboard,
  onNavigateDocs,
  onSignIn,
}: NavbarProps) {
  return (
    <header className="rs-navbar-wrap">
      <div className="rs-navbar">
        <a href="#top" className="rs-brand" aria-label="releaseshield home">
          <BrandLogo />
        </a>

        <nav className="rs-nav-links" aria-label="Primary navigation">
          <button
            type="button"
            className="rs-nav-link"
            onClick={onNavigateDashboard}
          >
            Dashboard
          </button>
          <button
            type="button"
            className="rs-nav-link"
            onClick={onNavigateDocs}
          >
            Documentation
          </button>
        </nav>

        <button
          type="button"
          className="rs-signin-btn"
          onClick={onSignIn}
          aria-label="Sign in"
          title="Sign in"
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
            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
            <circle cx="12" cy="7" r="4" />
          </svg>
        </button>
      </div>
    </header>
  );
}
