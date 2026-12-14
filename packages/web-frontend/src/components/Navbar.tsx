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
      <div className="rs-container rs-navbar">
        <div className="rs-nav-left">
          <a href="#top" className="rs-brand" aria-label="ReleaseShield home">
            <svg
              width="28"
              height="28"
              viewBox="0 0 28 28"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
            >
              <rect width="28" height="28" rx="8" fill="#5B5BD6" />
              <path
                d="M14 5.5L20.5 8.2V13.4C20.5 17.55 17.72 21.15 14 22.5C10.28 21.15 7.5 17.55 7.5 13.4V8.2L14 5.5Z"
                stroke="#FFFFFF"
                strokeWidth="1.8"
                strokeLinejoin="round"
              />
              <path
                d="M11.4 14.1L13.2 15.9L16.8 12.1"
                stroke="#FFFFFF"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <span>ReleaseShield</span>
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
        </div>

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
