export interface SignInPageProps {
  onBack: () => void;
}

export function SignInPage({ onBack }: SignInPageProps) {
  const handleGitHubSignIn = () => {};

  return (
    <div className="rs-signin-layout">
      <div className="rs-signin-left">
        <div className="rs-signin-card">
          <div className="rs-signin-brand-row">
            <button
              type="button"
              className="rs-brand rs-signin-brand-btn"
              onClick={onBack}
              aria-label="Back to ReleaseShield home"
            >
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
            </button>
          </div>

          <div className="rs-signin-content">
            <h1 className="rs-signin-title">Get started</h1>
            <p className="rs-signin-subtitle">
              Sign in with GitHub to connect your repositories and review scan
              findings.
            </p>

            <button
              type="button"
              className="rs-github-btn"
              onClick={handleGitHubSignIn}
            >
              <svg
                className="rs-github-icon"
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="currentColor"
                aria-hidden="true"
              >
                <path
                  fillRule="evenodd"
                  clipRule="evenodd"
                  d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                />
              </svg>
              <span>Continue with GitHub</span>
            </button>
          </div>
        </div>
      </div>

      <div className="rs-signin-right" aria-hidden="true" />
    </div>
  );
}
