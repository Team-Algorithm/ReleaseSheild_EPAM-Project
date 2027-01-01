import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { getCachedUser } from '../api/auth';
import { BrandLogo } from '../components/BrandLogo';

const WORKFLOW_YAML = `name: ReleaseShield Security Scan

on:
  push:

permissions:
  id-token: write
  contents: read

jobs:
  releaseshield-scan:
    runs-on: ubuntu-latest
    env:
      RELEASESHIELD_API_URL: https://releasesheild-epam-project.onrender.com
      FAIL_ON_SEVERITY: none
      SCAN_TOOLS: all

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Request GitHub OIDC token
        id: oidc
        shell: bash
        run: |
          OIDC_RESPONSE=$(curl -sSf -H "Authorization: bearer \${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \\
            "\${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=\${RELEASESHIELD_API_URL}")
          OIDC_TOKEN=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["value"])' <<< "\${OIDC_RESPONSE}")
          echo "::add-mask::\${OIDC_TOKEN}"
          echo "token=\${OIDC_TOKEN}" >> "\${GITHUB_OUTPUT}"

      - name: Run ReleaseShield scanner
        env:
          OIDC_TOKEN: \${{ steps.oidc.outputs.token }}
          DEFAULT_BRANCH: \${{ github.event.repository.default_branch }}
          COMMIT_MESSAGE: \${{ github.event.head_commit.message }}
          IS_PRIVATE: \${{ github.event.repository.private }}
          IS_ORG: \${{ github.event.repository.owner.type == 'Organization' }}
        run: |
          docker run --rm \\
            -v "\${{ github.workspace }}:/workspace:ro" \\
            -e RELEASESHIELD_API_URL \\
            -e OIDC_TOKEN \\
            -e FAIL_ON_SEVERITY \\
            -e SCAN_TOOLS \\
            -e GITHUB_REF_NAME="\${{ github.ref_name }}" \\
            -e DEFAULT_BRANCH \\
            -e COMMIT_MESSAGE \\
            -e IS_PRIVATE \\
            -e IS_ORG \\
            atulgupta1186/releaseshield:latest`;

const DOC_CARDS = [
  {
    id: 'quickstart',
    title: 'Quickstarts & Setup',
    description:
      'Clone the repo, install dependencies, and run your first unified security scan in under two minutes.',
    icon: (
      <svg
        width="20"
        height="20"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="9" />
        <polygon points="10 8 16 12 10 16 10 8" />
      </svg>
    ),
  },
  {
    id: 'cli',
    title: 'CLI Scanner',
    description:
      'Run Trivy, Semgrep, and Gitleaks together from one command with deterministic SHA-256 deduplication.',
    icon: (
      <svg
        width="20"
        height="20"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z" />
        <path d="m3.3 7 8.7 5 8.7-5" />
        <path d="M12 22V12" />
      </svg>
    ),
  },
  {
    id: 'security',
    title: 'Security & Privacy',
    description:
      'No raw Gitleaks secret snippets are persisted. All findings are normalized safely before storage or triage.',
    icon: (
      <svg
        width="20"
        height="20"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <path d="m9 12 2 2 4-4" />
      </svg>
    ),
  },
  {
    id: 'reference',
    title: 'SARIF & API Reference',
    description:
      'Explore our OASIS SARIF 2.1.0 output format, workspace structure, and CI/CD integration endpoints.',
    icon: (
      <svg
        width="20"
        height="20"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <rect x="3" y="4" width="18" height="16" rx="2" />
        <path d="m10 10-2 2 2 2" />
        <path d="m14 10 2 2-2 2" />
      </svg>
    ),
  },
];

export function DocumentationContent() {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(WORKFLOW_YAML);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard may be blocked in some browsers
    }
  };

  return (
    <main className="rs-docs-main">
      <section className="rs-container rs-docs-hero">
        <p className="rs-docs-eyebrow">Get setup</p>
        <h1 className="rs-docs-title">ReleaseShield Documentation</h1>
        <p className="rs-docs-subtitle">
          No need to sign in — start scanning right away.
        </p>

        <div className="rs-docs-card-grid">
          {DOC_CARDS.map((card) => (
            <article key={card.id} className="rs-docs-card">
              <div className="rs-docs-card-icon">{card.icon}</div>
              <h2 className="rs-docs-card-title">{card.title}</h2>
              <p className="rs-docs-card-desc">{card.description}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="rs-container rs-docs-ci-section" aria-label="GitHub Actions setup">
        <h2 className="rs-docs-section-title">Run with GitHub Actions</h2>

        <div className="rs-docs-code-wrap" style={{ marginTop: '20px' }}>
          <div className="rs-docs-code-bar">
            <span className="rs-docs-code-path">.github/workflows/releaseshield.yml</span>
            <button type="button" className="rs-docs-copy-btn" onClick={handleCopy}>
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="rs-docs-code">
            <code>{WORKFLOW_YAML}</code>
          </pre>
        </div>
      </section>
    </main>
  );
}

export function DocumentationPage() {
  const navigate = useNavigate();

  return (
    <div className="rs-docs-page">
      <header className="rs-navbar-wrap">
        <div className="rs-navbar">
          <button
            type="button"
            className="rs-brand rs-docs-brand-btn"
            onClick={() => navigate('/')}
            aria-label="releaseshield home"
          >
            <BrandLogo />
          </button>

          <nav className="rs-nav-links" aria-label="Primary navigation">
            <button type="button" className="rs-nav-link" onClick={() => navigate('/')}>
              Home
            </button>
            <button
              type="button"
              className="rs-nav-link"
              aria-current="page"
              onClick={() => navigate('/docs')}
            >
              Documentation
            </button>
          </nav>

          <button
            type="button"
            className="rs-signin-btn"
            onClick={() => navigate(getCachedUser() ? '/dashboard' : '/signin')}
            aria-label={getCachedUser() ? 'Open dashboard' : 'Sign in'}
            title={getCachedUser() ? 'Open dashboard' : 'Sign in'}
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

      <DocumentationContent />
    </div>
  );
}
