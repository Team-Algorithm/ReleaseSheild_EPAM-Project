import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { getCachedUser } from '../../api/auth';
import { BrandLogo } from '../../components/BrandLogo';
import { CAPABILITIES, PIPELINE_STAGES } from './data/landingData';
import { HeroSection } from './HeroSection';

const METRICS = [
  {
    value: '3',
    label: 'scanners unified in parallel (Trivy, Semgrep, Gitleaks)',
  },
  {
    value: '2.1.0',
    label: 'OASIS SARIF schema-validated and merged into one report',
  },
  {
    value: 'SHA-256',
    label: 'deterministic fingerprinting to deduplicate repeat alerts',
  },
  {
    value: '0',
    label: 'raw Gitleaks secret snippets persisted to the database',
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const [selectedStageId, setSelectedStageId] = useState(PIPELINE_STAGES[0].id);
  const [selectedCapId, setSelectedCapId] = useState(CAPABILITIES[0].id);

  const onNavigateDashboard = () => navigate('/dashboard');
  const onNavigateSignIn = () => navigate(getCachedUser() ? '/dashboard' : '/signin');
  const handleOpenDocs = () => navigate('/docs');

  const currentStage =
    PIPELINE_STAGES.find((stage) => stage.id === selectedStageId) ?? PIPELINE_STAGES[0];
  const activeCap =
    CAPABILITIES.find((item) => item.id === selectedCapId) ?? CAPABILITIES[0];

  return (
    <div className="rs-landing-page">
      <header className="rs-navbar-wrap">
        <div className="rs-navbar">
          <a href="#top" className="rs-brand" aria-label="ReleaseShield home">
            <BrandLogo />
          </a>

          <nav className="rs-nav-links" aria-label="Primary navigation">
            <button type="button" className="rs-nav-link" onClick={() => navigate('/signin')}>
              Home
            </button>
            <button type="button" className="rs-nav-link" onClick={handleOpenDocs}>
              Documentation
            </button>
          </nav>

          <button
            type="button"
            className="rs-signin-btn"
            onClick={onNavigateSignIn}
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

      <main>
        <HeroSection onStart={onNavigateSignIn} onOpenDocs={handleOpenDocs} />

        {/* Problem & Metrics Section */}
        <section className="rs-problem-section" aria-label="Why ReleaseShield">
          <div className="rs-container">
            <p className="rs-problem-lead">
              Software development moved fast. Security reports didn&apos;t.
              Fragmented scanner outputs, duplicate findings across tools, and
              untracked secret leaks; <strong>So we unified them.</strong>
            </p>

            <div className="rs-metrics-grid">
              {METRICS.map((item) => (
                <div key={item.label} className="rs-metric-card">
                  <div className="rs-metric-value">{item.value}</div>
                  <div className="rs-metric-label">{item.label}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Dark Pipeline Section */}
        <section className="rs-dark-section" id="pipeline">
          <div className="rs-container rs-dark-grid">
            <div>
              <span className="rs-dark-eyebrow">End-to-End Pipeline</span>
              <h2 className="rs-dark-title">Security that understands your repository</h2>
              <p className="rs-dark-desc">
                ReleaseShield runs your security scanners together, normalizes
                every finding to repository-relative paths, deduplicates
                overlapping alerts, and tracks issue lifecycles across commits.
              </p>

              <div className="rs-stage-list" role="tablist" aria-label="Pipeline stages">
                {PIPELINE_STAGES.map((stage) => (
                  <button
                    key={stage.id}
                    type="button"
                    role="tab"
                    aria-selected={stage.id === currentStage.id}
                    className={`rs-stage-btn ${stage.id === currentStage.id ? 'active' : ''}`}
                    onClick={() => setSelectedStageId(stage.id)}
                  >
                    <div>
                      <div className="rs-stage-title">{stage.title}</div>
                      <div className="rs-stage-sub">{stage.subtitle}</div>
                    </div>
                    <span className="rs-stage-badge">{stage.badge}</span>
                  </button>
                ))}
              </div>
            </div>

            <div
              className="rs-dark-console"
              role="region"
              aria-label="Pipeline stage inspection"
            >
              <div className="rs-dark-console-head">
                <span>{currentStage.fileRef}</span>
                <span>{currentStage.badge}</span>
              </div>
              <pre className="rs-dark-code">{currentStage.snippet}</pre>
            </div>
          </div>
        </section>

        {/* Capabilities Section */}
        <section className="rs-cap-section" id="documentation">
          <div className="rs-container">
            <div className="rs-cap-eyebrow">releaseshield / platform</div>
            <h2 className="rs-cap-title">One security pipeline, from scan to release.</h2>
            <p className="rs-cap-subtitle">
              Every scanner feeds into the same normalized data model, keeping
              your CLI workflow and repository triage aligned out of the box.
            </p>

            <div className="rs-cap-grid" role="tablist" aria-label="Platform capabilities">
              {CAPABILITIES.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={item.id === activeCap.id}
                  className={`rs-cap-chip ${item.id === activeCap.id ? 'active' : ''}`}
                  onClick={() => setSelectedCapId(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="rs-cap-detail">
              <div>
                <div className="rs-cap-detail-title">{activeCap.label}</div>
                <div className="rs-cap-detail-desc">{activeCap.description}</div>
              </div>
              <span className="rs-cap-detail-tag">{activeCap.moduleTag}</span>
            </div>
          </div>
        </section>
      </main>

      <footer className="rs-footer">
        <div className="rs-container rs-footer-inner">
          <span>ReleaseShield — Unified Security Scanning &amp; SARIF Triage</span>
          <div className="rs-nav-links">
            <button type="button" className="rs-nav-link" onClick={onNavigateDashboard}>
              Dashboard
            </button>
            <button type="button" className="rs-nav-link" onClick={handleOpenDocs}>
              Documentation
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
