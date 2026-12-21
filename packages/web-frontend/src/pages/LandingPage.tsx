import { useState } from 'react';
import { Navbar } from '../components/Navbar';
import { HeroSection } from '../components/HeroSection';
import {
  CAPABILITIES,
  PIPELINE_STAGES,
  type HeroTabKey,
} from '../data/landingData';

const CLI_ASCII_LOGO = `█▀▀█ █▀▀█ █  █▀▀█ █▀▀█ █▀▀▀ █▀▀▀ █  █ ▀ █▀▀█ █  █▀▀█
█  ▀ █▀▀▀ █  █▀▀█ ▀▀▀█ █▀▀▀ ▀▀▀█ █▀▀█ █ █▀▀▀ █  █  █
▀    ▀▀▀▀ ▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀  ▀ ▀ ▀▀▀▀ ▀▀ ▀▀▀▀`;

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

export interface LandingPageProps {
  onNavigateSignIn: () => void;
  onNavigateDashboard: () => void;
}

export function LandingPage({
  onNavigateSignIn,
  onNavigateDashboard,
}: LandingPageProps) {
  const [activeTab, setActiveTab] = useState<HeroTabKey>('scan');
  const [selectedStageId, setSelectedStageId] = useState(PIPELINE_STAGES[0].id);
  const [selectedCapId, setSelectedCapId] = useState(CAPABILITIES[0].id);

  const currentStage =
    PIPELINE_STAGES.find((stage) => stage.id === selectedStageId) ??
    PIPELINE_STAGES[0];
  const activeCap =
    CAPABILITIES.find((item) => item.id === selectedCapId) ?? CAPABILITIES[0];

  const handleOpenDashboard = () => {
    onNavigateDashboard();
  };

  const handleOpenDocs = () => {
    const el = document.getElementById('documentation');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  const handleSignIn = () => {
    onNavigateSignIn();
  };

  return (
    <div className="rs-landing-page">
      <Navbar
        onNavigateDashboard={handleOpenDashboard}
        onNavigateDocs={handleOpenDocs}
        onSignIn={handleSignIn}
      />

      <main>
        <HeroSection
          activeTab={activeTab}
          onTabChange={setActiveTab}
          onOpenDashboard={handleOpenDashboard}
          onOpenDocs={handleOpenDocs}
        >
          {/* CLI Preview */}
          <div className="rs-preview-frame">
            <div
              className="rs-terminal"
              role="region"
              aria-label="ReleaseShield CLI output preview"
            >
              <div className="rs-terminal-topbar">
                <div className="rs-terminal-dots">
                  <span
                    className="rs-terminal-dot"
                    style={{ background: '#ff5f56' }}
                  />
                  <span
                    className="rs-terminal-dot"
                    style={{ background: '#ffbd2e' }}
                  />
                  <span
                    className="rs-terminal-dot"
                    style={{ background: '#27c93f' }}
                  />
                </div>
                <span>releaseshield — interactive cli</span>
                <span>v0.1.0</span>
              </div>

              <div className="rs-terminal-body">
                <pre className="rs-cli-banner">{CLI_ASCII_LOGO}</pre>

                <div className="rs-cli-divider" />

                <div className="rs-cli-status">
                  <span>
                    <span className="rs-cli-dim">repo </span>
                    <span>CivicAi</span>
                  </span>
                  <span>
                    <span className="rs-cli-dim">tools </span>
                    <span>trivy, semgrep, gitleaks</span>
                  </span>
                  <span>
                    <span className="rs-cli-dim">last scan </span>
                    <span>14:42:08</span>
                  </span>
                </div>

                <div className="rs-cli-divider" />

                {activeTab === 'scan' && (
                  <div>
                    <div>
                      <span>Trivy      </span>
                      <span className="rs-cli-green">done     </span>
                      <span>  4.8s</span>
                    </div>
                    <div>
                      <span>Semgrep    </span>
                      <span className="rs-cli-green">done     </span>
                      <span>  9.4s</span>
                    </div>
                    <div>
                      <span>Gitleaks   </span>
                      <span className="rs-cli-green">done     </span>
                      <span>  1.9s</span>
                    </div>

                    <table className="rs-cli-table">
                      <thead>
                        <tr>
                          <th>Tool</th>
                          <th className="num rs-cli-red">High</th>
                          <th className="num rs-cli-yellow">Medium</th>
                          <th className="num">Low</th>
                          <th className="num">Total</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr>
                          <td>Trivy</td>
                          <td className="num rs-cli-red">41</td>
                          <td className="num rs-cli-yellow">128</td>
                          <td className="num">67</td>
                          <td className="num">236</td>
                        </tr>
                        <tr>
                          <td>Semgrep</td>
                          <td className="num rs-cli-red">1</td>
                          <td className="num rs-cli-yellow">3</td>
                          <td className="num">0</td>
                          <td className="num">4</td>
                        </tr>
                        <tr>
                          <td>Gitleaks</td>
                          <td className="num rs-cli-red">33</td>
                          <td className="num rs-cli-yellow">0</td>
                          <td className="num">0</td>
                          <td className="num">33</td>
                        </tr>
                        <tr>
                          <td>
                            <strong>Total</strong>
                          </td>
                          <td className="num rs-cli-red">
                            <strong>75</strong>
                          </td>
                          <td className="num rs-cli-yellow">
                            <strong>131</strong>
                          </td>
                          <td className="num">
                            <strong>67</strong>
                          </td>
                          <td className="num">
                            <strong>273</strong>
                          </td>
                        </tr>
                      </tbody>
                    </table>

                    <div className="rs-cli-dim">
                      Saved: ./packages/core/results/result.sarif
                    </div>
                  </div>
                )}

                {activeTab === 'sarif' && (
                  <div>
                    <div className="rs-cli-cyan">
                      SARIF 2.1.0 Validation &amp; Multi-Tool Merge
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        trivy.sarif    — 132 rules, 236 results (OASIS schema valid)
                      </span>
                    </div>
                    <div>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        semgrep.sarif  — 1074 rules, 4 results (OASIS schema valid)
                      </span>
                    </div>
                    <div>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        gitleaks.sarif — 222 rules, 33 results (OASIS schema valid)
                      </span>
                    </div>
                    <div style={{ marginTop: 10 }} className="rs-cli-dim">
                      Normalized Windows/POSIX URIs -&gt; atomically wrote ./packages/core/results/result.sarif
                    </div>
                  </div>
                )}

                {activeTab === 'dedupe' && (
                  <div>
                    <div className="rs-cli-cyan">
                      Normalization → SHA-256 Fingerprinting → Deduplication
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <span>
                        1. Normalized repo-relative POSIX paths (273 findings)
                      </span>
                    </div>
                    <div>
                      <span>
                        2. Attached deterministic SHA-256 issueFingerprint values
                      </span>
                    </div>
                    <div>
                      <span>
                        3. Grouped by collision-safe [repoId, issueFingerprint] key
                      </span>
                    </div>
                    <div style={{ marginTop: 10 }} className="rs-cli-green">
                      Deduplicated: 259 unique issues (14 duplicates removed from 273 raw)
                    </div>
                    <div className="rs-cli-dim">
                      Output: ./packages/core/results/deduplicated-findings.json
                    </div>
                  </div>
                )}

                {activeTab === 'persist' && (
                  <div>
                    <div className="rs-cli-cyan">
                      Repository-Scoped Persistence &amp; Secret Sanitization
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        security.scans — recorded HEAD commit &amp; branch metadata
                      </span>
                    </div>
                    <div>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        security.issues — upserted status (open / fixed / reopened)
                      </span>
                    </div>
                    <div>
                      <span className="rs-cli-green">✓ </span>
                      <span>
                        evidence-sanitizer — stripped raw Gitleaks snippets before insert
                      </span>
                    </div>
                    <div style={{ marginTop: 10 }} className="rs-cli-green">
                      Database: Persisted to Supabase (259 issues, 273 occurrences)
                    </div>
                  </div>
                )}

                <div className="rs-cli-divider" />

                <div className="rs-cli-prompt">
                  <span className="rs-cli-cyan">&gt;</span>
                  <span>/scan D:\Gitshit\CivicAi aids tejal-m</span>
                </div>

                <div className="rs-cli-hints">
                  <span>/scan  /tools  /results  /findings  /export  /help</span>
                  <span>Ctrl+C to quit</span>
                </div>
              </div>
            </div>
          </div>
        </HeroSection>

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
              <h2 className="rs-dark-title">
                Security that understands your repository
              </h2>
              <p className="rs-dark-desc">
                releaseshield runs your security scanners together, normalizes
                every finding to repository-relative paths, deduplicates
                overlapping alerts, and tracks issue lifecycles across commits.
              </p>

              <div
                className="rs-stage-list"
                role="tablist"
                aria-label="Pipeline stages"
              >
                {PIPELINE_STAGES.map((stage) => (
                  <button
                    key={stage.id}
                    type="button"
                    role="tab"
                    aria-selected={stage.id === currentStage.id}
                    className={`rs-stage-btn ${
                      stage.id === currentStage.id ? 'active' : ''
                    }`}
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
            <h2 className="rs-cap-title">
              One security pipeline, from scan to release.
            </h2>
            <p className="rs-cap-subtitle">
              Every scanner feeds into the same normalized data model, keeping
              your CLI workflow and repository triage aligned out of the box.
            </p>

            <div
              className="rs-cap-grid"
              role="tablist"
              aria-label="Platform capabilities"
            >
              {CAPABILITIES.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={item.id === activeCap.id}
                  className={`rs-cap-chip ${
                    item.id === activeCap.id ? 'active' : ''
                  }`}
                  onClick={() => setSelectedCapId(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="rs-cap-detail">
              <div>
                <div className="rs-cap-detail-title">{activeCap.label}</div>
                <div className="rs-cap-detail-desc">
                  {activeCap.description}
                </div>
              </div>
              <span className="rs-cap-detail-tag">{activeCap.moduleTag}</span>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="rs-footer">
        <div className="rs-container rs-footer-inner">
          <span>
            releaseshield — Unified Security Scanning &amp; SARIF Triage
          </span>
          <div className="rs-nav-links">
            <button
              type="button"
              className="rs-nav-link"
              onClick={handleOpenDashboard}
            >
              Dashboard
            </button>
            <button
              type="button"
              className="rs-nav-link"
              onClick={handleOpenDocs}
            >
              Documentation
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
