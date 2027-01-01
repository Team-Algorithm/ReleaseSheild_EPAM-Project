import { useState } from 'react';
import { HERO_TABS, type HeroTabKey } from './data/landingData';

const HERO_TITLE = 'Secure every repo devs build, scan & release';
const HERO_WORDS = HERO_TITLE.split(' ');

const CLI_ASCII_LOGO = `█▀▀█ █▀▀█ █  █▀▀█ █▀▀█ █▀▀▀ █▀▀▀ █  █ ▀ █▀▀█ █  █▀▀█
█  ▀ █▀▀▀ █  █▀▀█ ▀▀▀█ █▀▀▀ ▀▀▀█ █▀▀█ █ █▀▀▀ █  █  █
▀    ▀▀▀▀ ▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀  ▀ ▀ ▀▀▀▀ ▀▀ ▀▀▀▀`;

export function HeroSection({
  onStart,
  onOpenDocs,
}: {
  onStart: () => void;
  onOpenDocs: () => void;
}) {
  const [activeTab, setActiveTab] = useState<HeroTabKey>('scan');

  return (
    <section id="top" className="rs-hero">
      <div className="rs-hero-spotlight" aria-hidden="true">
        <div className="rs-hero-spotlight-cone" />
      </div>

      <div className="rs-container">
        <h1 className="rs-word-reveal-heading rs-hero-title" aria-label={HERO_TITLE}>
          {HERO_WORDS.map((word, index) => (
            <span key={`${word}-${index}`} aria-hidden="true">
              <span
                className="rs-word-reveal-item"
                style={{ animationDelay: `${index * 65}ms` }}
              >
                {word}
              </span>
              {index < HERO_WORDS.length - 1 ? ' ' : ''}
            </span>
          ))}
        </h1>

        <p className="rs-hero-subtitle">
          Unified Trivy, Semgrep, and Gitleaks scanning with SARIF 2.1.0
          normalization, deterministic deduplication, and repository triage.
        </p>

        <div className="rs-hero-actions">
          <button type="button" className="rs-btn-primary" onClick={onStart}>
            Start with us
          </button>
          <button type="button" className="rs-btn-secondary" onClick={onOpenDocs}>
            Read Documentation
          </button>
        </div>

        <p className="rs-hero-caption">
          Built for developers and DevSecOps teams. Zero duplicate alert noise.
        </p>

        <div className="rs-tab-strip" role="tablist" aria-label="Pipeline views">
          {HERO_TABS.map((tab) => (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.key}
              className={`rs-tab-pill ${activeTab === tab.key ? 'active' : ''}`}
              onClick={() => setActiveTab(tab.key)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* CLI Preview */}
        <div className="rs-preview-frame">
          <div
            className="rs-terminal"
            role="region"
            aria-label="ReleaseShield CLI output preview"
          >
            <div className="rs-terminal-topbar">
              <div className="rs-terminal-dots">
                <span className="rs-terminal-dot" style={{ background: '#ff5f56' }} />
                <span className="rs-terminal-dot" style={{ background: '#ffbd2e' }} />
                <span className="rs-terminal-dot" style={{ background: '#27c93f' }} />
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
                        <td><strong>Total</strong></td>
                        <td className="num rs-cli-red"><strong>75</strong></td>
                        <td className="num rs-cli-yellow"><strong>131</strong></td>
                        <td className="num"><strong>67</strong></td>
                        <td className="num"><strong>273</strong></td>
                      </tr>
                    </tbody>
                  </table>

                  <div className="rs-cli-dim">Saved: ./packages/core/results/result.sarif</div>
                </div>
              )}

              {activeTab === 'sarif' && (
                <div>
                  <div className="rs-cli-cyan">
                    SARIF 2.1.0 Validation &amp; Multi-Tool Merge
                  </div>
                  <div style={{ marginTop: 8 }}>
                    <span className="rs-cli-green">✓ </span>
                    <span>trivy.sarif    — 132 rules, 236 results (OASIS schema valid)</span>
                  </div>
                  <div>
                    <span className="rs-cli-green">✓ </span>
                    <span>semgrep.sarif  — 1074 rules, 4 results (OASIS schema valid)</span>
                  </div>
                  <div>
                    <span className="rs-cli-green">✓ </span>
                    <span>gitleaks.sarif — 222 rules, 33 results (OASIS schema valid)</span>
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
                    <span>1. Normalized repo-relative POSIX paths (273 findings)</span>
                  </div>
                  <div>
                    <span>2. Attached deterministic SHA-256 issueFingerprint values</span>
                  </div>
                  <div>
                    <span>3. Grouped by collision-safe [repoId, issueFingerprint] key</span>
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
                    <span>security.scans — recorded HEAD commit &amp; branch metadata</span>
                  </div>
                  <div>
                    <span className="rs-cli-green">✓ </span>
                    <span>security.issues — upserted status (open / fixed / reopened)</span>
                  </div>
                  <div>
                    <span className="rs-cli-green">✓ </span>
                    <span>evidence-sanitizer — stripped raw Gitleaks snippets before insert</span>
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
      </div>
    </section>
  );
}
