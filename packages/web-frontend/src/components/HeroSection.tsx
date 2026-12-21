import type { ReactNode } from 'react';
import { HERO_TABS, type HeroTabKey } from '../data/landingData';
import { WordRevealHeading } from './WordRevealHeading';

export interface HeroSectionProps {
  activeTab: HeroTabKey;
  onTabChange: (tab: HeroTabKey) => void;
  onOpenDashboard: () => void;
  onOpenDocs: () => void;
  children?: ReactNode;
}

export function HeroSection({
  activeTab,
  onTabChange,
  onOpenDashboard,
  onOpenDocs,
  children,
}: HeroSectionProps) {
  return (
    <section id="top" className="rs-hero">
      <div className="rs-hero-spotlight" aria-hidden="true">
        <div className="rs-hero-spotlight-bar" />
        <div className="rs-hero-spotlight-cone" />
      </div>

      <div className="rs-container">
        <WordRevealHeading
          text="Secure every repo devs build, scan & release"
          className="rs-hero-title"
        />

        <p className="rs-hero-subtitle">
          Unified Trivy, Semgrep, and Gitleaks scanning with SARIF 2.1.0
          normalization, deterministic deduplication, and repository triage.
        </p>

        <div className="rs-hero-actions">
          <button
            type="button"
            className="rs-btn-primary"
            onClick={onOpenDashboard}
          >
            Open Dashboard
          </button>
          <button
            type="button"
            className="rs-btn-secondary"
            onClick={onOpenDocs}
          >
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
              onClick={() => onTabChange(tab.key)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {children}
      </div>
    </section>
  );
}
