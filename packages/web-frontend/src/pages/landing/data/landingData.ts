export type HeroTabKey = 'scan' | 'sarif' | 'dedupe' | 'persist';

export interface HeroTabItem {
  key: HeroTabKey;
  label: string;
  command: string;
}

export const HERO_TABS: HeroTabItem[] = [
  { key: 'scan', label: '/scan', command: '/scan D:\\Gitshit\\CivicAi aids tejal-m' },
  { key: 'sarif', label: '/sarif', command: 'validate & merge -> result.sarif' },
  { key: 'dedupe', label: '/dedupe', command: 'normalize -> fingerprint -> deduplicate' },
  { key: 'persist', label: '/persist', command: 'supabase -> security.issues + occurrences' },
];

export interface PipelineStage {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  fileRef: string;
  snippet: string;
}

export const PIPELINE_STAGES: PipelineStage[] = [
  {
    id: 'scan',
    title: '1. Parallel Multi-Tool Scan',
    subtitle: 'Runs Trivy (SCA), Semgrep (SAST), and Gitleaks (git secret history) concurrently.',
    badge: '3 scanners',
    fileRef: 'packages/core/src/scan.ts',
    snippet: `trivy fs --scanners vuln --format sarif -o trivy.sarif
semgrep scan --config p/default --sarif -o semgrep.sarif
gitleaks detect --source . --report-format sarif -o gitleaks.sarif`,
  },
  {
    id: 'sarif',
    title: '2. OASIS SARIF 2.1.0 Validation & Merge',
    subtitle: 'Normalizes Windows/POSIX URIs and validates every report against sarif-schema-2.1.0.json.',
    badge: 'Ajv Draft-04',
    fileRef: 'packages/core/src/sarif/merger.ts',
    snippet: `{
  "version": "2.1.0",
  "runs": [
    { "tool": { "driver": { "name": "Trivy" } }, "results": [236] },
    { "tool": { "driver": { "name": "Semgrep OSS" } }, "results": [4] },
    { "tool": { "driver": { "name": "gitleaks" } }, "results": [33] }
  ]
}`,
  },
  {
    id: 'dedupe',
    title: '3. Normalization & SHA-256 Deduplication',
    subtitle: 'Maps findings to repo-relative paths, generates deterministic fingerprints, and merges duplicates.',
    badge: 'deduplicated',
    fileRef: 'packages/core/src/Deduplication/deduplicate.ts',
    snippet: `{
  "repoId": "CivicAi",
  "fingerprint": "9f8c2a1e...b74d",
  "severity": "high",
  "filePath": "users-portal/src/components/VoiceCompanion.jsx",
  "duplicatesRemoved": 14
}`,
  },
  {
    id: 'persist',
    title: '4. Sanitized PostgreSQL Persistence',
    subtitle: 'Strips raw Gitleaks secret snippets before upserting scans, issues, and occurrences to Supabase.',
    badge: '0 secrets leaked',
    fileRef: 'packages/core/src/Database/supabase-persistence.ts',
    snippet: `security.scans             -> commit_sha, branch_name, status
security.issues            -> open | fixed | reopened lifecycle
security.issue_occurrences -> file_path, line range, sanitized evidence`,
  },
];

export interface CapabilityItem {
  id: string;
  label: string;
  moduleTag: string;
  description: string;
}

export const CAPABILITIES: CapabilityItem[] = [
  {
    id: 'sca',
    label: 'SCA (Trivy)',
    moduleTag: 'Scanner/trivy.ts',
    description: 'Detects vulnerable dependencies across lockfiles and maps CVSS security-severity scores to critical, high, medium, or low.',
  },
  {
    id: 'sast',
    label: 'SAST (Semgrep)',
    moduleTag: 'Scanner/semgrep.ts',
    description: 'Scans source files with Semgrep rules to surface injection, insecure transport, and code-level security risks.',
  },
  {
    id: 'secrets',
    label: 'Secrets History (Gitleaks)',
    moduleTag: 'Scanner/gitleaks.ts',
    description: 'Audits current code and full git commit history to catch exposed tokens, keys, and JWTs with commit attribution.',
  },
  {
    id: 'sarif',
    label: 'SARIF 2.1.0 Validation',
    moduleTag: 'sarif/validator.ts',
    description: 'Validates every scanner output against the official OASIS SARIF 2.1.0 schema and writes merged reports atomically.',
  },
  {
    id: 'normalize',
    label: 'Repo-Relative Normalization',
    moduleTag: 'Normalization/normalize.ts',
    description: 'Converts machine-specific Windows/Unix paths into portable POSIX paths ready for CODEOWNERS matching.',
  },
  {
    id: 'fingerprint',
    label: 'SHA-256 Fingerprinting',
    moduleTag: 'Fingerprinting/fingerprint.ts',
    description: 'Builds deterministic issue identities from scanner, rule, package, and normalized location so issues stay stable across commits.',
  },
  {
    id: 'dedupe',
    label: 'Cross-Tool Deduplication',
    moduleTag: 'Deduplication/deduplicate.ts',
    description: 'Groups duplicate findings within a repository using collision-safe composite keys and keeps the highest severity.',
  },
  {
    id: 'sanitize',
    label: 'Secret Sanitization',
    moduleTag: 'Database/evidence-sanitizer.ts',
    description: 'Automatically removes raw leaked secret snippets from Gitleaks findings before persisting evidence to PostgreSQL.',
  },
  {
    id: 'cli',
    label: 'Interactive Ink CLI',
    moduleTag: 'packages/cli',
    description: 'Terminal UI with live tool spinners, severity breakdowns, interactive findings explorer, and /scan automation.',
  },
];
