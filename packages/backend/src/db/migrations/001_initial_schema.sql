-- ReleaseShield Database Schema (PostgreSQL / Supabase)
-- Matches the team's 14-table ER diagram with confirmed constraints and indexes.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ==========================================
-- IDENTITY & ACCESS SCHEMA
-- ==========================================

CREATE TABLE IF NOT EXISTS users (
  user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_user_id BIGINT UNIQUE NOT NULL,
  username VARCHAR(255) NOT NULL,
  name VARCHAR(255),
  email VARCHAR(255),
  avatar_url TEXT,
  encrypted_github_token TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS organizations (
  organisation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_org_id BIGINT UNIQUE NOT NULL,
  name VARCHAR(255) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS org_memberships (
  membership_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  organisation_id UUID NOT NULL REFERENCES organizations(organisation_id) ON DELETE CASCADE,
  role VARCHAR(20) NOT NULL,
  synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_org_memberships_user_org UNIQUE (user_id, organisation_id)
);

-- ==========================================
-- REPOSITORY MANAGEMENT & PERMISSIONS
-- ==========================================

CREATE TABLE IF NOT EXISTS repositories (
  repository_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_repo_id BIGINT UNIQUE NOT NULL,
  organisation_id UUID REFERENCES organizations(organisation_id) ON DELETE SET NULL,
  owner_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  default_branch VARCHAR(255) NOT NULL,
  is_private BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS repo_permissions (
  permission_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
  role VARCHAR(20) NOT NULL,
  synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_repo_permissions_user_repo UNIQUE (user_id, repository_id)
);

-- ==========================================
-- SECURITY & SCANNING SCHEMA
-- ==========================================

CREATE TABLE IF NOT EXISTS scans (
  scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
  branch_name VARCHAR(255) NOT NULL,
  commit_hash VARCHAR(64) NOT NULL,
  commit_message TEXT,
  pushed_by VARCHAR(255),
  github_run_id VARCHAR(64),
  run_url TEXT,
  status VARCHAR(30) NOT NULL,
  error_message TEXT,
  issue_count INTEGER NOT NULL DEFAULT 0,
  occurrence_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  medium_count INTEGER NOT NULL DEFAULT 0,
  low_count INTEGER NOT NULL DEFAULT 0,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS issues (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
  normalized_rule_id TEXT NOT NULL,
  severity VARCHAR(20) NOT NULL,
  status VARCHAR(30) NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS issue_occurrences (
  occurrence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  issue_id UUID NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  start_line INTEGER,
  end_line INTEGER,
  start_column INTEGER,
  end_column INTEGER,
  severity VARCHAR(20) NOT NULL,
  title TEXT NOT NULL,
  message TEXT,
  code_fingerprint TEXT,
  fingerprint TEXT,
  status VARCHAR(30) NOT NULL DEFAULT 'open',
  evidence TEXT,
  author_name VARCHAR(255),
  author_email VARCHAR(255),
  cross_scan_fingerprint TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scanners (
  scanner_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  occurrence_id UUID NOT NULL REFERENCES issue_occurrences(occurrence_id) ON DELETE CASCADE,
  tool_name VARCHAR(50) NOT NULL
);

-- ==========================================
-- AI REMEDIATION & VALIDATION SCHEMA
-- ==========================================

CREATE TABLE IF NOT EXISTS remediation_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  issue_id UUID NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
  repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
  requested_by UUID,
  idempotency_key TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediation_attempts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id UUID NOT NULL REFERENCES remediation_jobs(id) ON DELETE CASCADE,
  attempt_number INTEGER NOT NULL,
  correlation_id TEXT NOT NULL,
  provider_used TEXT NOT NULL,
  model_used TEXT,
  is_mock BOOLEAN NOT NULL DEFAULT FALSE,
  fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediation_patches (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  attempt_id UUID UNIQUE NOT NULL REFERENCES remediation_attempts(id) ON DELETE CASCADE,
  issue_id UUID NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
  unified_diff TEXT NOT NULL,
  rationale TEXT NOT NULL,
  confidence NUMERIC NOT NULL,
  risk_level TEXT,
  artifact_ref TEXT,
  verification_status TEXT NOT NULL,
  human_approved BOOLEAN NOT NULL DEFAULT FALSE,
  applied_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS validation_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patch_id UUID NOT NULL REFERENCES remediation_patches(id) ON DELETE CASCADE,
  gate TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  duration_ms INTEGER NOT NULL,
  sandbox_mode TEXT NOT NULL,
  scan_scope TEXT,
  failure_reason TEXT,
  evidence_ref TEXT,
  sanitized_logs JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediation_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id UUID REFERENCES remediation_jobs(id) ON DELETE CASCADE,
  attempt_id UUID REFERENCES remediation_attempts(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS idx_scans_repo_branch_time
  ON scans (repository_id, branch_name, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_issues_repo_rule
  ON issues (repository_id, normalized_rule_id);

CREATE INDEX IF NOT EXISTS idx_occurrences_scan_severity
  ON issue_occurrences (scan_id, severity);

CREATE INDEX IF NOT EXISTS idx_occurrences_cross_scan_fp
  ON issue_occurrences (cross_scan_fingerprint);

CREATE INDEX IF NOT EXISTS idx_occurrences_author_email
  ON issue_occurrences (author_email);
