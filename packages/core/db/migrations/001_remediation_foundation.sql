-- Additive Sprint 3 Remediation Foundation Migration
-- Keeps security.issues lifecycle ('open', 'fixed', 'reopened') independent
-- from remediation job, attempt, patch, and verification states.

CREATE TABLE IF NOT EXISTS security.remediation_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  issue_id UUID NOT NULL REFERENCES security.issues(id) ON DELETE CASCADE,
  repository_id UUID NOT NULL REFERENCES repository_management.repositories(id) ON DELETE CASCADE,
  requested_by UUID REFERENCES identity.users(id) ON DELETE SET NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security.remediation_attempts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id UUID NOT NULL REFERENCES security.remediation_jobs(id) ON DELETE CASCADE,
  attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
  correlation_id TEXT NOT NULL,
  provider_used TEXT NOT NULL,
  model_used TEXT,
  is_mock BOOLEAN NOT NULL DEFAULT FALSE,
  fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL CHECK (status IN ('running', 'proposed', 'verified', 'failed', 'cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (job_id, attempt_number)
);

CREATE TABLE IF NOT EXISTS security.remediation_patches (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  attempt_id UUID NOT NULL REFERENCES security.remediation_attempts(id) ON DELETE CASCADE,
  issue_id UUID NOT NULL REFERENCES security.issues(id) ON DELETE CASCADE,
  unified_diff TEXT NOT NULL,
  rationale TEXT NOT NULL,
  confidence NUMERIC(4, 3) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
  artifact_ref TEXT,
  verification_status TEXT NOT NULL DEFAULT 'not_verified' CHECK (
    verification_status IN (
      'verified_safe',
      'verified_local',
      'verification_failed',
      'inconclusive',
      'not_verified'
    )
  ),
  human_approved BOOLEAN NOT NULL DEFAULT FALSE,
  applied_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (attempt_id)
);

CREATE TABLE IF NOT EXISTS security.validation_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patch_id UUID NOT NULL REFERENCES security.remediation_patches(id) ON DELETE CASCADE,
  gate TEXT NOT NULL CHECK (gate IN ('patch_apply', 'security_rescan', 'build', 'test')),
  status TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'skipped', 'error', 'timeout')),
  exit_code INTEGER,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  sandbox_mode TEXT NOT NULL CHECK (sandbox_mode IN ('docker', 'local-temp')),
  scan_scope TEXT CHECK (scan_scope IN ('targeted', 'full')),
  failure_reason TEXT,
  evidence_ref TEXT,
  sanitized_logs JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (patch_id, gate)
);

CREATE TABLE IF NOT EXISTS security.remediation_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id UUID REFERENCES security.remediation_jobs(id) ON DELETE CASCADE,
  attempt_id UUID REFERENCES security.remediation_attempts(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_remediation_jobs_issue ON security.remediation_jobs(issue_id);
CREATE INDEX IF NOT EXISTS idx_remediation_patches_issue ON security.remediation_patches(issue_id);
CREATE INDEX IF NOT EXISTS idx_validation_runs_patch ON security.validation_runs(patch_id);
CREATE INDEX IF NOT EXISTS idx_remediation_events_job ON security.remediation_events(job_id);

ALTER TABLE security.remediation_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE security.remediation_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE security.remediation_patches ENABLE ROW LEVEL SECURITY;
ALTER TABLE security.validation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE security.remediation_events ENABLE ROW LEVEL SECURITY;
