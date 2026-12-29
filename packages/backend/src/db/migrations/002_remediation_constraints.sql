-- Additive constraints & indexes for Sprint 3 AI remediation idempotency & caching
CREATE UNIQUE INDEX IF NOT EXISTS uq_remediation_attempts_job_attempt
  ON remediation_attempts (job_id, attempt_number);

CREATE UNIQUE INDEX IF NOT EXISTS uq_validation_runs_patch_gate
  ON validation_runs (patch_id, gate);

CREATE INDEX IF NOT EXISTS idx_remediation_patches_issue
  ON remediation_patches (issue_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_remediation_events_job
  ON remediation_events (job_id, created_at DESC);

ALTER TABLE remediation_patches
  ADD COLUMN IF NOT EXISTS pr_number INTEGER,
  ADD COLUMN IF NOT EXISTS pr_url TEXT,
  ADD COLUMN IF NOT EXISTS pr_branch TEXT,
  ADD COLUMN IF NOT EXISTS pr_head_sha TEXT;
