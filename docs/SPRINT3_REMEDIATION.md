# ReleaseShield AI — Sprint 3 Closed-Loop Remediation Architecture

## Pipeline Overview
```text
Selected Issue (Supabase / JSON)
  └─▶ Stage 1: Redactor (`packages/core/src/Remediation/redactor.ts`)
        • Hard-blocks Gitleaks secrets (`RedactionBlockedError`)
        • Slices +/-15 lines + top imports
        • Regex + Shannon entropy (> 4.5 bits/char) scrubbing -> `[REDACTED_*]`
  └─▶ Stage 2A: Provider-Independent LLM Engine (`llm-client.ts`)
        • `LLMProvider` DI (`DeterministicMockLLMProvider`, `CloudLLMProvider`, `LocalOllamaProvider`)
        • Untrusted code framing (`<<<UNTRUSTED_REPO_CODE>>>`) + prompt-injection rules
        • Correlation IDs, bounded retries on transient errors, explicit fallback
  └─▶ Stage 2B: Patch Validator (`patch-generator.ts`)
        • Strips markdown fences & validates JSON schema + confidence (0..1)
        • Path security (rejects absolute, drive-letter, UNC, `..`, `%2e`, symlinks)
        • Placeholder integrity & non-destructive `git apply --check`
  └─▶ Stage 3 & 4: Isolated Sandbox Verification (`sandbox-verifier.ts`, `docker/sandbox.Dockerfile`)
        • Isolated temp workspace (excludes `.git`, `.env`, keys, external symlinks)
        • Hardened Docker (`--network=none`, `--cap-drop=ALL`, `--read-only`, UID `10001`)
        • Safe context-only re-anchoring (`reanchorDiffContextForSandbox`)
        • 4 independent gates: `patch_apply`, `security_rescan`, `build`, `test`
        • Dual verification: `verified_safe` (trusted Docker only) vs `verified_local` (local-temp)
  └─▶ Persistence & Artifacts (`Storage/artifact-store.ts`, `Database/remediation-repository.ts`)
        • `LocalPrivateArtifactStore`: atomic private writes, opaque `ArtifactReference`
        • `001_remediation_foundation.sql`: 5 tables keeping `security.issues.status` independent
  └─▶ Human-Approved Real Repo Apply (`patch-applier.ts`, CLI `/fix`)
        • Requires explicit `[y]` human approval, clean worktree, matching HEAD SHA & file hashes
        • Never runs `git commit`, `git push`, `git merge`, or `git rebase`
```

## CLI `/fix` Usage
```text
/fix <issueId> [--mode cloud|local|mock] [--fallback-local] [--repo <path>] [--local-sandbox] [--skip-verify] [--apply]
```
- `--skip-verify`: Generates and validates the patch preview, saves a sanitized artifact, displays `NOT VERIFIED`, and makes no repository or issue-status changes.
- `--local-sandbox`: Runs Stages 3 & 4 in an isolated temporary workspace when Docker is unavailable locally (produces `VERIFIED LOCAL`, never `VERIFIED SAFE`).
- `--apply`: Prompts for explicit `[y]` human approval after verification before calling `applyVerifiedPatchToRepo()`.

## Verification Commands
```powershell
npm run typecheck
npm run build
npm test
npm run test:prompt
```

## Implementation & Verification Boundaries
- **Implemented & unit/integration-tested locally (with mocks/temp repos):** Stage 1 Redactor, Stage 2A `LLMRemediationEngine` + `DeterministicMockLLMProvider`, Stage 2B `patch-generator.ts`, Stage 3/4 `sandbox-verifier.ts` (4 independent gates + output sanitization), `LocalPrivateArtifactStore`, `RemediationRepository` (mocked DB unavailability), `applyVerifiedPatchToRepo`, and `/fix` CLI wiring.
- **Requires Docker daemon (skipped locally):** Building `docker/sandbox.Dockerfile` with pinned digest/checksums and running the live `Real Docker Sandbox Integration` suite (`docker` is not installed on this Windows host).
- **Requires live Supabase & LLM API keys:** Live `security.remediation_*` table persistence (migration `001_remediation_foundation.sql`) and real Gemini/OpenAI/Ollama completions.
