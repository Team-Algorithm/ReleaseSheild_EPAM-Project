import React, { useEffect, useState } from 'react';
import { Box, Text, useInput } from 'ink';
import Spinner from 'ink-spinner';
import type {
  ArtifactReference,
  LLMProviderMode,
  PatchProposal,
  VerificationGateResult,
  VerificationResult,
  VerificationStatus,
} from '@releaseshield/core';
import {
  LocalPrivateArtifactStore,
  RedactionBlockedError,
  applyVerifiedPatchToRepo,
  buildAndValidatePatch,
  captureTargetFileHashes,
  defaultRemediationRepository,
  fetchIssueById,
  generateRawFix,
  getGitHeadSha,
  redactIssueContext,
  verifyPatchInSandbox,
} from '@releaseshield/core';

export interface FixScreenProps {
  issueId: string;
  repoRoot: string;
  mode?: LLMProviderMode;
  fallbackToLocal?: boolean;
  localSandbox?: boolean;
  skipVerify?: boolean;
  applyRequested?: boolean;
  onPromptDisable?: (disabled: boolean) => void;
}

type FixPhase =
  | 'loading'
  | 'blocked'
  | 'error'
  | 'awaiting_approval'
  | 'complete';

function formatStatusLabel(status: VerificationStatus): string {
  switch (status) {
    case 'verified_safe':
      return 'VERIFIED SAFE';
    case 'verified_local':
      return 'VERIFIED LOCAL';
    case 'verification_failed':
      return 'VERIFICATION FAILED';
    case 'inconclusive':
      return 'INCONCLUSIVE';
    default:
      return 'NOT VERIFIED';
  }
}

function statusColor(status: VerificationStatus): 'green' | 'yellow' | 'red' {
  if (status === 'verified_safe') return 'green';
  if (status === 'verified_local' || status === 'not_verified' || status === 'inconclusive') {
    return 'yellow';
  }
  return 'red';
}

function gateColor(status: VerificationGateResult['status']): 'green' | 'yellow' | 'red' {
  if (status === 'passed') return 'green';
  if (status === 'skipped') return 'yellow';
  return 'red';
}

export function FixScreen({
  issueId,
  repoRoot,
  mode = 'cloud',
  fallbackToLocal = false,
  localSandbox = false,
  skipVerify = false,
  applyRequested = false,
  onPromptDisable,
}: FixScreenProps) {
  const [phase, setPhase] = useState<FixPhase>('loading');
  const [stageMessage, setStageMessage] = useState<string>(
    'Checking issue & persistence readiness...'
  );
  const [errorMessage, setErrorMessage] = useState<string>('');
  const [proposal, setProposal] = useState<PatchProposal | null>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [artifactRef, setArtifactRef] = useState<ArtifactReference | null>(null);
  const [persistenceNote, setPersistenceNote] = useState<string>('not persisted');
  const [warnings, setWarnings] = useState<string[]>([]);
  const [baselineSha, setBaselineSha] = useState<string | undefined>(undefined);
  const [targetHashes, setTargetHashes] = useState<Record<string, string> | undefined>(
    undefined
  );
  const [applyMessage, setApplyMessage] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    onPromptDisable?.(true);

    async function runPipeline() {
      const localWarnings: string[] = [];
      try {
        setStageMessage('Fetching issue record from database...');
        const issue = await fetchIssueById(issueId, repoRoot);

        if (cancelled) return;
        if (!issue) {
          setErrorMessage(`Issue "${issueId}" was not found in Supabase.`);
          setPhase('error');
          onPromptDisable?.(false);
          return;
        }

        const headSha = await getGitHeadSha(repoRoot);
        if (!cancelled) setBaselineSha(headSha);

        setStageMessage('Stage 1: Slicing context & redacting secrets/PII...');
        const ctx = await redactIssueContext(issue, repoRoot);

        if (cancelled) return;
        const hashes = await captureTargetFileHashes(repoRoot, [ctx.filePath]);
        if (!cancelled) setTargetHashes(hashes);

        setStageMessage(`Stage 2A: Requesting fix via ${mode} provider...`);
        const rawFix = await generateRawFix(ctx, { mode, fallbackToLocal });

        if (rawFix.isMock) {
          localWarnings.push(
            'Deterministic MOCK provider used (no real Cloud or Local LLM call made).'
          );
        }
        if (rawFix.fallbackUsed && rawFix.fallbackReason) {
          localWarnings.push(`Fallback activated: ${rawFix.fallbackReason}`);
        }

        if (cancelled) return;
        setStageMessage('Stage 2B: Validating unified diff & placeholders...');
        const validated = await buildAndValidatePatch(
          ctx,
          {
            rawText: rawFix.rawText,
            providerUsed: rawFix.providerUsed,
            modelUsed: rawFix.modelUsed,
            isMock: rawFix.isMock,
            correlationId: rawFix.correlationId,
          },
          repoRoot
        );

        const store = new LocalPrivateArtifactStore();
        const patchArtifact = await store.putSanitizedJson('patch_proposal', validated);

        if (cancelled) return;
        setProposal(validated);
        setArtifactRef(patchArtifact);

        if (skipVerify) {
          setWarnings(localWarnings);
          setPersistenceNote('preview-only (DB issue status unchanged)');
          setPhase('complete');
          onPromptDisable?.(false);
          return;
        }

        setStageMessage(
          localSandbox
            ? 'Stage 3 & 4: Running 4-gate verification in local-temp sandbox...'
            : 'Stage 3 & 4: Running 4-gate verification in hardened Docker sandbox...'
        );
        const verifyRes = await verifyPatchInSandbox(validated, ctx, repoRoot, {
          mode: localSandbox ? 'local-temp' : 'auto',
          allowLocalFallback: localSandbox,
        });

        const evidenceArtifact = await store.putSanitizedJson(
          'verification_evidence',
          verifyRes
        );
        verifyRes.evidenceRefs = [patchArtifact.artifactId, evidenceArtifact.artifactId];

        const dbPersist = await defaultRemediationRepository.persistRemediationOutcome({
          issueId: validated.issueId,
          idempotencyKey: `fix_${validated.issueId}_${rawFix.correlationId}`,
          correlationId: rawFix.correlationId,
          proposal: validated,
          verification: verifyRes,
          artifactRefs: [patchArtifact, evidenceArtifact],
          fallbackUsed: rawFix.fallbackUsed,
          targetPath: repoRoot,
        });

        if (!dbPersist.persisted && dbPersist.warning) {
          localWarnings.push(`Persistence warning: ${dbPersist.warning}`);
        }

        if (cancelled) return;
        setVerification(verifyRes);
        setPersistenceNote(
          dbPersist.persisted
            ? `persisted (job=${dbPersist.jobId}, patch=${dbPersist.patchId})`
            : 'persisted: false (local verification preserved)'
        );
        setWarnings(localWarnings);

        if (
          applyRequested &&
          (verifyRes.status === 'verified_safe' || verifyRes.status === 'verified_local')
        ) {
          setPhase('awaiting_approval');
        } else {
          if (applyRequested) {
            setApplyMessage(
              `Skipped real repo application because verification status is ${formatStatusLabel(verifyRes.status)}.`
            );
          }
          setPhase('complete');
          onPromptDisable?.(false);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof RedactionBlockedError) {
          setErrorMessage(err.message);
          setPhase('blocked');
        } else {
          setErrorMessage(err instanceof Error ? err.message : String(err));
          setPhase('error');
        }
        onPromptDisable?.(false);
      }
    }

    runPipeline();

    return () => {
      cancelled = true;
      onPromptDisable?.(false);
    };
  }, [
    issueId,
    repoRoot,
    mode,
    fallbackToLocal,
    localSandbox,
    skipVerify,
    applyRequested,
    onPromptDisable,
  ]);

  useInput((input, key) => {
    if (phase !== 'awaiting_approval' || !proposal) return;

    if (input.toLowerCase() === 'y') {
      applyVerifiedPatchToRepo({
        proposal,
        repoRoot,
        approvedByHuman: true,
        expectedBaselineSha: baselineSha,
        expectedTargetHashes: targetHashes,
      })
        .then((res) => {
          setApplyMessage(
            `Approved & applied cleanly to: ${res.appliedFiles.join(', ')} (not committed).`
          );
          setPhase('complete');
          onPromptDisable?.(false);
        })
        .catch((err) => {
          setApplyMessage(
            `Refused real repo application: ${err instanceof Error ? err.message : String(err)}`
          );
          setPhase('complete');
          onPromptDisable?.(false);
        });
    } else if (input.toLowerCase() === 'n' || key.escape) {
      setApplyMessage('Human approval declined — real repository left untouched.');
      setPhase('complete');
      onPromptDisable?.(false);
    }
  });

  if (phase === 'loading') {
    return (
      <Box flexDirection="column">
        <Box flexDirection="row">
          <Box marginRight={1}>
            <Text color="cyan">
              <Spinner type="dots" />
            </Text>
          </Box>
          <Text bold color="cyan">
            Running ReleaseShield remediation workflow for {issueId}
          </Text>
        </Box>
        <Text dimColor>{stageMessage}</Text>
      </Box>
    );
  }

  if (phase === 'blocked') {
    return (
      <Box flexDirection="column">
        <Text bold color="yellow">
          Remediation Blocked (Zero-Leakage Policy)
        </Text>
        <Text color="yellow">{errorMessage}</Text>
      </Box>
    );
  }

  if (phase === 'error' || !proposal) {
    return (
      <Box flexDirection="column">
        <Text bold color="red">
          Remediation Failed
        </Text>
        <Text color="red">{errorMessage || 'Unknown error'}</Text>
      </Box>
    );
  }

  const finalStatus: VerificationStatus = verification?.status ?? 'not_verified';

  return (
    <Box flexDirection="column">
      <Text bold color={statusColor(finalStatus)}>
        Final Verification Status: {formatStatusLabel(finalStatus)}
      </Text>

      <Box flexDirection="column" marginTop={1}>
        <Text>
          <Text bold>Issue ID:     </Text>
          {proposal.issueId}
        </Text>
        <Text>
          <Text bold>Provider:     </Text>
          {proposal.providerUsed}
          {proposal.modelUsed ? ` (${proposal.modelUsed})` : ''}
          {proposal.isMock ? ' [MOCK]' : ''}
        </Text>
        <Text>
          <Text bold>Confidence:   </Text>
          {(proposal.confidence * 100).toFixed(0)}% ({proposal.confidence.toFixed(2)})
        </Text>
        {proposal.riskLevel ? (
          <Text>
            <Text bold>Risk Level:   </Text>
            {proposal.riskLevel}
          </Text>
        ) : null}
        <Text>
          <Text bold>Rationale:    </Text>
          {proposal.rationale}
        </Text>
        <Text>
          <Text bold>Artifact Ref: </Text>
          {artifactRef?.artifactId ?? 'none'}
        </Text>
        <Text>
          <Text bold>Persistence:  </Text>
          {persistenceNote}
        </Text>
      </Box>

      {verification ? (
        <Box flexDirection="column" marginTop={1}>
          <Text bold color="cyan">
            Sandbox Verification ({verification.sandboxMode} | scope: {verification.scanScope}):
          </Text>
          {[
            verification.patchGate,
            verification.rescanGate,
            verification.buildGate,
            verification.testGate,
          ].map((g) => (
            <Text key={g.gate}>
              {'  '}
              <Text bold>{g.gate.padEnd(16)}</Text>
              <Text color={gateColor(g.status)}>{g.status.padEnd(9)}</Text>
              <Text dimColor>
                exit={g.exitCode ?? '-'} ({g.durationMs}ms)
                {g.failureReason ? ` — ${g.failureReason}` : ''}
              </Text>
            </Text>
          ))}
        </Box>
      ) : null}

      <Box flexDirection="column" marginTop={1}>
        <Text bold color="cyan">
          Unified Diff:
        </Text>
        <Text>{proposal.unifiedDiff.trimEnd()}</Text>
      </Box>

      {warnings.length > 0 ? (
        <Box flexDirection="column" marginTop={1}>
          {warnings.map((w, i) => (
            <Text key={i} color="yellow">
              Warning: {w}
            </Text>
          ))}
        </Box>
      ) : null}

      {phase === 'awaiting_approval' ? (
        <Box marginTop={1}>
          <Text bold color="yellow">
            Human Approval Required: Press [y] to apply patch to "{repoRoot}" or [n]/Esc to cancel.
          </Text>
        </Box>
      ) : null}

      {applyMessage ? (
        <Box marginTop={1}>
          <Text color="cyan">{applyMessage}</Text>
        </Box>
      ) : null}
    </Box>
  );
}
