import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.hoisted(() => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL =
    process.env.DATABASE_URL || 'postgresql://postgres:test@localhost:5432/test';
});

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pool } from '../../packages/backend/src/db/pool.js';
import { encryptToken } from '../../packages/backend/src/utils/crypto.js';
import {
  RemediationServiceError,
  applyUnifiedDiffInMemory,
  approvePatch,
  createPullRequestForPatch,
  generateAiSuggestionForOccurrence,
  getCachedAiSuggestion,
  getCloudVerificationStatus,
} from '../../packages/backend/src/services/remediationService.js';

describe('Backend Remediation Service (on-demand single-issue MVP)', () => {
  let artifactDir: string;
  const origArtifactEnv = process.env.RELEASESHIELD_ARTIFACT_DIR;

  beforeEach(async () => {
    artifactDir = await mkdtemp(path.join(tmpdir(), 'rs-be-artifacts-'));
    process.env.RELEASESHIELD_ARTIFACT_DIR = artifactDir;
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    if (origArtifactEnv === undefined) {
      delete process.env.RELEASESHIELD_ARTIFACT_DIR;
    } else {
      process.env.RELEASESHIELD_ARTIFACT_DIR = origArtifactEnv;
    }
    await rm(artifactDir, { recursive: true, force: true });
  });

  const sampleOccurrenceRow = {
    occurrence_id: 'occ-1',
    issue_id: 'iss-1',
    repository_id: 'repo-1',
    organisation_id: 'org-1',
    owner_name: 'acme',
    repo_name: 'demo-app',
    is_private: false,
    commit_hash: 'abc1234',
    branch_name: 'main',
    file_path: 'src/app.ts',
    start_line: 2,
    end_line: 2,
    normalized_rule_id: 'javascript.express.security.xss',
    title: 'Potential XSS',
    message: 'Unsanitized output',
    cross_scan_fingerprint: 'fp-123',
    tool_name: 'semgrep',
  };

  it('rejects with 403 FORBIDDEN when user lacks repo permissions and org ownership', async () => {
    vi.spyOn(pool, 'query').mockImplementation((async (sql: string) => {
      if (sql.includes('FROM issue_occurrences io')) {
        return { rowCount: 1, rows: [sampleOccurrenceRow] } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        return { rowCount: 1, rows: [{ repo_role: null, is_org_owner: false }] } as never;
      }
      throw new Error(`Unexpected query: ${sql}`);
    }) as typeof pool.query);

    await expect(
      generateAiSuggestionForOccurrence('user-unauthorized', 'occ-1', { mode: 'mock' }),
    ).rejects.toMatchObject({
      name: 'RemediationServiceError',
      statusCode: 403,
      code: 'FORBIDDEN',
    } satisfies Partial<RemediationServiceError>);
  });

  it('hard-blocks Gitleaks findings with 422 REDACTION_BLOCKED before fetching source or calling LLM', async () => {
    const fetchSpy = vi.fn<typeof fetch>();

    vi.spyOn(pool, 'query').mockImplementation((async (sql: string) => {
      if (sql.includes('FROM issue_occurrences io')) {
        return {
          rowCount: 1,
          rows: [{ ...sampleOccurrenceRow, file_path: '.env', tool_name: 'gitleaks' }],
        } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        return { rowCount: 1, rows: [{ repo_role: 'admin', is_org_owner: false }] } as never;
      }
      throw new Error(`Unexpected query: ${sql}`);
    }) as typeof pool.query);

    await expect(
      generateAiSuggestionForOccurrence('user-1', 'occ-1', {
        mode: 'mock',
        fetchFn: fetchSpy,
      }),
    ).rejects.toMatchObject({
      name: 'RemediationServiceError',
      statusCode: 422,
      code: 'REDACTION_BLOCKED',
    });

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('fetches single file from GitHub, redacts, generates mock diff, validates via git apply, and persists transactionally', async () => {
    const clientQueries: Array<{ sql: string; params?: unknown[] }> = [];
    const releaseSpy = vi.fn();

    vi.spyOn(pool, 'query').mockImplementation((async (sql: string) => {
      if (sql.includes('FROM issue_occurrences io')) {
        return { rowCount: 1, rows: [sampleOccurrenceRow] } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        return { rowCount: 1, rows: [{ repo_role: 'write', is_org_owner: false }] } as never;
      }
      if (sql.includes('FROM remediation_patches rp')) {
        return { rowCount: 0, rows: [] } as never;
      }
      if (sql.includes('SELECT encrypted_github_token FROM users')) {
        return { rowCount: 1, rows: [{ encrypted_github_token: null }] } as never;
      }
      throw new Error(`Unexpected pool.query: ${sql}`);
    }) as typeof pool.query);

    vi.spyOn(pool, 'connect').mockResolvedValue({
      query: vi.fn(async (sql: string, params?: unknown[]) => {
        clientQueries.push({ sql, params });
        if (sql.includes('INSERT INTO remediation_jobs')) {
          return { rowCount: 1, rows: [{ id: 'job-1' }] };
        }
        if (sql.includes('INSERT INTO remediation_attempts')) {
          return { rowCount: 1, rows: [{ id: 'attempt-1' }] };
        }
        if (sql.includes('INSERT INTO remediation_patches')) {
          return {
            rowCount: 1,
            rows: [{ id: 'patch-1', created_at: '2026-12-29T09:00:00.000Z' }],
          };
        }
        return { rowCount: 1, rows: [] };
      }),
      release: releaseSpy,
    } as never);

    const sourceFile = [
      'const header = "hello";',
      'res.send(req.query.name);',
      'const end = true;',
      '',
    ].join('\n');

    const fetchSpy = vi.fn<typeof fetch>(async () => {
      return new Response(sourceFile, { status: 200 });
    });

    const result = await generateAiSuggestionForOccurrence('user-1', 'occ-1', {
      mode: 'mock',
      fetchFn: fetchSpy,
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain(
      'https://api.github.com/repos/acme/demo-app/contents/src/app.ts?ref=abc1234',
    );
    expect(result.status).toBe('proposed');
    expect(result.cached).toBe(false);
    expect(result.patch_id).toBe('patch-1');
    expect(result.is_mock).toBe(true);
    expect(result.provider_used).toBe('mock:deterministic');
    expect(result.unified_diff).toContain('/* remediated by mock */');
    expect(result.artifact_ref).toBeTruthy();

    expect(clientQueries.some((q) => q.sql === 'BEGIN')).toBe(true);
    expect(clientQueries.some((q) => q.sql === 'COMMIT')).toBe(true);
    expect(clientQueries.some((q) => q.sql.includes('INSERT INTO remediation_jobs'))).toBe(true);
    expect(clientQueries.some((q) => q.sql.includes('INSERT INTO remediation_patches'))).toBe(true);
    expect(clientQueries.some((q) => q.sql.includes('INSERT INTO remediation_events'))).toBe(true);
    expect(releaseSpy).toHaveBeenCalledTimes(1);
  });

  it('returns cached patch without invoking GitHub fetch or LLM', async () => {
    const fetchSpy = vi.fn<typeof fetch>();

    vi.spyOn(pool, 'query').mockImplementation((async (sql: string) => {
      if (sql.includes('FROM issue_occurrences io')) {
        return { rowCount: 1, rows: [sampleOccurrenceRow] } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        return { rowCount: 1, rows: [{ repo_role: 'read', is_org_owner: false }] } as never;
      }
      if (sql.includes('FROM remediation_patches rp')) {
        return {
          rowCount: 1,
          rows: [
            {
              id: 'patch-cached-1',
              issue_id: 'iss-1',
              unified_diff: '--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1,1 +1,1 @@\n-bad\n+good',
              rationale: 'Cached fix',
              confidence: '0.92',
              risk_level: 'low',
              artifact_ref: 'patch_proposal_cached',
              verification_status: 'not_verified',
              human_approved: false,
              applied_at: null,
              created_at: '2026-12-29T08:00:00.000Z',
              provider_used: 'cloud:gemini/gemini-3.5-flash-lite',
              model_used: 'gemini-3.5-flash-lite',
              is_mock: false,
            },
          ],
        } as never;
      }
      if (sql.includes('FROM validation_runs')) {
        return { rowCount: 0, rows: [] } as never;
      }
      throw new Error(`Unexpected query: ${sql}`);
    }) as typeof pool.query);

    const getCachedRes = await getCachedAiSuggestion('user-reader', 'occ-1');
    expect(getCachedRes.cached).toBe(true);
    expect(getCachedRes.patch_id).toBe('patch-cached-1');
    expect(getCachedRes.confidence).toBe(0.92);

    const genRes = await generateAiSuggestionForOccurrence('user-reader', 'occ-1', {
      mode: 'mock',
      fetchFn: fetchSpy,
    });
    expect(genRes.cached).toBe(true);
    expect(genRes.patch_id).toBe('patch-cached-1');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('enforces write/admin/owner access and updates human_approved in approvePatch', async () => {
    const releaseSpy = vi.fn();

    vi.spyOn(pool, 'query').mockImplementation((async (sql: string, params?: unknown[]) => {
      if (sql.includes('FROM remediation_patches rp')) {
        return {
          rowCount: 1,
          rows: [
            {
              id: 'patch-1',
              attempt_id: 'attempt-1',
              job_id: 'job-1',
              repository_id: 'repo-1',
              organisation_id: 'org-1',
            },
          ],
        } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        const userId = params?.[0];
        if (userId === 'user-read') {
          return { rowCount: 1, rows: [{ repo_role: 'read', is_org_owner: false }] } as never;
        }
        return { rowCount: 1, rows: [{ repo_role: 'write', is_org_owner: false }] } as never;
      }
      throw new Error(`Unexpected query: ${sql}`);
    }) as typeof pool.query);

    await expect(approvePatch('user-read', 'patch-1')).rejects.toMatchObject({
      statusCode: 403,
      code: 'FORBIDDEN',
    });

    vi.spyOn(pool, 'connect').mockResolvedValue({
      query: vi.fn(async (sql: string) => {
        if (sql.includes('UPDATE remediation_patches')) {
          return {
            rowCount: 1,
            rows: [
              {
                id: 'patch-1',
                human_approved: true,
                applied_at: '2026-12-29T09:10:00.000Z',
              },
            ],
          };
        }
        return { rowCount: 1, rows: [] };
      }),
      release: releaseSpy,
    } as never);

    const approved = await approvePatch('user-writer', 'patch-1');
    expect(approved).toEqual({
      patch_id: 'patch-1',
      human_approved: true,
      applied_at: '2026-12-29T09:10:00.000Z',
    });
    expect(releaseSpy).toHaveBeenCalledTimes(1);
  });

  it('applies unified diff in memory, rejects placeholders in added lines, and detects file drift conflicts', () => {
    const original = ['const a = 1;', 'res.send(req.query.q);', 'const b = 2;', ''].join('\n');
    const validDiff = [
      '--- a/src/app.ts',
      '+++ b/src/app.ts',
      '@@ -1,3 +1,3 @@',
      ' const a = 1;',
      '-res.send(req.query.q);',
      '+res.json({ ok: true });',
      ' const b = 2;',
    ].join('\n');

    expect(applyUnifiedDiffInMemory(original, validDiff)).toBe(
      ['const a = 1;', 'res.json({ ok: true });', 'const b = 2;', ''].join('\n'),
    );

    const placeholderDiff = validDiff.replace(
      '+res.json({ ok: true });',
      '+const k = "[REDACTED_HIGH_ENTROPY_SECRET]";',
    );
    expect(() => applyUnifiedDiffInMemory(original, placeholderDiff)).toThrow(/\[REDACTED_\*\]/);

    expect(() => applyUnifiedDiffInMemory('const totallyDifferent = true;\n', validDiff)).toThrow(
      /changed on GitHub/i,
    );
  });

  it('opens a draft GitHub PR without local Docker and polls GitHub Actions check runs', async () => {
    const encryptedGh = encryptToken('gho_test_token_123');
    const patchRow = {
      id: 'patch-pr-1',
      attempt_id: 'attempt-1',
      job_id: 'job-1',
      issue_id: 'iss-1',
      unified_diff: [
        '--- a/src/app.ts',
        '+++ b/src/app.ts',
        '@@ -1,3 +1,3 @@',
        ' const a = 1;',
        '-res.send(req.query.q);',
        '+res.json({ safe: true });',
        ' const b = 2;',
      ].join('\n'),
      rationale: 'Use JSON response',
      confidence: '0.95',
      human_approved: true,
      verification_status: 'not_verified',
      pr_number: null,
      pr_url: null,
      pr_branch: null,
      pr_head_sha: null,
      repository_id: 'repo-1',
      organisation_id: 'org-1',
      owner_name: 'acme',
      repo_name: 'demo-app',
      default_branch: 'main',
      is_private: false,
      normalized_rule_id: 'javascript.express.security.xss',
      file_path: 'src/app.ts',
      branch_name: 'main',
    };

    const clientQueries: string[] = [];
    const poolQueries: Array<{ sql: string; params?: unknown[] }> = [];
    const releaseSpy = vi.fn();

    vi.spyOn(pool, 'query').mockImplementation((async (sql: string, params?: unknown[]) => {
      poolQueries.push({ sql, params });
      if (sql.includes('FROM remediation_patches rp')) {
        return { rowCount: 1, rows: [patchRow] } as never;
      }
      if (sql.includes('FROM repo_permissions')) {
        return { rowCount: 1, rows: [{ repo_role: 'write', is_org_owner: false }] } as never;
      }
      if (sql.includes('SELECT encrypted_github_token FROM users')) {
        return { rowCount: 1, rows: [{ encrypted_github_token: encryptedGh }] } as never;
      }
      if (sql.includes('UPDATE remediation_patches') || sql.includes('INSERT INTO validation_runs')) {
        return { rowCount: 1, rows: [] } as never;
      }
      throw new Error(`Unexpected query: ${sql}`);
    }) as typeof pool.query);

    vi.spyOn(pool, 'connect').mockResolvedValue({
      query: vi.fn(async (sql: string) => {
        clientQueries.push(sql);
        return { rowCount: 1, rows: [] };
      }),
      release: releaseSpy,
    } as never);

    const fileContentBase64 = Buffer.from(
      'const a = 1;\nres.send(req.query.q);\nconst b = 2;\n',
      'utf8',
    ).toString('base64');

    const ghCalls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (url, init) => {
      const target = String(url);
      const method = (init?.method ?? 'GET').toUpperCase();
      ghCalls.push(`${method} ${target}`);

      if (method === 'GET' && target.endsWith('/git/ref/heads/main')) {
        return new Response(JSON.stringify({ object: { sha: 'base-sha-111' } }), { status: 200 });
      }
      if (method === 'GET' && target.includes('/contents/src/app.ts')) {
        return new Response(
          JSON.stringify({ content: fileContentBase64, encoding: 'base64', sha: 'blob-sha-222' }),
          { status: 200 },
        );
      }
      if (method === 'POST' && target.endsWith('/git/refs')) {
        return new Response(JSON.stringify({ ref: 'refs/heads/releaseshield/fix' }), { status: 201 });
      }
      if (method === 'PUT' && target.includes('/contents/src/app.ts')) {
        return new Response(JSON.stringify({ commit: { sha: 'pr-head-sha-333' } }), { status: 200 });
      }
      if (method === 'POST' && target.endsWith('/pulls')) {
        return new Response(
          JSON.stringify({ number: 42, html_url: 'https://github.com/acme/demo-app/pull/42' }),
          { status: 201 },
        );
      }
      if (method === 'GET' && target.endsWith('/commits/pr-head-sha-333/check-runs')) {
        return new Response(
          JSON.stringify({
            total_count: 1,
            check_runs: [
              {
                name: 'releaseshield-scan',
                status: 'completed',
                conclusion: 'success',
                html_url: 'https://github.com/acme/demo-app/actions/runs/999',
              },
            ],
          }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${target}`);
    });

    const pr = await createPullRequestForPatch('user-writer', 'patch-pr-1', { fetchFn: fetchMock });
    expect(pr.already_exists).toBe(false);
    expect(pr.pr_number).toBe(42);
    expect(pr.pr_url).toBe('https://github.com/acme/demo-app/pull/42');
    expect(pr.pr_head_sha).toBe('pr-head-sha-333');
    expect(pr.verification_status).toBe('pending_ci');
    expect(clientQueries.some((q) => q.includes('INSERT INTO validation_runs'))).toBe(true);
    expect(clientQueries.some((q) => q.includes('INSERT INTO remediation_events'))).toBe(true);

    // Simulate stored PR columns for status polling
    patchRow.pr_number = 42;
    patchRow.pr_url = pr.pr_url;
    patchRow.pr_branch = pr.pr_branch;
    patchRow.pr_head_sha = 'pr-head-sha-333';

    const statusRes = await getCloudVerificationStatus('user-writer', 'patch-pr-1', {
      fetchFn: fetchMock,
    });
    expect(statusRes.sandbox_mode).toBe('github_actions');
    expect(statusRes.verification_status).toBe('verified_safe');
    expect(statusRes.check_runs).toHaveLength(1);
    expect(poolQueries.some((q) => q.sql.includes('UPDATE remediation_patches SET verification_status'))).toBe(
      true,
    );
  });
});
