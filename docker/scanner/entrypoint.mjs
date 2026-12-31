import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import * as path from 'node:path';

const WORKSPACE = process.env.WORKSPACE_DIR || '/workspace';
const API_URL = (process.env.RELEASESHIELD_API_URL || '').replace(/\/+$/, '');
const OIDC_TOKEN = process.env.OIDC_TOKEN || '';
const SCAN_TOOLS = process.env.SCAN_TOOLS || 'all';
const FAIL_ON = (process.env.FAIL_ON_SEVERITY || 'none').toLowerCase();

const CANDIDATE_OUTPUT_PATHS = [
  '/app/packages/core/src/cross_tool_deduplication/deduplicated_unique_issue_and_occurrences.json',
  '/app/packages/core/dist/cross_tool_deduplication/deduplicated_unique_issue_and_occurrences.json',
];

function configureGitSafeDirectory() {
  try {
    execFileSync('git', ['config', '--global', '--add', 'safe.directory', WORKSPACE], {
      stdio: 'ignore',
    });
  } catch {
    // Non-fatal if git config fails
  }
}

async function apiPost(pathname, body) {
  const res = await fetch(`${API_URL}${pathname}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${OIDC_TOKEN}`,
    },
    body: JSON.stringify(body),
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`POST ${pathname} failed (${res.status}): ${text}`);
  }
  return text ? JSON.parse(text) : {};
}

function findDeduplicatedOutputPath() {
  for (const p of CANDIDATE_OUTPUT_PATHS) {
    if (existsSync(p)) return p;
  }
  return null;
}

function shouldFailPolicy(issues, failOn) {
  if (failOn === 'none') return false;

  const rank = { low: 1, medium: 2, high: 3 };
  const threshold = rank[failOn] ?? 99;

  for (const issue of issues) {
    for (const occ of issue.occurrences || []) {
      const occRank = rank[occ.severity] ?? 0;
      if (occRank >= threshold) return true;
    }
  }
  return false;
}

async function main() {
  configureGitSafeDirectory();

  const uploadEnabled = Boolean(API_URL && OIDC_TOKEN);
  let scanId = null;

  if (uploadEnabled) {
    const startRes = await apiPost('/api/v1/scans/start', {
      default_branch: process.env.DEFAULT_BRANCH || 'main',
      commit_message: process.env.COMMIT_MESSAGE || undefined,
      is_private: process.env.IS_PRIVATE === 'true',
      is_org: process.env.IS_ORG === 'true',
    });
    scanId = startRes.scan_id;
    console.log(`Registered scan_id=${scanId}`);
  } else {
    console.log('RELEASESHIELD_API_URL or OIDC_TOKEN not set; running in offline scan mode.');
  }

  try {
    const cliResult = spawnSync(
      'node',
      [
        '/app/packages/cli/dist/index.js',
        'scan',
        path.resolve(WORKSPACE),
        '--tools',
        SCAN_TOOLS,
        '--json',
      ],
      { stdio: 'inherit', env: process.env },
    );

    const outputPath = findDeduplicatedOutputPath();
    if (!outputPath) {
      throw new Error(
        `Scanner finished (exit=${cliResult.status}) but deduplicated output file was not found.`,
      );
    }

    const payload = JSON.parse(readFileSync(outputPath, 'utf8'));
    const issues = Array.isArray(payload.issues) ? payload.issues : [];

    if (uploadEnabled && scanId) {
      const completeRes = await apiPost(`/api/v1/scans/${scanId}/complete`, { issues });
      console.log('Uploaded scan results:', JSON.stringify(completeRes));
    }

    if (shouldFailPolicy(issues, FAIL_ON)) {
      console.error(`Policy check failed: findings met FAIL_ON_SEVERITY=${FAIL_ON}`);
      process.exit(1);
    }

    console.log(`Scan completed cleanly (FAIL_ON_SEVERITY=${FAIL_ON}).`);
    process.exit(0);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error('ReleaseShield scanner error:', message);

    if (uploadEnabled && scanId) {
      try {
        await apiPost(`/api/v1/scans/${scanId}/fail`, { error_message: message });
      } catch (failErr) {
        console.error('Failed to report scan failure:', failErr);
      }
    }

    process.exit(1);
  }
}

main();
