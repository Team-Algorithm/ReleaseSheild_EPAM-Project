import type { NextFunction, Request, Response } from 'express';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { env } from '../config/env.js';

const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';
const GITHUB_JWKS = createRemoteJWKSet(
  new URL('https://token.actions.githubusercontent.com/.well-known/jwks'),
);

function parseBranchFromRef(ref: unknown): string {
  if (typeof ref !== 'string' || !ref) return 'unknown';
  if (ref.startsWith('refs/heads/')) return ref.slice('refs/heads/'.length);
  if (ref.startsWith('refs/tags/')) return ref.slice('refs/tags/'.length);
  return ref;
}

/**
 * Verifies GitHub Actions OIDC JWT tokens on CI ingestion endpoints.
 * Ensures scan uploads can only originate from a real GitHub Actions runner.
 */
export async function requireGitHubOIDC(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing GitHub OIDC Bearer token' });
    return;
  }

  const token = authHeader.slice(7);

  try {
    const { payload } = await jwtVerify(token, GITHUB_JWKS, {
      issuer: GITHUB_OIDC_ISSUER,
      audience: env.OIDC_AUDIENCE,
    });

    const repoFull = typeof payload.repository === 'string' ? payload.repository : '';
    const [ownerName = '', repoName = ''] = repoFull.split('/');
    const githubRepoId = Number(payload.repository_id);
    const ownerId = Number(payload.repository_owner_id);

    if (!Number.isFinite(githubRepoId) || !ownerName || !repoName) {
      res.status(401).json({ error: 'OIDC token missing required repository claims' });
      return;
    }

    const githubRunId = typeof payload.run_id === 'string' ? payload.run_id : '';
    const runUrl = githubRunId
      ? `https://github.com/${ownerName}/${repoName}/actions/runs/${githubRunId}`
      : '';

    req.oidc = {
      githubRepoId,
      githubOrgId: Number.isFinite(ownerId) ? ownerId : null,
      ownerName,
      repoName,
      branchName: parseBranchFromRef(payload.ref),
      commitHash: typeof payload.sha === 'string' ? payload.sha : '',
      pushedBy: typeof payload.actor === 'string' ? payload.actor : '',
      githubRunId,
      runUrl,
    };

    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired GitHub OIDC token' });
  }
}
