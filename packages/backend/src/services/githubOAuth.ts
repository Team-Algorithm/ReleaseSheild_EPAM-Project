import { env } from '../config/env.js';
import { pool } from '../db/pool.js';
import { encryptToken } from '../utils/crypto.js';
import type { SessionUser } from '../types/auth.js';

interface GitHubUserResponse {
  id: number;
  login: string;
  name: string | null;
  email: string | null;
  avatar_url: string | null;
}

interface GitHubEmailResponse {
  email: string;
  primary: boolean;
  verified: boolean;
}

interface GitHubOrgMembershipResponse {
  state: string;
  role: 'admin' | 'member';
  organization: {
    id: number;
    login: string;
  };
}

async function githubFetch<T>(url: string, accessToken: string): Promise<T> {
  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'ReleaseShield-Backend',
    },
  });

  if (!response.ok) {
    throw new Error(`GitHub API error (${response.status}) on ${url}`);
  }

  return (await response.json()) as T;
}

export async function exchangeCodeForGitHubToken(code: string): Promise<string> {
  const response = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: env.GITHUB_CALLBACK_URL,
    }),
  });

  if (!response.ok) {
    throw new Error(`Failed to exchange OAuth code (${response.status})`);
  }

  const data = (await response.json()) as { access_token?: string; error?: string };
  if (!data.access_token) {
    throw new Error(data.error ?? 'Missing access_token in GitHub OAuth response');
  }

  return data.access_token;
}

export async function upsertUserAndMembershipsFromGitHub(
  accessToken: string,
): Promise<SessionUser> {
  const ghUser = await githubFetch<GitHubUserResponse>('https://api.github.com/user', accessToken);

  let primaryEmail = ghUser.email;
  if (!primaryEmail) {
    try {
      const emails = await githubFetch<GitHubEmailResponse[]>(
        'https://api.github.com/user/emails',
        accessToken,
      );
      primaryEmail =
        emails.find((e) => e.primary && e.verified)?.email ??
        emails.find((e) => e.verified)?.email ??
        null;
    } catch {
      primaryEmail = null;
    }
  }

  let memberships: GitHubOrgMembershipResponse[] = [];
  try {
    memberships = await githubFetch<GitHubOrgMembershipResponse[]>(
      'https://api.github.com/user/memberships/orgs?state=active',
      accessToken,
    );
  } catch {
    memberships = [];
  }

  const encryptedToken = encryptToken(accessToken);
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const userResult = await client.query<{ user_id: string }>(
      `INSERT INTO users (github_user_id, username, name, email, avatar_url, encrypted_github_token)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (github_user_id)
       DO UPDATE SET
         username = EXCLUDED.username,
         name = EXCLUDED.name,
         email = COALESCE(EXCLUDED.email, users.email),
         avatar_url = EXCLUDED.avatar_url,
         encrypted_github_token = EXCLUDED.encrypted_github_token
       RETURNING user_id`,
      [ghUser.id, ghUser.login, ghUser.name, primaryEmail, ghUser.avatar_url, encryptedToken],
    );

    const userId = userResult.rows[0].user_id;

    for (const m of memberships) {
      if (m.state !== 'active') continue;

      const orgResult = await client.query<{ organisation_id: string }>(
        `INSERT INTO organizations (github_org_id, name)
         VALUES ($1, $2)
         ON CONFLICT (github_org_id)
         DO UPDATE SET name = EXCLUDED.name
         RETURNING organisation_id`,
        [m.organization.id, m.organization.login],
      );

      const organisationId = orgResult.rows[0].organisation_id;
      const mappedRole = m.role === 'admin' ? 'owner' : 'member';

      await client.query(
        `INSERT INTO org_memberships (user_id, organisation_id, role, synced_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (user_id, organisation_id)
         DO UPDATE SET role = EXCLUDED.role, synced_at = NOW()`,
        [userId, organisationId, mappedRole],
      );
    }

    await client.query('COMMIT');

    return {
      userId,
      githubUserId: ghUser.id,
      username: ghUser.login,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
