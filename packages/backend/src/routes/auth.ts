import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { env } from '../config/env.js';
import { pool } from '../db/pool.js';
import { requireUser } from '../middleware/requireUser.js';
import {
  exchangeCodeForGitHubToken,
  upsertUserAndMembershipsFromGitHub,
} from '../services/githubOAuth.js';
import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  signSessionToken,
} from '../utils/jwt.js';

const OAUTH_STATE_COOKIE = 'rs_oauth_state';

export const authRouter = Router();

authRouter.get('/github', (_req, res) => {
  if (!env.GITHUB_CLIENT_ID) {
    res.status(500).json({ error: 'GitHub OAuth is not configured on the server' });
    return;
  }

  const state = randomBytes(16).toString('hex');
  res.cookie(OAUTH_STATE_COOKIE, state, {
    httpOnly: true,
    secure: env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 10 * 60 * 1000,
  });

  const params = new URLSearchParams({
    client_id: env.GITHUB_CLIENT_ID,
    redirect_uri: env.GITHUB_CALLBACK_URL,
    scope: 'read:user user:email read:org repo',
    state,
  });

  res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
});

authRouter.get('/github/callback', async (req, res, next) => {
  try {
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const expectedState = req.cookies?.[OAUTH_STATE_COOKIE] as string | undefined;

    res.clearCookie(OAUTH_STATE_COOKIE);

    if (!code || !state || !expectedState || state !== expectedState) {
      res.status(400).json({ error: 'Invalid OAuth state or missing authorization code' });
      return;
    }

    const githubToken = await exchangeCodeForGitHubToken(code);
    const sessionUser = await upsertUserAndMembershipsFromGitHub(githubToken);
    const jwt = await signSessionToken(sessionUser);

    const sessionCookieOptions = {
      httpOnly: true,
      secure: env.NODE_ENV === 'production',
      sameSite: (env.NODE_ENV === 'production' ? 'none' : 'lax') as 'none' | 'lax',
    };

    res.cookie(SESSION_COOKIE_NAME, jwt, {
      ...sessionCookieOptions,
      maxAge: SESSION_TTL_SECONDS * 1000,
    });

    res.redirect(`${env.FRONTEND_URL}/dashboard`);
  } catch (err) {
    next(err);
  }
});

authRouter.get('/me', requireUser, async (req, res, next) => {
  try {
    const userId = req.user!.userId;

    const userResult = await pool.query(
      `SELECT user_id, github_user_id, username, name, email, avatar_url, created_at
       FROM users
       WHERE user_id = $1`,
      [userId],
    );

    if (userResult.rowCount === 0) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    const orgsResult = await pool.query(
      `SELECT o.organisation_id, o.github_org_id, o.name, m.role, m.synced_at
       FROM org_memberships m
       JOIN organizations o ON o.organisation_id = m.organisation_id
       WHERE m.user_id = $1
       ORDER BY o.name ASC`,
      [userId],
    );

    res.json({
      user: userResult.rows[0],
      organizations: orgsResult.rows,
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', (_req, res) => {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: env.NODE_ENV === 'production',
    sameSite: env.NODE_ENV === 'production' ? 'none' : 'lax',
  });
  res.json({ ok: true });
});
