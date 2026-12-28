import { SignJWT, jwtVerify } from 'jose';
import { env } from '../config/env.js';
import type { SessionUser } from '../types/auth.js';

const getJwtSecret = (): Uint8Array => new TextEncoder().encode(env.JWT_SECRET);

export const SESSION_COOKIE_NAME = 'rs_session';
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

export async function signSessionToken(user: SessionUser): Promise<string> {
  return new SignJWT({
    githubUserId: user.githubUserId,
    username: user.username,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(user.userId)
    .setIssuedAt()
    .setExpirationTime(`${SESSION_TTL_SECONDS}s`)
    .sign(getJwtSecret());
}

export async function verifySessionToken(token: string): Promise<SessionUser> {
  const { payload } = await jwtVerify(token, getJwtSecret(), {
    algorithms: ['HS256'],
  });

  if (
    typeof payload.sub !== 'string' ||
    typeof payload.githubUserId !== 'number' ||
    typeof payload.username !== 'string'
  ) {
    throw new Error('Malformed session token');
  }

  return {
    userId: payload.sub,
    githubUserId: payload.githubUserId,
    username: payload.username,
  };
}
