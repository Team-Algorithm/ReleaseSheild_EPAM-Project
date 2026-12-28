import type { NextFunction, Request, Response } from 'express';
import { SESSION_COOKIE_NAME, verifySessionToken } from '../utils/jwt.js';

/**
 * Authenticates frontend/dashboard requests via HttpOnly session cookie
 * (with optional Authorization: Bearer fallback for API testing).
 */
export async function requireUser(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  const authHeader = req.headers.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : undefined;
  const token = cookieToken ?? bearerToken;

  if (!token) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  try {
    req.user = await verifySessionToken(token);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session' });
  }
}
