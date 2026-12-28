import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import { pool } from '../db/pool.js';

const uuidSchema = z.string().uuid();

/**
 * Ensures the authenticated user is a verified GitHub Organization Owner
 * (`role = 'owner'`) for the requested :orgId.
 */
export async function requireOrgOwner(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const userId = req.user?.userId;
  if (!userId) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  const orgParsed = uuidSchema.safeParse(req.params.orgId);
  if (!orgParsed.success) {
    res.status(400).json({ error: 'Invalid orgId UUID' });
    return;
  }

  try {
    const result = await pool.query<{ role: string }>(
      `SELECT role
       FROM org_memberships
       WHERE user_id = $1 AND organisation_id = $2`,
      [userId, orgParsed.data],
    );

    if ((result.rowCount ?? 0) === 0 || result.rows[0].role !== 'owner') {
      res.status(403).json({
        error: 'Forbidden: Organization owner access required',
      });
      return;
    }

    next();
  } catch (err) {
    next(err);
  }
}
