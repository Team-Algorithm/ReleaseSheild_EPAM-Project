import { Router } from 'express';
import { z } from 'zod';
import { requireUser } from '../middleware/requireUser.js';
import {
  listUserReposWithRecentScans,
  syncUserRepoPermissions,
} from '../services/githubRepoSync.js';

const querySchema = z.object({
  sync: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
  limit: z.coerce.number().int().min(1).max(10).default(5),
});

export const reposRouter = Router();

reposRouter.get('/', requireUser, async (req, res, next) => {
  try {
    const parsed = querySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid query parameters', details: parsed.error.flatten() });
      return;
    }

    const repositories = await listUserReposWithRecentScans(req.user!.userId, {
      forceSync: parsed.data.sync,
      scansPerBranch: parsed.data.limit,
    });

    res.json({ repositories });
  } catch (err) {
    next(err);
  }
});

reposRouter.post('/sync', requireUser, async (req, res, next) => {
  try {
    await syncUserRepoPermissions(req.user!.userId, true);
    const repositories = await listUserReposWithRecentScans(req.user!.userId, {
      forceSync: false,
    });
    res.json({ repositories });
  } catch (err) {
    next(err);
  }
});
