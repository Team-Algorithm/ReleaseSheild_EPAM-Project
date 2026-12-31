import { Router } from 'express';
import { z } from 'zod';
import { requireOrgOwner } from '../middleware/requireOrgOwner.js';
import { requireUser } from '../middleware/requireUser.js';
import {
  getOrgIssuesByDeveloper,
  getOrgOverview,
} from '../services/orgOverview.js';

const devIssuesQuerySchema = z.object({
  severity: z.enum(['high', 'medium', 'low']).optional(),
  repositoryId: z.string().uuid().optional(),
});

export const orgsRouter = Router();

orgsRouter.get('/:orgId/overview', requireUser, requireOrgOwner, async (req, res, next) => {
  try {
    const orgId = String(req.params.orgId);
    const overview = await getOrgOverview(orgId);
    if (!overview) {
      res.status(404).json({ error: 'Organization not found' });
      return;
    }

    res.json(overview);
  } catch (err) {
    next(err);
  }
});

orgsRouter.get(
  '/:orgId/issues-by-developer',
  requireUser,
  requireOrgOwner,
  async (req, res, next) => {
    try {
      const parsed = devIssuesQuerySchema.safeParse(req.query);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid query parameters', details: parsed.error.flatten() });
        return;
      }

      const orgId = String(req.params.orgId);
      const result = await getOrgIssuesByDeveloper(orgId, parsed.data);
      res.json(result);
    } catch (err) {
      next(err);
    }
  },
);
