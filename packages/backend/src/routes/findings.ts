import { Router } from 'express';
import { z } from 'zod';
import { requireUser } from '../middleware/requireUser.js';
import {
  FindingsAccessError,
  getScanFindingsForUser,
} from '../services/findingsService.js';

const uuidParamSchema = z.string().uuid();

const findingsQuerySchema = z.object({
  severity: z.enum(['high', 'medium', 'low']).optional(),
  status: z.enum(['open', 'resolved', 'unresolved']).optional(),
  tool: z.string().min(1).max(50).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});

export const findingsRouter = Router();

findingsRouter.get('/scans/:scanId/findings', requireUser, async (req, res, next) => {
  try {
    const scanIdParsed = uuidParamSchema.safeParse(req.params.scanId);
    if (!scanIdParsed.success) {
      res.status(400).json({ error: 'Invalid scanId UUID' });
      return;
    }

    const queryParsed = findingsQuerySchema.safeParse(req.query);
    if (!queryParsed.success) {
      res.status(400).json({ error: 'Invalid query parameters', details: queryParsed.error.flatten() });
      return;
    }

    const result = await getScanFindingsForUser(
      req.user!.userId,
      scanIdParsed.data,
      queryParsed.data,
    );

    res.json(result);
  } catch (err) {
    if (err instanceof FindingsAccessError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    next(err);
  }
});

findingsRouter.get('/findings/:occurrenceId/ai-suggestion', requireUser, (req, res) => {
  const idParsed = uuidParamSchema.safeParse(req.params.occurrenceId);
  if (!idParsed.success) {
    res.status(400).json({ error: 'Invalid occurrenceId UUID' });
    return;
  }

  res.status(501).json({
    status: 'not_implemented',
    occurrence_id: idParsed.data,
    message: 'AI suggestions endpoint is reserved for future implementation',
  });
});
