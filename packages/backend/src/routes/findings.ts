import { Router } from 'express';
import { z } from 'zod';
import { requireUser } from '../middleware/requireUser.js';
import {
  FindingsAccessError,
  getScanFindingsForUser,
} from '../services/findingsService.js';
import {
  RemediationServiceError,
  approvePatch,
  createPullRequestForPatch,
  generateAiSuggestionForOccurrence,
  getCachedAiSuggestion,
  getCloudVerificationStatus,
} from '../services/remediationService.js';

const uuidParamSchema = z.string().uuid();

const findingsQuerySchema = z.object({
  severity: z.enum(['high', 'medium', 'low']).optional(),
  status: z.enum(['open', 'resolved', 'unresolved']).optional(),
  tool: z.string().min(1).max(50).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});

const aiSuggestionQuerySchema = z.object({
  generate: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
  mode: z.enum(['cloud', 'local', 'mock']).optional(),
  force: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
});

const aiSuggestionBodySchema = z.object({
  mode: z.enum(['cloud', 'local', 'mock']).optional(),
  fallbackToLocal: z.boolean().optional(),
  force: z.boolean().optional(),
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

findingsRouter.get('/findings/:occurrenceId/ai-suggestion', requireUser, async (req, res, next) => {
  try {
    const idParsed = uuidParamSchema.safeParse(req.params.occurrenceId);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid occurrenceId UUID' });
      return;
    }

    const queryParsed = aiSuggestionQuerySchema.safeParse(req.query);
    if (!queryParsed.success) {
      res.status(400).json({ error: 'Invalid query parameters', details: queryParsed.error.flatten() });
      return;
    }

    const result = queryParsed.data.generate
      ? await generateAiSuggestionForOccurrence(req.user!.userId, idParsed.data, {
          mode: queryParsed.data.mode,
          force: queryParsed.data.force,
        })
      : await getCachedAiSuggestion(req.user!.userId, idParsed.data);

    res.json(result);
  } catch (err) {
    if (err instanceof RemediationServiceError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    next(err);
  }
});

findingsRouter.post('/findings/:occurrenceId/ai-suggestion', requireUser, async (req, res, next) => {
  try {
    const idParsed = uuidParamSchema.safeParse(req.params.occurrenceId);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid occurrenceId UUID' });
      return;
    }

    const bodyParsed = aiSuggestionBodySchema.safeParse(req.body ?? {});
    if (!bodyParsed.success) {
      res.status(400).json({ error: 'Invalid request body', details: bodyParsed.error.flatten() });
      return;
    }

    const result = await generateAiSuggestionForOccurrence(
      req.user!.userId,
      idParsed.data,
      bodyParsed.data,
    );

    res.status(result.cached ? 200 : 201).json(result);
  } catch (err) {
    if (err instanceof RemediationServiceError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    next(err);
  }
});

findingsRouter.post('/patches/:patchId/approve', requireUser, async (req, res, next) => {
  try {
    const idParsed = uuidParamSchema.safeParse(req.params.patchId);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid patchId UUID' });
      return;
    }

    const result = await approvePatch(req.user!.userId, idParsed.data);
    res.json(result);
  } catch (err) {
    if (err instanceof RemediationServiceError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    next(err);
  }
});

findingsRouter.post('/patches/:patchId/create-pr', requireUser, async (req, res, next) => {
  try {
    const idParsed = uuidParamSchema.safeParse(req.params.patchId);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid patchId UUID' });
      return;
    }

    const bodyParsed = z.object({ draft: z.boolean().optional() }).safeParse(req.body ?? {});
    if (!bodyParsed.success) {
      res.status(400).json({ error: 'Invalid request body', details: bodyParsed.error.flatten() });
      return;
    }

    const result = await createPullRequestForPatch(
      req.user!.userId,
      idParsed.data,
      bodyParsed.data,
    );
    res.status(result.already_exists ? 200 : 201).json(result);
  } catch (err) {
    if (err instanceof RemediationServiceError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    next(err);
  }
});

findingsRouter.get('/patches/:patchId/verify-status', requireUser, async (req, res, next) => {
  try {
    const idParsed = uuidParamSchema.safeParse(req.params.patchId);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid patchId UUID' });
      return;
    }

    const result = await getCloudVerificationStatus(req.user!.userId, idParsed.data);
    res.json(result);
  } catch (err) {
    if (err instanceof RemediationServiceError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    next(err);
  }
});
