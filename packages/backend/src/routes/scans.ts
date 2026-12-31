import { Router } from 'express';
import { z } from 'zod';
import { requireGitHubOIDC } from '../middleware/requireGitHubOIDC.js';
import {
  ScanIngestionError,
  completeScan,
  failScan,
  startScan,
} from '../services/scanIngestion.js';
import {
  completeScanBodySchema,
  failScanBodySchema,
  startScanBodySchema,
} from '../types/scans.js';

const uuidParamSchema = z.string().uuid();

export const scansRouter = Router();

scansRouter.post('/start', requireGitHubOIDC, async (req, res, next) => {
  try {
    const parsed = startScanBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid request body', details: parsed.error.flatten() });
      return;
    }

    const result = await startScan(req.oidc!, parsed.data);
    res.status(201).json(result);
  } catch (err) {
    if (err instanceof ScanIngestionError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    next(err);
  }
});

scansRouter.post('/:scanId/complete', requireGitHubOIDC, async (req, res, next) => {
  try {
    const scanIdParsed = uuidParamSchema.safeParse(req.params.scanId);
    if (!scanIdParsed.success) {
      res.status(400).json({ error: 'Invalid scanId UUID' });
      return;
    }

    const parsed = completeScanBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid scan payload', details: parsed.error.flatten() });
      return;
    }

    const result = await completeScan(scanIdParsed.data, req.oidc!, parsed.data);
    res.json(result);
  } catch (err) {
    if (err instanceof ScanIngestionError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    next(err);
  }
});

scansRouter.post('/:scanId/fail', requireGitHubOIDC, async (req, res, next) => {
  try {
    const scanIdParsed = uuidParamSchema.safeParse(req.params.scanId);
    if (!scanIdParsed.success) {
      res.status(400).json({ error: 'Invalid scanId UUID' });
      return;
    }

    const parsed = failScanBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid request body', details: parsed.error.flatten() });
      return;
    }

    const result = await failScan(scanIdParsed.data, req.oidc!, parsed.data.error_message);
    res.json(result);
  } catch (err) {
    if (err instanceof ScanIngestionError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    next(err);
  }
});
