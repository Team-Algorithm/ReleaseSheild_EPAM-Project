import { z } from 'zod';

export const startScanBodySchema = z.object({
  default_branch: z.string().min(1).max(255).optional(),
  commit_message: z.string().max(4000).optional(),
  is_private: z.boolean().optional(),
  is_org: z.boolean().optional(),
});

export type StartScanInput = z.infer<typeof startScanBodySchema>;

export const incomingOccurrenceSchema = z.object({
  file_path: z.string().min(1),
  start_line: z.number().int().nullable().optional(),
  end_line: z.number().int().nullable().optional(),
  start_col: z.number().int().nullable().optional(),
  end_col: z.number().int().nullable().optional(),
  start_column: z.number().int().nullable().optional(),
  end_column: z.number().int().nullable().optional(),
  severity: z.enum(['high', 'medium', 'low']).catch('medium'),
  title: z.string().min(1),
  message: z.string().nullable().optional(),
  description: z.string().nullable().optional(),
  code_fingerprint: z.string().nullable().optional(),
  fingerprint: z.string().nullable().optional(),
  cross_scan_fingerprint: z.string().nullable().optional(),
  evidence: z.string().nullable().optional(),
  author_name: z.string().max(255).nullable().optional(),
  author_email: z.string().max(255).nullable().optional(),
  tools: z.array(z.string().min(1)).min(1),
});

export const incomingIssueSchema = z.object({
  normalized_rule_id: z.string().min(1),
  severity: z.enum(['high', 'medium', 'low']).catch('medium'),
  title: z.string().optional(),
  description: z.string().optional(),
  occurrences: z.array(incomingOccurrenceSchema),
});

export const completeScanBodySchema = z.object({
  issues: z.array(incomingIssueSchema),
});

export type CompleteScanInput = z.infer<typeof completeScanBodySchema>;

export const failScanBodySchema = z.object({
  error_message: z.string().max(4000).optional(),
});

export type FailScanInput = z.infer<typeof failScanBodySchema>;
