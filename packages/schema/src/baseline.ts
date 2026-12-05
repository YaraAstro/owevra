import { z } from 'zod';
import { BrowserName, Environment, Viewport } from './config.js';
import { Sha256Hex } from './run.js';

export const MaskRect = z
  .object({
    x: z.number().int().min(0),
    y: z.number().int().min(0),
    width: z.number().int().min(1),
    height: z.number().int().min(1),
    label: z.string().min(1).optional(),
  })
  .strict();
export type MaskRect = z.infer<typeof MaskRect>;

export const MaskConfig = z
  .object({
    selectors: z.array(z.string().min(1)).default([]),
    regions: z.array(MaskRect).default([]),
    reason: z.string().min(1).optional(),
  })
  .strict();
export type MaskConfig = z.infer<typeof MaskConfig>;

export const BaselineApprovalStatus = z.enum([
  'pending',
  'approved',
  'rejected',
]);
export type BaselineApprovalStatus = z.infer<typeof BaselineApprovalStatus>;

export const BaselineApprovalEvent = z
  .object({
    action: z.enum(['approved', 'rejected']),
    actor: z.string().min(1),
    timestamp: z.string().datetime(),
    reason: z.string().min(1),
    captureHash: Sha256Hex,
    previousHash: Sha256Hex.optional(),
  })
  .strict();
export type BaselineApprovalEvent = z.infer<typeof BaselineApprovalEvent>;

export const BaselineApprovalMetadata = z
  .object({
    status: BaselineApprovalStatus,
    approvedBy: z.string().min(1).optional(),
    approvedAt: z.string().datetime().optional(),
    rejectedBy: z.string().min(1).optional(),
    rejectedAt: z.string().datetime().optional(),
    reason: z.string().min(1).optional(),
    history: z.array(BaselineApprovalEvent),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.status === 'approved') {
      if (!val.approvedBy) {
        ctx.addIssue({
          code: 'custom',
          path: ['approvedBy'],
          message: 'Approved baseline requires approvedBy',
        });
      }
      if (!val.approvedAt) {
        ctx.addIssue({
          code: 'custom',
          path: ['approvedAt'],
          message: 'Approved baseline requires approvedAt',
        });
      }
    }
    if (val.status === 'rejected') {
      if (!val.rejectedBy) {
        ctx.addIssue({
          code: 'custom',
          path: ['rejectedBy'],
          message: 'Rejected baseline requires rejectedBy',
        });
      }
      if (!val.rejectedAt) {
        ctx.addIssue({
          code: 'custom',
          path: ['rejectedAt'],
          message: 'Rejected baseline requires rejectedAt',
        });
      }
    }
  });
export type BaselineApprovalMetadata = z.infer<typeof BaselineApprovalMetadata>;

export const VisualBaseline = z
  .object({
    baselineId: z.string().min(1),
    approvedRunId: z.string().min(1),
    target: z.string().min(1),
    scenario: z.string().min(1),
    state: z.string().min(1),
    browser: BrowserName,
    browserVersion: z.string().min(1),
    ruleVersion: z.string().min(1).default('1.0.0'),
    viewport: Viewport,
    scale: z.number().positive(),
    environment: Environment,
    locale: z.string().min(1).default('en-US'),
    timezoneId: z.string().min(1).default('UTC'),
    maskConfig: MaskConfig,
    captureHash: Sha256Hex,
    evidenceId: z.string().min(1).optional(),
    relativeKey: z.string().min(1).optional(),
    autoPromoted: z.literal(false).default(false),
    approval: BaselineApprovalMetadata,
  })
  .strict();
export type VisualBaseline = z.infer<typeof VisualBaseline>;
