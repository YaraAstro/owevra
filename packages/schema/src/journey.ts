import { z } from 'zod';

export const JOURNEY_SCHEMA_VERSION = 1 as const;

export const RoleLocator = z
  .object({
    role: z.string().min(1),
    name: z.string().min(1).optional(),
    exact: z.boolean().optional(),
  })
  .strict();

export const TestIdLocator = z
  .object({
    testId: z.string().min(1),
  })
  .strict();

export const LabelLocator = z
  .object({
    label: z.string().min(1),
  })
  .strict();

export const TextLocator = z
  .object({
    text: z.string().min(1),
    exact: z.boolean().optional(),
  })
  .strict();

export const JourneyLocator = z.union([
  RoleLocator,
  TestIdLocator,
  LabelLocator,
  TextLocator,
]);
export type JourneyLocator = z.infer<typeof JourneyLocator>;

const StepBaseFields = {
  id: z.string().min(1).optional(),
  expected: z.string().min(1).optional(),
  timeoutMs: z.number().int().min(100).max(30_000).optional(),
};

const NavigateStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('navigate'),
    path: z.string().min(1),
  })
  .strict();

const ClickStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('click'),
    locator: JourneyLocator,
  })
  .strict();

const PressStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('press'),
    key: z.string().min(1),
    locator: JourneyLocator.optional(),
  })
  .strict();

const AssertVisibleStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('assert-visible'),
    locator: JourneyLocator,
  })
  .strict();

const AssertHiddenStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('assert-hidden'),
    locator: JourneyLocator,
  })
  .strict();

const AssertTextStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('assert-text'),
    locator: JourneyLocator,
    text: z.string(),
    exact: z.boolean().optional(),
  })
  .strict();

const AssertFocusStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('assert-focus'),
    locator: JourneyLocator,
  })
  .strict();

const CaptureStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('capture'),
    label: z.string().min(1).optional(),
    fullPage: z.boolean().optional(),
  })
  .strict();

const WaitStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('wait'),
    durationMs: z.number().int().min(1).max(3_000),
  })
  .strict();

const WaitForLoadStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('wait-for-load'),
  })
  .strict();

const AxeCheckStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('axe-check'),
    label: z.string().min(1).optional(),
  })
  .strict();

const FillStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('fill'),
    locator: JourneyLocator,
    value: z.string(),
  })
  .strict();

const SelectStep = z
  .object({
    ...StepBaseFields,
    action: z.literal('select'),
    locator: JourneyLocator,
    value: z.string(),
  })
  .strict();

export const JourneyStep = z.discriminatedUnion('action', [
  NavigateStep,
  ClickStep,
  PressStep,
  AssertVisibleStep,
  AssertHiddenStep,
  AssertTextStep,
  AssertFocusStep,
  CaptureStep,
  WaitStep,
  WaitForLoadStep,
  AxeCheckStep,
  FillStep,
  SelectStep,
]);
export type JourneyStep = z.infer<typeof JourneyStep>;

export const READ_ONLY_JOURNEY_ACTIONS = new Set<JourneyStep['action']>([
  'navigate',
  'click',
  'press',
  'assert-visible',
  'assert-hidden',
  'assert-text',
  'assert-focus',
  'capture',
  'wait',
  'wait-for-load',
  'axe-check',
]);

export const WRITE_JOURNEY_ACTIONS = new Set<JourneyStep['action']>([
  'fill',
  'select',
]);

export const JourneyDefinition = z
  .object({
    version: z.literal(JOURNEY_SCHEMA_VERSION),
    id: z.string().min(1),
    description: z.string().min(1).optional(),
    requiresStagingAuthorization: z.boolean().optional(),
    steps: z.array(JourneyStep).min(1),
  })
  .strict();
export type JourneyDefinition = z.infer<typeof JourneyDefinition>;
