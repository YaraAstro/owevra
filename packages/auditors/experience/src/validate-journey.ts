import { parseDocument } from 'yaml';
import {
  JourneyDefinition,
  WRITE_JOURNEY_ACTIONS,
  type JourneyLocator,
  type JourneyStep,
} from '@owerva/schema';
import { evaluateScopePolicy, type ScopePolicy } from '@owerva/scope';

const MAX_JOURNEY_YAML_BYTES = 128 * 1024;
const MAX_YAML_ALIASES = 25;
const RAW_SCRIPT_PATTERN =
  /(?:^\s*javascript:|<\s*script\b|\beval\s*\(|\bnew\s+Function\s*\()/i;

export class JourneyValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JourneyValidationError';
  }
}

export interface ValidatedJourneyStep {
  readonly stepId: string;
  readonly index: number;
  readonly step: JourneyStep;
  readonly expected: string;
  readonly impact: 'read-only' | 'state-changing';
  readonly resolvedUrl?: string;
}

export interface ValidatedJourneyPlan {
  readonly journey: JourneyDefinition;
  readonly baseUrl: string;
  readonly steps: readonly ValidatedJourneyStep[];
}

export function loadJourneyFromYaml(yamlContent: string): JourneyDefinition {
  if (Buffer.byteLength(yamlContent, 'utf8') > MAX_JOURNEY_YAML_BYTES) {
    throw new JourneyValidationError(
      `Journey YAML exceeds maximum size of ${MAX_JOURNEY_YAML_BYTES} bytes`,
    );
  }
  const doc = parseDocument(yamlContent, {
    uniqueKeys: true,
  });
  if (doc.errors.length > 0) {
    throw new JourneyValidationError(
      `Invalid journey YAML: ${doc.errors[0]!.message}`,
    );
  }
  const parsed = doc.toJS({ maxAliasCount: MAX_YAML_ALIASES });
  const result = JourneyDefinition.safeParse(parsed);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new JourneyValidationError(
      `Invalid journey schema: ${issue?.path.join('.') || 'root'} ${issue?.message ?? 'validation failed'}`,
    );
  }
  return result.data;
}

function assertNoRawScript(value: string, fieldName: string): void {
  if (RAW_SCRIPT_PATTERN.test(value)) {
    throw new JourneyValidationError(
      `Rejected potentially unsafe raw script content in '${fieldName}'`,
    );
  }
}

function validateLocator(locator: JourneyLocator): void {
  if ('role' in locator) {
    assertNoRawScript(locator.role, 'locator.role');
    if (locator.name !== undefined) {
      assertNoRawScript(locator.name, 'locator.name');
    }
  } else if ('testId' in locator) {
    assertNoRawScript(locator.testId, 'locator.testId');
  } else if ('label' in locator) {
    assertNoRawScript(locator.label, 'locator.label');
  } else {
    assertNoRawScript(locator.text, 'locator.text');
  }
}

function describeLocator(locator: JourneyLocator): string {
  if ('role' in locator) {
    return locator.name
      ? `role=${locator.role}[name="${locator.name}"]`
      : `role=${locator.role}`;
  }
  if ('testId' in locator) return `testId="${locator.testId}"`;
  if ('label' in locator) return `label="${locator.label}"`;
  return `text="${locator.text}"`;
}

function defaultExpectedForStep(step: JourneyStep): string {
  if (step.expected) return step.expected;
  switch (step.action) {
    case 'navigate':
      return `Navigate to ${step.path} within approved scope`;
    case 'click':
      return `Click ${describeLocator(step.locator)}`;
    case 'press':
      return `Press key '${step.key}'`;
    case 'assert-visible':
      return `Element ${describeLocator(step.locator)} is visible`;
    case 'assert-hidden':
      return `Element ${describeLocator(step.locator)} is hidden`;
    case 'assert-text':
      return `Element ${describeLocator(step.locator)} contains text "${step.text}"`;
    case 'assert-focus':
      return `Element ${describeLocator(step.locator)} has keyboard focus`;
    case 'capture':
      return `Capture screenshot '${step.label ?? 'checkpoint'}'`;
    case 'wait':
      return `Wait ${step.durationMs} ms for page scripts`;
    case 'wait-for-load':
      return 'Wait for the browser load state';
    case 'axe-check':
      return `Run stateful axe-core accessibility check '${step.label ?? 'state'}'`;
    case 'fill':
      return `Fill ${describeLocator(step.locator)}`;
    case 'select':
      return `Select option in ${describeLocator(step.locator)}`;
  }
}

export interface ValidateJourneyPlanOptions {
  readonly policy: ScopePolicy;
  readonly baseUrl: string;
  readonly allowWriteActions?: boolean;
}

/**
 * Validates every journey step, expected outcome, target scope, and write impact
 * before launching a browser. Rejects unknown actions, raw scripts, out-of-scope
 * navigations, and unauthorized write actions.
 */
export function validateJourneyPlan(
  rawJourney: unknown,
  options: ValidateJourneyPlanOptions,
): ValidatedJourneyPlan {
  const parsed = JourneyDefinition.safeParse(rawJourney);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new JourneyValidationError(
      `Invalid journey contract: ${issue?.path.join('.') || 'root'} ${issue?.message ?? 'validation failed'}`,
    );
  }

  const journey = parsed.data;
  const { policy, baseUrl, allowWriteActions = false } = options;
  const baseCheck = evaluateScopePolicy(policy, baseUrl);
  if (!baseCheck.allowed) {
    throw new JourneyValidationError(
      `Journey baseUrl rejected by scope policy: ${baseCheck.reason}`,
    );
  }

  const writeAuthorized =
    allowWriteActions &&
    (policy.mode === 'fixture' || policy.mode === 'staging');

  if (journey.requiresStagingAuthorization && !writeAuthorized) {
    throw new JourneyValidationError(
      `Journey '${journey.id}' requires explicit staging/fixture authorization`,
    );
  }

  const validatedSteps: ValidatedJourneyStep[] = [];
  const seenStepIds = new Set<string>();

  for (let idx = 0; idx < journey.steps.length; idx += 1) {
    const step = journey.steps[idx]!;
    const stepId = step.id ?? `${journey.id}-step-${idx + 1}`;
    if (seenStepIds.has(stepId)) {
      throw new JourneyValidationError(`Duplicate journey step ID '${stepId}'`);
    }
    seenStepIds.add(stepId);

    const isWrite = WRITE_JOURNEY_ACTIONS.has(step.action);
    if (isWrite && !writeAuthorized) {
      throw new JourneyValidationError(
        `Write action '${step.action}' at step '${stepId}' is only permitted in explicitly authorized fixture/staging scenarios`,
      );
    }

    let resolvedUrl: string | undefined;
    if (step.action === 'navigate') {
      assertNoRawScript(step.path, `${stepId}.path`);
      try {
        resolvedUrl = new URL(step.path, baseCheck.normalized).toString();
      } catch {
        throw new JourneyValidationError(
          `Malformed navigation path '${step.path}' at step '${stepId}'`,
        );
      }
      const navDecision = evaluateScopePolicy(policy, resolvedUrl);
      if (!navDecision.allowed) {
        throw new JourneyValidationError(
          `Navigation at step '${stepId}' rejected by scope policy: ${navDecision.reason}`,
        );
      }
      resolvedUrl = navDecision.normalized;
    } else if ('locator' in step && step.locator) {
      validateLocator(step.locator);
    }

    if (step.action === 'assert-text') {
      assertNoRawScript(step.text, `${stepId}.text`);
    }
    if (step.action === 'fill' || step.action === 'select') {
      assertNoRawScript(step.value, `${stepId}.value`);
    }

    validatedSteps.push({
      stepId,
      index: idx,
      step,
      expected: defaultExpectedForStep(step),
      impact: isWrite ? 'state-changing' : 'read-only',
      ...(resolvedUrl !== undefined ? { resolvedUrl } : {}),
    });
  }

  return {
    journey,
    baseUrl: baseCheck.normalized,
    steps: validatedSteps,
  };
}
