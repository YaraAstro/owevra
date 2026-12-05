import type {
  ApprovedPageTarget,
  OpenApprovedPageResult,
  PageSnapshot,
  BrowserSessionScope,
} from '@owerva/browser';
import type { CrawlLedgerSnapshot } from '@owerva/crawler';
import type {
  AuditConfig,
  AuditResult,
  Environment,
  Evidence,
  EvidenceKind,
  VisualBaseline,
} from '@owerva/schema';
import type {
  BudgetTracker,
  ConstrainedFetchResult,
  RequestCategory,
  ScopePolicy,
} from '@owerva/scope';

export type AuditorFetchResult =
  | ConstrainedFetchResult
  | {
      readonly outcome: 'completed';
      readonly status: number;
      readonly headers: Record<string, string | string[] | undefined>;
      readonly body: Buffer;
      readonly finalUrl: string;
      readonly redirectsFollowed: number;
      readonly egressValidation: 'broker';
    };

export interface PlannedCheck {
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly targetId: string;
  readonly environment: Environment;
}

export interface RecordEvidenceInput {
  readonly kind: EvidenceKind;
  readonly mime: string;
  readonly content: Buffer | string;
  readonly relativeKey?: string;
  readonly hint?: string;
  readonly source: string;
  readonly sourceVersion: string;
}

export interface ObservedPageEntry {
  readonly url: string;
  readonly finalUrl: string;
  readonly environment: Environment;
  readonly snapshot: PageSnapshot;
  readonly evidenceIds: readonly string[];
}

export interface SharedObservations {
  readonly pages: ObservedPageEntry[];
  crawlLedger?: CrawlLedgerSnapshot;
}

export interface AuditorContext {
  readonly runId: string;
  readonly config: Readonly<AuditConfig>;
  readonly targetUrl: string;
  readonly policy: ScopePolicy;
  readonly budget: BudgetTracker;
  readonly observations: SharedObservations;
  readonly browserSessionScope?: BrowserSessionScope;
  readonly visualBaseline?: { readonly metadata: VisualBaseline; readonly image: Buffer };
  fetch(
    url: string,
    options?: {
      category?: RequestCategory;
      method?: string;
      headers?: Record<string, string>;
      maxResponseBytes?: number;
    },
  ): Promise<AuditorFetchResult>;
  openPage(
    target: string | ApprovedPageTarget,
    signal?: AbortSignal,
  ): Promise<OpenApprovedPageResult>;
  recordEvidence(input: RecordEvidenceInput): Promise<Evidence>;
  registerResourceCleanup(cleanup: () => Promise<void> | void): void;
}

export interface Auditor {
  readonly id: string;
  readonly version: string;
  /** May analyze saved observations after network/page budgets are exhausted. */
  readonly canAnalyzeAfterBudgetExhaustion?: boolean;
  plan(context: AuditorContext): Promise<PlannedCheck[]> | PlannedCheck[];
  run(context: AuditorContext, signal: AbortSignal): Promise<AuditResult>;
}

const STUB_RULE_ID = 'fixture.reachability-stub';
const STUB_RULE_VERSION = '1.0.0';

function defaultEnvironment(config: Readonly<AuditConfig>): Environment {
  const browser = config.browsers[0] ?? 'chromium';
  const viewport = config.viewports[0] ?? { width: 375, height: 812 };
  return { browser, viewport };
}

/**
 * Fixture-only stub auditor for T12 runner verification.
 * Executes a single constrained GET against the fixture target URL.
 * Must not be presented as real website quality coverage.
 */
export function createFixtureStubAuditor(): Auditor {
  return {
    id: 'fixture-stub',
    version: '1.0.0',

    plan(context) {
      return [
        {
          ruleId: STUB_RULE_ID,
          ruleVersion: STUB_RULE_VERSION,
          targetId: context.targetUrl,
          environment: defaultEnvironment(context.config),
        },
      ];
    },

    async run(context, signal) {
      const env = defaultEnvironment(context.config);

      if (context.config.scope.mode !== 'fixture') {
        return {
          runId: context.runId,
          results: [
            {
              ruleId: STUB_RULE_ID,
              ruleVersion: STUB_RULE_VERSION,
              targetId: context.targetUrl,
              outcome: 'not-tested',
              evidenceIds: [],
              reason: 'Fixture stub auditor only runs in fixture mode',
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: STUB_RULE_ID,
              environment: env,
              planned: true,
              outcome: 'not-tested',
              reason: 'Fixture stub auditor only runs in fixture mode',
            },
          ],
          artifacts: [],
        };
      }

      if (signal.aborted) {
        return {
          runId: context.runId,
          results: [
            {
              ruleId: STUB_RULE_ID,
              ruleVersion: STUB_RULE_VERSION,
              targetId: context.targetUrl,
              outcome: 'not-tested',
              evidenceIds: [],
              reason: 'Cancelled before fixture stub execution',
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: STUB_RULE_ID,
              environment: env,
              planned: true,
              outcome: 'not-tested',
              reason: 'Cancelled before fixture stub execution',
            },
          ],
          artifacts: [],
        };
      }

      const fetched = await context.fetch(context.targetUrl, {
        category: 'navigation',
      });

      if (fetched.outcome !== 'completed') {
        return {
          runId: context.runId,
          results: [
            {
              ruleId: STUB_RULE_ID,
              ruleVersion: STUB_RULE_VERSION,
              targetId: context.targetUrl,
              outcome: fetched.outcome,
              evidenceIds: [],
              reason: fetched.reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: STUB_RULE_ID,
              environment: env,
              planned: true,
              outcome: fetched.outcome,
              reason: fetched.reason,
            },
          ],
          artifacts: [],
        };
      }

      const evidence = await context.recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify({
          url: fetched.finalUrl,
          status: fetched.status,
          bytes: fetched.body.byteLength,
        }),
        relativeKey: 'evidence/fixture-stub-response.json',
        source: 'fixture-stub',
        sourceVersion: STUB_RULE_VERSION,
      });

      const okStatus = fetched.status >= 200 && fetched.status < 400;
      const outcome = okStatus ? 'passed' : 'failed';

      return {
        runId: context.runId,
        results: [
          {
            ruleId: STUB_RULE_ID,
            ruleVersion: STUB_RULE_VERSION,
            targetId: context.targetUrl,
            outcome,
            evidenceIds: [evidence.id],
            ...(okStatus
              ? {}
              : { reason: `Unexpected HTTP status ${fetched.status}` }),
          },
        ],
        findings: okStatus
          ? []
          : [
              {
                observationId: `obs-${context.runId}-stub-http`,
                ruleId: STUB_RULE_ID,
                ruleVersion: STUB_RULE_VERSION,
                targetId: context.targetUrl,
                location: { url: fetched.finalUrl },
                environment: env,
                severity: 'high',
                confidence: 'high',
                verification: 'verified',
                lifecycle: 'open',
                evidenceIds: [evidence.id],
                expected: 'HTTP 2xx/3xx response from fixture target',
                actual: `Received HTTP ${fetched.status}`,
                remediation: 'Verify fixture route exists and returns 2xx/3xx',
              },
            ],
        coverage: [
          {
            targetId: context.targetUrl,
            ruleId: STUB_RULE_ID,
            environment: env,
            planned: true,
            outcome,
            ...(okStatus
              ? {}
              : { reason: `Unexpected HTTP status ${fetched.status}` }),
          },
        ],
        artifacts: [evidence],
      };
    },
  };
}
