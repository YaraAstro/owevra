import {
  PRIVACY_RULE_VERSION,
  RULE_PRIVACY_COOKIE_ATTRIBUTES,
  RULE_PRIVACY_DESTINATION_POLICY,
  RULE_PRIVACY_PRE_CONSENT_TRACKING,
  runPrivacyAudit,
} from '@owerva/auditor-privacy';
import type { CoverageEntry, TestResult } from '@owerva/schema';
import type { Auditor } from './auditor.js';

const RULES = [
  RULE_PRIVACY_PRE_CONSENT_TRACKING,
  RULE_PRIVACY_DESTINATION_POLICY,
  RULE_PRIVACY_COOKIE_ATTRIBUTES,
] as const;

export function createPrivacyAuditor(): Auditor {
  return {
    id: 'privacy',
    version: PRIVACY_RULE_VERSION,
    plan(context) {
      const environment = {
        browser: context.config.browsers[0] ?? 'chromium',
        viewport: context.config.viewports[0] ?? { width: 375, height: 812 },
      };
      return RULES.map((ruleId) => ({
        ruleId, ruleVersion: PRIVACY_RULE_VERSION, targetId: context.targetUrl, environment,
      }));
    },
    async run(context, signal) {
      const environment = {
        browser: context.config.browsers[0] ?? 'chromium',
        viewport: context.config.viewports[0] ?? { width: 375, height: 812 },
      };
      const privacy = context.config.privacyConsent;
      if (!privacy || (context.config.scope.mode !== 'fixture' && privacy.journey.triggerActionSelector)) {
        const reason = !privacy
          ? 'Consent controls and destination policy were not supplied; consent states cannot be tested'
          : 'Live consent scan does not allow a secondary trigger action';
        return {
          runId: context.runId,
          results: RULES.map((ruleId): TestResult => ({
            ruleId, ruleVersion: PRIVACY_RULE_VERSION, targetId: context.targetUrl,
            outcome: 'not-tested', evidenceIds: [], reason,
          })),
          findings: [],
          coverage: RULES.map((ruleId): CoverageEntry => ({
            targetId: context.targetUrl, ruleId, environment,
            planned: true, outcome: 'not-tested', reason,
          })),
          artifacts: [],
        };
      }
      const output = await runPrivacyAudit({
        runId: context.runId,
        targetUrl: context.targetUrl,
        scope: context.browserSessionScope ?? { policy: context.policy, budget: context.budget },
        environment,
        consentPolicy: privacy.policy,
        journey: privacy.journey,
        recordEvidence: (input) => context.recordEvidence(input),
        signal,
      });
      return {
        runId: context.runId,
        results: [...output.results],
        findings: [...output.findings],
        coverage: [...output.coverage],
        artifacts: [...output.artifacts],
      };
    },
  };
}
