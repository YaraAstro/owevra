import {
  executeJourney,
  EXPERIENCE_RULE_VERSION,
  RULE_JOURNEY_STEP,
  validateJourneyPlan,
} from "@owerva/auditor-experience";
import type { AuditResult, Environment } from "@owerva/schema";
import type { Auditor, AuditorContext } from "./auditor.js";

function environment(context: AuditorContext): Environment {
  return {
    browser: context.config.browsers[0] ?? "chromium",
    viewport: context.config.viewports[0] ?? { width: 375, height: 812 },
  };
}

function unavailable(context: AuditorContext, reason: string): AuditResult {
  const journeys = context.config.journeys ?? [];
  const ids =
    journeys.length > 0
      ? journeys.map((journey) => journey.id)
      : ["not-configured"];
  const checks = ids.map((id) => ({
    ruleId: `${RULE_JOURNEY_STEP}.${id}`,
    targetId: context.targetUrl,
  }));
  return {
    runId: context.runId,
    results: checks.map((check) => ({
      ...check,
      ruleVersion: EXPERIENCE_RULE_VERSION,
      outcome: "not-tested" as const,
      evidenceIds: [],
      reason,
    })),
    findings: [],
    coverage: checks.map((check) => ({
      ...check,
      environment: environment(context),
      planned: true,
      outcome: "not-tested" as const,
      reason,
    })),
    artifacts: [],
  };
}

/** Executes configured read-only journeys under the runner's scope and budget. */
export function createExperienceAuditor(): Auditor {
  return {
    id: "experience",
    version: EXPERIENCE_RULE_VERSION,
    plan(context) {
      const journeys = context.config.journeys ?? [];
      for (const journey of journeys) {
        validateJourneyPlan(journey, {
          policy: context.policy,
          baseUrl: context.targetUrl,
          allowWriteActions: false,
        });
      }
      return (
        journeys.length > 0
          ? journeys.map((journey) => journey.id)
          : ["not-configured"]
      ).map((id) => ({
        ruleId: `${RULE_JOURNEY_STEP}.${id}`,
        ruleVersion: EXPERIENCE_RULE_VERSION,
        targetId: context.targetUrl,
        environment: environment(context),
      }));
    },
    async run(context, signal) {
      const journeys = context.config.journeys ?? [];
      if (journeys.length === 0) {
        return unavailable(context, "No journey definitions were configured");
      }
      if (!context.browserSessionScope) {
        return unavailable(context, "Approved browser session is unavailable");
      }
      const results: AuditResult["results"][number][] = [];
      const findings: AuditResult["findings"][number][] = [];
      const coverage: AuditResult["coverage"][number][] = [];
      const artifacts: AuditResult["artifacts"][number][] = [];
      for (const journey of journeys) {
        const output = await executeJourney({
          runId: context.runId,
          baseUrl: context.targetUrl,
          journey,
          scope: context.browserSessionScope,
          environment: environment(context),
          allowWriteActions: false,
          recordTrace: false,
          includeScreenReaderChecklist: true,
          recordEvidence: context.recordEvidence,
          signal,
        });
        results.push(...output.results);
        findings.push(...output.findings);
        coverage.push(...output.coverage);
        artifacts.push(...output.artifacts);
      }
      return { runId: context.runId, results, findings, coverage, artifacts };
    },
  };
}
