import {
  ApprovalMode,
  AuditConfig,
  type ApprovalLimits,
  type ApprovalRecord,
  type ApprovalSnapshot,
} from "@owerva/schema";
import {
  evaluateApproval,
  isPublicProfileNonIntrusive,
  parseAndValidateUrl,
  type ApprovalDenialCode,
} from "@owerva/scope";
import { stringify as stringifyYaml, parse as parseYaml } from "yaml";
import { z } from "zod";

export type ZapProfileName =
  "fixture-passive" | "passive-observation" | "active-approved";

const SAFE_REPORT_FILE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\.json$/;

export const TranslateZapPlanInputSchema = z
  .object({
    config: AuditConfig,
    approval: z.unknown(),
    requestedMode: ApprovalMode.default("passive"),
    profileOverride: z
      .enum(["fixture-passive", "passive-observation", "active-approved"])
      .optional(),
    requestedTestAccountRef: z.string().min(1).optional(),
    deeperScanningEnabled: z.boolean().optional(),
    requiresExternalEgress: z.boolean().optional(),
    passiveHarImport: z.boolean().optional(),
    reportDir: z.string().min(1),
    reportFile: z.string().min(1).default("zap-report.json"),
    now: z.union([z.date(), z.string()]).optional(),
  })
  .strict();

export interface TranslateZapPlanInput {
  readonly config: AuditConfig;
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly requestedMode?: ApprovalMode;
  readonly profileOverride?: ZapProfileName;
  readonly requestedTestAccountRef?: string;
  readonly deeperScanningEnabled?: boolean;
  readonly requiresExternalEgress?: boolean;
  readonly passiveHarImport?: boolean;
  readonly requestedLimits?: {
    readonly maxRequestsPerSecond?: number;
    readonly maxRequests?: number;
    readonly maxDurationMs?: number;
    readonly maxPages?: number;
    readonly maxBytes?: number;
  };
  readonly reportDir: string;
  readonly reportFile?: string;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly now?: Date | string;
}

const ZapPassiveScanConfigJobSchema = z
  .object({
    type: z.literal("passiveScan-config"),
    parameters: z
      .object({
        maxAlertsPerRule: z.number().int().min(1).max(25),
        scanOnlyInScope: z.literal(true),
        enableTags: z.literal(false),
      })
      .strict(),
  })
  .strict();

const ZapSpiderJobSchema = z
  .object({
    type: z.literal("spider"),
    parameters: z
      .object({
        context: z.string().min(1),
        url: z.string().url(),
        maxDuration: z.number().int().min(1).max(30),
        maxDepth: z.number().int().min(0).max(2),
        maxChildren: z.number().int().min(1).max(50),
        acceptCookies: z.literal(false),
        handleODataParametersVisited: z.literal(false),
        threadCount: z.literal(1),
      })
      .strict(),
  })
  .strict();

const ZapPassiveScanWaitJobSchema = z
  .object({
    type: z.literal("passiveScan-wait"),
    parameters: z
      .object({
        maxDuration: z.number().int().min(1).max(30),
      })
      .strict(),
  })
  .strict();

const ZapHarImportJobSchema = z
  .object({
    type: z.literal("import"),
    parameters: z
      .object({
        type: z.literal("har"),
        fileName: z.string().min(1),
      })
      .strict(),
  })
  .strict();

const ZapActiveScanJobSchema = z
  .object({
    type: z.literal("activeScan"),
    parameters: z
      .object({
        context: z.string().min(1),
        url: z.string().url(),
        maxRuleDurationInMins: z.number().int().min(1).max(5),
        maxScanDurationInMins: z.number().int().min(1).max(30),
        threadPerHost: z.literal(1),
        delayInMs: z.number().int().min(50).max(10_000),
        handleAntiCSRFTokens: z.literal(false),
      })
      .strict(),
  })
  .strict();

const ZapReportJobSchema = z
  .object({
    type: z.literal("report"),
    parameters: z
      .object({
        template: z.literal("traditional-json-plus"),
        reportDir: z.string().min(1),
        reportFile: z.string().regex(SAFE_REPORT_FILE_RE),
        reportTitle: z.string().min(1),
        reportDescription: z.string().min(1),
        displayReport: z.literal(false),
      })
      .strict(),
  })
  .strict();

export const ZapAutomationJobSchema = z.discriminatedUnion("type", [
  ZapPassiveScanConfigJobSchema,
  ZapSpiderJobSchema,
  ZapHarImportJobSchema,
  ZapPassiveScanWaitJobSchema,
  ZapActiveScanJobSchema,
  ZapReportJobSchema,
]);

export const ZapAutomationPlanSchema = z
  .object({
    env: z
      .object({
        contexts: z
          .array(
            z
              .object({
                name: z.string().min(1),
                urls: z.array(z.string().url()).min(1).max(16),
                includePaths: z.array(z.string().min(1)).min(1),
                excludePaths: z.array(z.string()),
              })
              .strict(),
          )
          .length(1),
        parameters: z
          .object({
            failOnError: z.literal(true),
            failOnWarning: z.literal(false),
            progressToStdout: z.literal(false),
          })
          .strict(),
      })
      .strict(),
    jobs: z.array(ZapAutomationJobSchema).min(4).max(5),
  })
  .strict();

export type ZapAutomationPlan = z.infer<typeof ZapAutomationPlanSchema>;

export function parseZapPlanYaml(yamlText: string): ZapAutomationPlan {
  return ZapAutomationPlanSchema.parse(parseYaml(yamlText));
}

export interface TranslatedZapPlan {
  readonly allowed: true;
  readonly profile: ZapProfileName;
  readonly mode: ApprovalMode;
  readonly activeScanIncluded: boolean;
  readonly targetUrl: string;
  readonly allowedScopeOrigins: readonly string[];
  readonly approvalId: string;
  readonly enforcedLimits: ApprovalLimits;
  readonly reportDir: string;
  readonly reportFile: string;
  readonly plan: ZapAutomationPlan;
  readonly yaml: string;
}

export interface DeniedZapPlan {
  readonly allowed: false;
  readonly code:
    ApprovalDenialCode | "INVALID_PLAN_INPUT" | "ACTIVE_MODE_DISABLED";
  readonly reason: string;
}

export type TranslateZapPlanResult = TranslatedZapPlan | DeniedZapPlan;

function escapeRegexLiteral(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function assertSafeReportPath(dir: string, file: string): void {
  const normalizedDir = dir.replace(/\\/g, "/");
  if (
    normalizedDir.split("/").includes("..") ||
    [...normalizedDir].some(
      (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127,
    )
  ) {
    throw new Error(`Unsafe reportDir '${dir}'`);
  }
  if (!SAFE_REPORT_FILE_RE.test(file)) {
    throw new Error(`Unsafe reportFile '${file}'`);
  }
}

/**
 * Translates an AuditConfig + ApprovalRecord/ApprovalSnapshot into a reviewed,
 * strictly bounded ZAP Automation Framework YAML plan.
 *
 * - Passive-only by default.
 * - Active mode is disabled in public profiles and requires explicit T30 approval +
 *   deeperScanningEnabled=true.
 * - Never accepts user-supplied YAML templates or arbitrary CLI flags.
 */
export function translateZapPlan(
  input: TranslateZapPlanInput,
): TranslateZapPlanResult {
  let parsedInput: z.infer<typeof TranslateZapPlanInputSchema>;
  try {
    parsedInput = TranslateZapPlanInputSchema.parse({
      config: input.config,
      approval: input.approval,
      requestedMode: input.requestedMode ?? "passive",
      ...(input.profileOverride !== undefined
        ? { profileOverride: input.profileOverride }
        : {}),
      ...(input.requestedTestAccountRef !== undefined
        ? { requestedTestAccountRef: input.requestedTestAccountRef }
        : {}),
      ...(input.deeperScanningEnabled !== undefined
        ? { deeperScanningEnabled: input.deeperScanningEnabled }
        : {}),
      ...(input.requiresExternalEgress !== undefined
        ? { requiresExternalEgress: input.requiresExternalEgress }
        : {}),
      ...(input.passiveHarImport !== undefined
        ? { passiveHarImport: input.passiveHarImport }
        : {}),
      reportDir: input.reportDir,
      reportFile: input.reportFile ?? "zap-report.json",
      ...(input.now !== undefined ? { now: input.now } : {}),
    });
  } catch (err) {
    return {
      allowed: false,
      code: "INVALID_PLAN_INPUT",
      reason: `Invalid ZAP plan input: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  try {
    assertSafeReportPath(parsedInput.reportDir, parsedInput.reportFile);
  } catch (err) {
    return {
      allowed: false,
      code: "INVALID_PLAN_INPUT",
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  const { config } = parsedInput;
  const requestedMode = parsedInput.requestedMode;
  const deeperScanningEnabled = parsedInput.deeperScanningEnabled ?? false;

  if (parsedInput.passiveHarImport && requestedMode !== "passive") {
    return {
      allowed: false,
      code: "ACTIVE_MODE_DISABLED",
      reason: "Recorded HAR import is available only for passive scanning",
    };
  }

  if (
    parsedInput.profileOverride === "active-approved" &&
    requestedMode !== "active-scan"
  ) {
    return {
      allowed: false,
      code: "ACTIVE_MODE_DISABLED",
      reason: 'Profile active-approved requires requestedMode="active-scan"',
    };
  }

  // Disable active mode on default/public profiles unless explicitly approved under T30 gates
  if (requestedMode === "active-scan") {
    if (!deeperScanningEnabled) {
      return {
        allowed: false,
        code: "DEEPER_SCANNING_DISABLED",
        reason:
          "ZAP active mode is disabled in public/default profiles until containment and T30 independent approval are enabled",
      };
    }
    if (
      config.scope.mode !== "fixture" &&
      isPublicProfileNonIntrusive(config) &&
      config.profile === "quick"
    ) {
      return {
        allowed: false,
        code: "ACTIVE_MODE_DISABLED",
        reason:
          "Active mode is disabled in public quick profiles; passive observations only",
      };
    }
  }

  const approvalCheck = evaluateApproval({
    approval: input.approval,
    targetUrl: config.target.baseUrl,
    environment: config.scope.mode,
    requestedMode,
    authenticated: parsedInput.requestedTestAccountRef !== undefined,
    ...(parsedInput.requestedTestAccountRef !== undefined
      ? { requestedTestAccountRef: parsedInput.requestedTestAccountRef }
      : {}),
    deeperScanningEnabled,
    ...(parsedInput.requiresExternalEgress !== undefined
      ? { requiresExternalEgress: parsedInput.requiresExternalEgress }
      : {}),
    ...(input.requestedLimits
      ? { requestedLimits: input.requestedLimits }
      : {}),
    ...(input.lookupLiveApproval
      ? { lookupLiveApproval: input.lookupLiveApproval }
      : {}),
    ...(parsedInput.now !== undefined ? { now: parsedInput.now } : {}),
  });

  if (!approvalCheck.allowed) {
    return {
      allowed: false,
      code: approvalCheck.code,
      reason: approvalCheck.reason,
    };
  }

  const effectivePaths =
    config.scope.allowedPaths ?? config.target.allowedPaths;
  const targetCheck = parseAndValidateUrl(config.target.baseUrl, {
    allowedOrigins: approvalCheck.record.allowedOrigins,
    ...(approvalCheck.record.allowedPaths
      ? { allowedPaths: approvalCheck.record.allowedPaths }
      : {}),
  });
  if (!targetCheck.allowed) {
    return {
      allowed: false,
      code: "ORIGIN_NOT_APPROVED",
      reason: targetCheck.reason,
    };
  }

  // Intersection of config allowedOrigins and approval allowedOrigins
  const approvalOriginSet = new Set(approvalCheck.record.allowedOrigins);
  const intersectedOrigins = config.scope.allowedOrigins.filter((origin) =>
    approvalOriginSet.has(origin),
  );
  if (intersectedOrigins.length === 0) {
    return {
      allowed: false,
      code: "ORIGIN_NOT_APPROVED",
      reason:
        "No intersection between config.scope.allowedOrigins and approval.allowedOrigins",
    };
  }

  const intersectedPaths =
    approvalCheck.record.allowedPaths && effectivePaths
      ? effectivePaths.filter((p) =>
          approvalCheck.record.allowedPaths!.some(
            (ap) => p.startsWith(ap) || ap.startsWith(p),
          ),
        )
      : (approvalCheck.record.allowedPaths ?? effectivePaths);

  const includePaths: string[] = [];
  for (const origin of intersectedOrigins) {
    if (intersectedPaths && intersectedPaths.length > 0) {
      for (const prefix of intersectedPaths) {
        includePaths.push(
          `^${escapeRegexLiteral(origin)}${escapeRegexLiteral(prefix)}.*`,
        );
      }
    } else {
      includePaths.push(`^${escapeRegexLiteral(origin)}(?:/.*)?$`);
    }
  }

  const effectiveDurationMs = Math.min(
    config.scope.maxDurationMs,
    approvalCheck.enforcedLimits.maxDurationMs,
  );
  const maxDurationMinutes = Math.max(
    1,
    Math.min(30, Math.ceil(effectiveDurationMs / 60_000)),
  );
  // Bounded passive crawl depth (never automatic aggressive exploration)
  const boundedDepth =
    config.scope.maxPages <= 1 ? 0 : Math.min(config.scope.maxDepth, 2);
  const boundedChildren = Math.max(
    1,
    Math.min(
      config.scope.maxPages,
      approvalCheck.enforcedLimits.maxPages ?? config.scope.maxPages,
      50,
    ),
  );

  const includeActiveScan =
    requestedMode === "active-scan" && deeperScanningEnabled;

  const profile: ZapProfileName = includeActiveScan
    ? "active-approved"
    : config.scope.mode === "fixture"
      ? "fixture-passive"
      : "passive-observation";

  const contextName =
    config.scope.mode === "fixture"
      ? "owerva-fixture-passive"
      : `owerva-${profile}`;

  const delayInMs = Math.max(
    50,
    Math.min(
      10_000,
      Math.ceil(
        1_000 / Math.max(1, approvalCheck.enforcedLimits.maxRequestsPerSecond),
      ),
    ),
  );

  const jobs: ZapAutomationPlan["jobs"] = [
    {
      type: "passiveScan-config",
      parameters: {
        maxAlertsPerRule: 10,
        scanOnlyInScope: true,
        enableTags: false,
      },
    },
    parsedInput.passiveHarImport
      ? {
          type: "import",
          parameters: {
            type: "har",
            fileName: `${parsedInput.reportDir.replace(/\\/g, "/")}/input.har`,
          },
        }
      : {
          type: "spider",
          parameters: {
            context: contextName,
            url: targetCheck.normalized,
            maxDuration: maxDurationMinutes,
            maxDepth: boundedDepth,
            maxChildren: boundedChildren,
            acceptCookies: false,
            handleODataParametersVisited: false,
            threadCount: 1,
          },
        },
    {
      type: "passiveScan-wait",
      parameters: {
        maxDuration: maxDurationMinutes,
      },
    },
  ];

  if (includeActiveScan) {
    jobs.push({
      type: "activeScan",
      parameters: {
        context: contextName,
        url: targetCheck.normalized,
        maxRuleDurationInMins: Math.min(2, maxDurationMinutes),
        maxScanDurationInMins: maxDurationMinutes,
        threadPerHost: 1,
        delayInMs,
        handleAntiCSRFTokens: false,
      },
    });
  }

  jobs.push({
    type: "report",
    parameters: {
      template: "traditional-json-plus",
      reportDir: parsedInput.reportDir.replace(/\\/g, "/"),
      reportFile: parsedInput.reportFile,
      reportTitle: `Owerva ZAP Report (${profile})`,
      reportDescription: includeActiveScan
        ? "Approved bounded ZAP scan generated via Owerva profile translation."
        : "Passive-only ZAP observation generated via Owerva profile translation.",
      displayReport: false,
    },
  });

  const plan = ZapAutomationPlanSchema.parse({
    env: {
      contexts: [
        {
          name: contextName,
          urls: [targetCheck.normalized],
          includePaths,
          excludePaths: [".*/logout.*", ".*/signout.*", ".*/auth/revoke.*"],
        },
      ],
      parameters: {
        failOnError: true,
        failOnWarning: false,
        progressToStdout: false,
      },
    },
    jobs,
  });

  const yaml = stringifyYaml(plan, { indent: 2 });
  // Re-parse generated YAML and validate strictly to guarantee no template/injection artifacts
  const roundTripped = parseZapPlanYaml(yaml);

  return {
    allowed: true,
    profile,
    mode: requestedMode,
    activeScanIncluded: includeActiveScan,
    targetUrl: targetCheck.normalized,
    allowedScopeOrigins: intersectedOrigins,
    approvalId: approvalCheck.approvalId,
    enforcedLimits: approvalCheck.enforcedLimits,
    reportDir: parsedInput.reportDir,
    reportFile: parsedInput.reportFile,
    plan: roundTripped,
    yaml,
  };
}

export interface TestsslPlanResult {
  readonly allowed: true;
  readonly targetHostPort: string;
  readonly targetUrl: string;
  readonly approvalId: string;
  readonly enforcedLimits: ApprovalLimits;
}

export interface DeniedTestsslPlan {
  readonly allowed: false;
  readonly code:
    ApprovalDenialCode | "INAPPLICABLE_NON_HTTPS" | "INVALID_PLAN_INPUT";
  readonly reason: string;
}

/**
 * Validates target and approval before invoking optional testssl.sh TLS diagnostics.
 * Plain HTTP targets are marked inapplicable (never probed as TLS).
 */
export function translateTestsslPlan(input: {
  readonly config: AuditConfig;
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly requiresExternalEgress?: boolean;
  readonly deeperScanningEnabled?: boolean;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly now?: Date | string;
}): TestsslPlanResult | DeniedTestsslPlan {
  let parsedConfig: AuditConfig;
  try {
    parsedConfig = AuditConfig.parse(input.config);
  } catch (err) {
    return {
      allowed: false,
      code: "INVALID_PLAN_INPUT",
      reason: `Invalid config: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(parsedConfig.target.baseUrl);
  } catch {
    return {
      allowed: false,
      code: "INVALID_PLAN_INPUT",
      reason: `Invalid target URL '${parsedConfig.target.baseUrl}'`,
    };
  }

  if (parsedUrl.protocol !== "https:") {
    return {
      allowed: false,
      code: "INAPPLICABLE_NON_HTTPS",
      reason: `TLS diagnostics (testssl.sh) are inapplicable to plain '${parsedUrl.protocol}' target`,
    };
  }

  const approvalCheck = evaluateApproval({
    approval: input.approval,
    targetUrl: parsedConfig.target.baseUrl,
    environment: parsedConfig.scope.mode,
    requestedMode: "passive",
    deeperScanningEnabled: input.deeperScanningEnabled ?? false,
    ...(input.requiresExternalEgress !== undefined
      ? { requiresExternalEgress: input.requiresExternalEgress }
      : {}),
    ...(input.lookupLiveApproval
      ? { lookupLiveApproval: input.lookupLiveApproval }
      : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
  });

  if (!approvalCheck.allowed) {
    return {
      allowed: false,
      code: approvalCheck.code,
      reason: approvalCheck.reason,
    };
  }

  const port = parsedUrl.port || "443";
  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
  if (!/^[a-zA-Z0-9.:-]+$/.test(hostname) || !/^\d+$/.test(port)) {
    return {
      allowed: false,
      code: "INVALID_PLAN_INPUT",
      reason: `Unsafe TLS target host/port '${hostname}:${port}'`,
    };
  }

  return {
    allowed: true,
    targetHostPort: `${hostname}:${port}`,
    targetUrl: parsedUrl.toString(),
    approvalId: approvalCheck.approvalId,
    enforcedLimits: approvalCheck.enforcedLimits,
  };
}
