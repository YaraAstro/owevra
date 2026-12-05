import { randomBytes } from "node:crypto";
import { createHash } from "node:crypto";
import { chmod, mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { openApprovedPage, type BrowserLauncher, type BrokerFetch } from "@owerva/browser";
import { saveConfigSnapshot, type ResolvedConfig } from "@owerva/config";
import { EvidenceStore } from "@owerva/evidence";
import {
  AuditResult,
  AuditRun,
  RunEvent,
  type ApprovalMode,
  type ApprovalRecord,
  type ApprovalSnapshot,
  type PlannedMatrix,
  type RunStage,
  type VisualBaseline,
} from "@owerva/schema";
import {
  BudgetTracker,
  constrainedFetch,
  createApprovalSnapshot,
  createScopePolicy,
  evaluateApproval,
  evaluateScopePolicy,
  type DnsResolver,
  type PinnedTransport,
  type ScopePolicyOptions,
} from "@owerva/scope";
import {
  type Auditor,
  type AuditorContext,
  type RecordEvidenceInput,
} from "./auditor.js";
import { brokerScopedFetch } from "./broker-fetch.js";
import { executeAuditPlan } from "./execute.js";
import { computeExitCode, type ExitCode } from "./exit-codes.js";
import { ConfigValidationError, TOOL_VERSION } from "./meta.js";
import {
  AUDITOR_ALLOWLIST,
  createAuditPlan,
  selectAllowedAuditors,
} from "./plan.js";
import {
  assertNoPayloadSecrets,
  WorkerSecretBroker,
  type SecretProvider,
} from "./secrets.js";

export { AUDITOR_ALLOWLIST, ConfigValidationError, TOOL_VERSION };

export interface RunAuditOptions {
  readonly resolvedConfig: ResolvedConfig;
  readonly auditors?: readonly Auditor[];
  readonly artifactsRoot?: string;
  readonly signal?: AbortSignal;
  readonly auditorTimeoutMs?: number;
  readonly concurrency?: number;
  readonly scopePolicyOptions?: ScopePolicyOptions;
  readonly approval?: ApprovalRecord | ApprovalSnapshot;
  readonly requestedMode?: ApprovalMode;
  readonly requestedTestAccountRef?: string;
  readonly deeperScanningEnabled?: boolean;
  readonly allowAuthenticatedCapture?: boolean;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly secretProvider?: SecretProvider;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
  readonly brokerFetch?: BrokerFetch;
  readonly visualBaseline?: { readonly metadata: VisualBaseline; readonly image: Buffer };
  readonly browserLauncher?: BrowserLauncher;
  readonly onEvent?: (event: RunEvent) => void;
}

export interface RunAuditOutput {
  readonly run: AuditRun;
  readonly result: AuditResult;
  readonly events: readonly RunEvent[];
  readonly exitCode: ExitCode;
  readonly artifactDir: string;
  readonly isStubCoverageOnly: boolean;
}

async function writeAtomicFile(
  targetPath: string,
  content: string | Buffer,
): Promise<void> {
  const dir = path.dirname(targetPath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tempPath = `${targetPath}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  await writeFile(tempPath, content, { mode: 0o600 });
  await rename(tempPath, targetPath);
  try {
    await chmod(targetPath, 0o600);
  } catch {
    // Non-POSIX filesystems ignore POSIX permission bits
  }
}

function generateRunId(): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return `run-${stamp}-${randomBytes(4).toString("hex")}`;
}

export async function runAudit(
  options: RunAuditOptions,
): Promise<RunAuditOutput> {
  const {
    resolvedConfig,
    artifactsRoot = path.resolve("artifacts"),
    auditorTimeoutMs,
    concurrency,
    scopePolicyOptions,
    resolver,
    transport,
    brokerFetch,
    browserLauncher,
    onEvent,
  } = options;
  const config = resolvedConfig.config;

  if (options.visualBaseline) {
    if (options.visualBaseline.metadata.approval.status !== 'approved' ||
        options.visualBaseline.metadata.autoPromoted !== false ||
        createHash('sha256').update(options.visualBaseline.image).digest('hex') !== options.visualBaseline.metadata.captureHash) {
      throw new ConfigValidationError('Visual baseline must be explicitly approved and match its image hash');
    }
  }

  // Step 1: Validate scope, approval, secret boundaries, and deadline before scheduling anything
  assertNoPayloadSecrets(config, "config");

  const requestedMode: ApprovalMode = options.requestedMode ?? "passive";
  const requiresApproval =
    options.approval !== undefined ||
    config.scope.mode !== "fixture" ||
    requestedMode !== "passive" ||
    options.requestedTestAccountRef !== undefined;

  if (requiresApproval) {
    const schedulingCheck = evaluateApproval({
      approval: options.approval,
      targetUrl: config.target.baseUrl,
      environment: config.scope.mode,
      requestedMode,
      authenticated: options.requestedTestAccountRef !== undefined,
      ...(options.requestedTestAccountRef !== undefined
        ? { requestedTestAccountRef: options.requestedTestAccountRef }
        : {}),
      deeperScanningEnabled: options.deeperScanningEnabled ?? false,
      requestedLimits: {
        maxRequests: config.scope.maxRequests,
        maxDurationMs: config.scope.maxDurationMs,
      },
      ...(options.lookupLiveApproval
        ? { lookupLiveApproval: options.lookupLiveApproval }
        : {}),
    });
    if (!schedulingCheck.allowed) {
      throw new ConfigValidationError(
        `Approval check failed before scheduling (${schedulingCheck.code}): ${schedulingCheck.reason}`,
      );
    }
  }

  const policy = createScopePolicy(config, scopePolicyOptions);
  const targetCheck = evaluateScopePolicy(policy, config.target.baseUrl);
  if (!policy || !targetCheck.allowed) {
    throw new ConfigValidationError(
      targetCheck.allowed
        ? "Invalid scope policy"
        : `Target URL rejected by scope policy: ${targetCheck.reason}`,
    );
  }

  if (config.scope.maxDurationMs <= 0) {
    throw new ConfigValidationError("maxDurationMs must be positive");
  }

  const budget = new BudgetTracker(config.scope);
  const runController = new AbortController();
  const cleanups: Array<() => Promise<void> | void> = [];

  const linkAbort = () => {
    if (!runController.signal.aborted) {
      runController.abort(options.signal?.reason ?? new Error("Run cancelled"));
      budget.cancel("External cancellation signal received");
    }
  };

  if (options.signal) {
    if (options.signal.aborted) {
      linkAbort();
    } else {
      options.signal.addEventListener("abort", linkAbort, { once: true });
    }
  }

  // Step 2: Generate run ID, create artifacts/<runId>/, persist initial manifest & config snapshot
  const runId = generateRunId();
  const artifactDir = path.resolve(artifactsRoot, runId);
  await mkdir(artifactDir, { recursive: true, mode: 0o700 });
  await saveConfigSnapshot(
    resolvedConfig,
    path.join(artifactDir, "config.snapshot.json"),
  );

  let approvalSnapshot: Readonly<ApprovalSnapshot> | undefined;
  if (options.approval) {
    approvalSnapshot =
      "snapshotId" in options.approval
        ? options.approval
        : createApprovalSnapshot(options.approval, {
            snapshotId: `snap-${runId}`,
            jobId: `job-${runId}`,
            runId,
          });
    await writeAtomicFile(
      path.join(artifactDir, "approval.snapshot.json"),
      `${JSON.stringify(approvalSnapshot, null, 2)}\n`,
    );
  }

  const startedAt = new Date().toISOString();
  const environmentVersions: Record<string, string> = {
    node: process.version,
    platform: process.platform,
  };

  const events: RunEvent[] = [];
  let seqCounter = 0;

  const emitEvent = async (stage: RunStage, message: string): Promise<void> => {
    const event = RunEvent.parse({
      runId,
      seq: seqCounter,
      timestamp: new Date().toISOString(),
      stage,
      message,
    });
    seqCounter += 1;
    events.push(event);
    onEvent?.(event);
  };

  let runState: AuditRun["state"] = "validating";
  const manifestPath = path.join(artifactDir, "manifest.json");
  const resultsPath = path.join(artifactDir, "results.json");
  const eventsPath = path.join(artifactDir, "events.json");

  const writeManifest = async (
    plannedWork: AuditRun["plannedWork"],
    resultIds: string[],
    finishedAt?: string,
    plannedMatrix?: PlannedMatrix,
  ) => {
    const manifest = AuditRun.parse({
      runId,
      configDigest: resolvedConfig.digest,
      toolVersion: TOOL_VERSION,
      environmentVersions,
      startedAt,
      ...(finishedAt !== undefined ? { finishedAt } : {}),
      state: runState,
      plannedWork,
      ...(plannedMatrix !== undefined ? { plannedMatrix } : {}),
      ...(approvalSnapshot !== undefined
        ? {
            approvalSnapshotId: approvalSnapshot.snapshotId,
            approvalDigest: approvalSnapshot.approvalDigest,
          }
        : {}),
      resultIds,
    });
    await writeAtomicFile(
      manifestPath,
      `${JSON.stringify(manifest, null, 2)}\n`,
    );
    return manifest;
  };

  let plannedWork = { totalTargets: 1, totalRules: 0, totalChecks: 0 };
  let plannedMatrix: PlannedMatrix | undefined;

  let output: RunAuditOutput | undefined;
  let primaryError: unknown;
  let cleanupError: unknown;

  try {
    await writeManifest(plannedWork, []);
    await emitEvent("init", `Run ${runId} validating config and scope`);

    // Step 3: Transition validating -> discovering -> planning
    runState = "discovering";
    await emitEvent("discover", `Discovering target ${targetCheck.normalized}`);

    const activeAuditors: readonly Auditor[] =
      options.auditors ?? selectAllowedAuditors(config.auditors);

    const secretBroker = options.secretProvider
      ? new WorkerSecretBroker(options.secretProvider)
      : undefined;

    if (
      secretBroker &&
      approvalSnapshot &&
      options.requestedTestAccountRef !== undefined
    ) {
      await secretBroker.acquireWorkerInjector({
        snapshot: approvalSnapshot,
        workerKind: "browser",
        targetUrl: targetCheck.normalized,
        requestedMode,
        accountRef: options.requestedTestAccountRef,
        deeperScanningEnabled: options.deeperScanningEnabled ?? false,
        ...(options.lookupLiveApproval
          ? { lookupLiveApproval: options.lookupLiveApproval }
          : {}),
      });
    }

    const evidenceStore = new EvidenceStore({
      runId,
      runRoot: artifactDir,
      authenticated: options.requestedTestAccountRef !== undefined,
      allowAuthenticatedCapture: options.allowAuthenticatedCapture ?? false,
      ...(secretBroker
        ? {
            activeSecretLeases: secretBroker.getActiveLeasesForRedaction(),
            onSecretLeak: async (incident) => {
              await secretBroker.revokeForIncident({
                ...(incident.credentialRef
                  ? { credentialRef: incident.credentialRef }
                  : {}),
                ...(incident.leaseId ? { leaseId: incident.leaseId } : {}),
                reason: `Accidental secret detected in ${incident.kind} (${incident.incidentId})`,
              });
            },
          }
        : {}),
    });

    const context: AuditorContext = {
      runId,
      config,
      targetUrl: targetCheck.normalized,
      policy,
      budget,
      observations: { pages: [] },
      browserSessionScope: {
        policy,
        budget,
        ...(resolver ? { resolver } : {}),
        ...(transport ? { transport } : {}),
        ...(brokerFetch ? { brokerFetch } : {}),
        ...(browserLauncher ? { browserLauncher } : {}),
      },
      ...(options.visualBaseline ? { visualBaseline: options.visualBaseline } : {}),
      fetch: (url, fetchOpts) =>
        brokerFetch
          ? brokerScopedFetch({
              targetUrl: url,
              policy,
              budget,
              brokerFetch,
              ...(fetchOpts?.category ? { category: fetchOpts.category } : {}),
              ...(fetchOpts?.method ? { method: fetchOpts.method } : {}),
              ...(fetchOpts?.headers ? { headers: fetchOpts.headers } : {}),
              ...(fetchOpts?.maxResponseBytes !== undefined
                ? { maxResponseBytes: fetchOpts.maxResponseBytes }
                : {}),
            })
          : constrainedFetch(url, {
          policy,
          budget,
          ...(fetchOpts?.category ? { category: fetchOpts.category } : {}),
          ...(fetchOpts?.method ? { method: fetchOpts.method } : {}),
          ...(fetchOpts?.headers ? { headers: fetchOpts.headers } : {}),
          ...(fetchOpts?.maxResponseBytes !== undefined
            ? { maxResponseBytes: fetchOpts.maxResponseBytes }
            : {}),
          ...(resolver ? { resolver } : {}),
          ...(transport ? { transport } : {}),
          }),
      openPage: (target, pageSignal) =>
        openApprovedPage(
          target,
          {
            policy,
            budget,
            ...(resolver ? { resolver } : {}),
            ...(transport ? { transport } : {}),
            ...(brokerFetch ? { brokerFetch } : {}),
            ...(browserLauncher ? { browserLauncher } : {}),
          },
          pageSignal,
        ),
      recordEvidence: (input: RecordEvidenceInput) =>
        evidenceStore.put({
          kind: input.kind,
          mime: input.mime,
          content: input.content,
          source: input.source,
          sourceVersion: input.sourceVersion,
          ...(input.hint !== undefined ? { hint: input.hint } : {}),
        }),
      registerResourceCleanup: (cleanup) => {
        cleanups.push(cleanup);
      },
    };

    const plan = await createAuditPlan({
      config,
      targetUrl: targetCheck.normalized,
      activeAuditors,
      context,
    });

    plannedWork = plan.plannedWork;
    plannedMatrix = plan.matrixPlan.toPlannedMatrix();

    // Persist explicit browser/viewport matrix in manifest BEFORE executing any checks
    runState = "running";
    await writeManifest(plannedWork, [], undefined, plannedMatrix);
    await emitEvent(
      "audit",
      `Planned matrix: browsers=[${plannedMatrix.browsers.join(", ")}], viewports=[${plannedMatrix.viewports.map((v) => `${v.width}x${v.height}`).join(", ")}], workItems=${plannedMatrix.cardinality}`,
    );
    await emitEvent(
      "audit",
      `Executing ${plan.activeAuditors.length} auditor(s) with ${plannedWork.totalChecks} planned check(s)`,
    );

    // Re-check approval expiry and revocation immediately before execution
    if (requiresApproval) {
      const executionCheck = evaluateApproval({
        approval: approvalSnapshot ?? options.approval,
        targetUrl: targetCheck.normalized,
        environment: config.scope.mode,
        requestedMode,
        authenticated: options.requestedTestAccountRef !== undefined,
        ...(options.requestedTestAccountRef !== undefined
          ? { requestedTestAccountRef: options.requestedTestAccountRef }
          : {}),
        deeperScanningEnabled: options.deeperScanningEnabled ?? false,
        requestedLimits: {
          maxRequests: config.scope.maxRequests,
          maxDurationMs: config.scope.maxDurationMs,
        },
        ...(options.lookupLiveApproval
          ? { lookupLiveApproval: options.lookupLiveApproval }
          : {}),
      });
      if (!executionCheck.allowed) {
        throw new ConfigValidationError(
          `Approval check failed before execution (${executionCheck.code}): ${executionCheck.reason}`,
        );
      }
    }

    // Step 4: Execute plan (sequentially by default; bounded concurrency only when requested)
    const effectiveTimeoutMs = auditorTimeoutMs ?? config.scope.maxDurationMs;
    const executed = await executeAuditPlan({
      plan,
      context,
      targetUrl: targetCheck.normalized,
      effectiveTimeoutMs,
      runController,
      ...(concurrency !== undefined ? { concurrency } : {}),
      emitEvent,
    });
    await emitEvent("audit", `Budget usage: ${JSON.stringify(budget.snapshot())}`);

    // Step 5: Transition to analyzing and finalize artifacts atomically
    runState = "analyzing";
    await emitEvent("report", "Finalizing audit results and manifest");

    const finalEnvelope = AuditResult.parse({
      runId,
      results: executed.results,
      findings: executed.findings,
      coverage: executed.coverage,
      artifacts: executed.artifacts,
    });

    if (runController.signal.aborted) {
      runState = "cancelled";
    } else if (executed.hadAuditorFailure && executed.hadAuditorSuccess) {
      runState = "partial";
    } else if (executed.hadAuditorFailure) {
      runState = "failed";
    } else {
      runState = "completed";
    }

    const finishedAt = new Date().toISOString();
    await emitEvent(
      "finalize",
      `Run ${runId} finished with state '${runState}'`,
    );

    const resultIds = finalEnvelope.results.map(
      (r, idx) => `${r.ruleId}#${idx}`,
    );
    await writeAtomicFile(
      resultsPath,
      `${JSON.stringify(finalEnvelope, null, 2)}\n`,
    );
    await writeAtomicFile(eventsPath, `${JSON.stringify(events, null, 2)}\n`);
    const finalManifest = await writeManifest(
      plannedWork,
      resultIds,
      finishedAt,
      plannedMatrix,
    );

    const exitCode = computeExitCode({
      runState: finalManifest.state,
      result: finalEnvelope,
    });

    output = {
      run: finalManifest,
      result: finalEnvelope,
      events,
      exitCode,
      artifactDir,
      isStubCoverageOnly: plan.isStubCoverageOnly,
    };
  } catch (err) {
    primaryError = err;
  } finally {
    if (options.signal) {
      options.signal.removeEventListener("abort", linkAbort);
    }
    // Step 6: Close browser/transport/child resources without swallowing errors
    for (const cleanup of cleanups.splice(0).reverse()) {
      try {
        await cleanup();
      } catch (err) {
        cleanupError ??= err;
      }
    }
  }

  if (primaryError !== undefined) {
    throw primaryError;
  }
  if (cleanupError !== undefined) {
    throw cleanupError;
  }
  return output!;
}
