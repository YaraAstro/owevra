import { spawn } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { ActiveSecretLease } from "@owerva/evidence";
import type {
  ApprovalMode,
  ApprovalRecord,
  ApprovalSnapshot,
  AuditConfig,
  Environment,
  WorkerResourceCeilings,
} from "@owerva/schema";
import {
  defaultDnsResolver,
  evaluateScopePolicy,
  validateResolvedAddress,
  type BudgetTracker,
  type DnsResolver,
  type ScopePolicy,
} from "@owerva/scope";
import {
  PINNED_TESTSSL_TOOL,
  PINNED_ZAP_TOOL,
  ZAP_ADAPTER_VERSION,
  type UnavailableScanRecord,
} from "./metadata.js";
import {
  parseTestsslReport,
  parseZapReport,
  TestsslReportParseError,
  ZapReportParseError,
  type ParsedTestsslReportOutput,
  type ParsedZapReportOutput,
} from "./parser.js";
import {
  translateTestsslPlan,
  translateZapPlan,
  type ZapProfileName,
} from "./plan.js";
import {
  sanitizeTestsslReportForEvidence,
  sanitizeTextForExport,
  sanitizeZapReportForEvidence,
} from "./sanitize.js";

export type ZapRuntimeKind = "podman" | "docker" | "zap-local";
export type TestsslRuntimeKind = "podman" | "docker" | "testssl-local";

const ALLOWED_EXECUTABLES: Record<
  ZapRuntimeKind | TestsslRuntimeKind,
  ReadonlySet<string>
> = {
  podman: new Set(["podman", "podman.exe"]),
  docker: new Set(["docker", "docker.exe"]),
  "zap-local": new Set(["zap.sh", "zap.bat"]),
  "testssl-local": new Set(["testssl.sh"]),
};

const DEFAULT_EXECUTABLES: Record<ZapRuntimeKind | TestsslRuntimeKind, string> =
  {
    podman: "podman",
    docker: "docker",
    "zap-local": "zap.sh",
    "testssl-local": "testssl.sh",
  };

const FORBIDDEN_MOUNT_SUBSTRINGS = [
  "docker.sock",
  "podman.sock",
  "/var/run/",
  "/etc/",
  "/root",
  ".ssh",
  ".aws",
  ".gnupg",
];

const FORBIDDEN_NETWORK_NAMES = new Set([
  "host",
  "mgmt_net",
  "management",
  "db_net",
  "queue_net",
]);

const FORBIDDEN_CLI_ARG_RE =
  /^(?:--?(?:password|passwd|token|secret|cookie|authorization|proxy-authorization|api-key|apikey|storage-state)(?:=.*)?$|authorization\s*:|bearer\s+)/i;

const FORBIDDEN_SECRET_VALUE_RE =
  /(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/;

export interface RestrictedProcessSpec {
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly containerName?: string;
  readonly containerRuntime?: "podman" | "docker";
}

export interface RestrictedProcessResult {
  readonly exitCode: number | null;
  readonly signalCode: NodeJS.Signals | null;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

export type RestrictedProcessRunner = (
  spec: RestrictedProcessSpec,
) => Promise<RestrictedProcessResult>;

function assertSafeArgs(args: readonly string[]): void {
  for (const arg of args) {
    if (arg.includes("\0") || arg.includes("\n") || arg.includes("\r")) {
      throw new Error(
        "Rejected CLI argument containing control/newline characters",
      );
    }
    if (
      FORBIDDEN_CLI_ARG_RE.test(arg.trim()) ||
      FORBIDDEN_SECRET_VALUE_RE.test(arg)
    ) {
      throw new Error(
        "Rejected CLI argument containing secret or credential material",
      );
    }
  }
}

function assertSafeMountPath(hostPath: string, label: string): void {
  const normalized = hostPath.replace(/\\/g, "/").toLowerCase();
  if (
    normalized === "/" ||
    /^[a-z]:\/?$/.test(normalized) ||
    normalized.includes("..")
  ) {
    throw new Error(
      `Rejected broad or traversing ${label} mount '${hostPath}'`,
    );
  }
  for (const forbidden of FORBIDDEN_MOUNT_SUBSTRINGS) {
    if (normalized.includes(forbidden)) {
      throw new Error(
        `Rejected forbidden ${label} mount '${hostPath}' (matched '${forbidden}')`,
      );
    }
  }
}

/**
 * Resolves a fixed allowlisted executable identity for a scanner runtime.
 * Never permits arbitrary commands or shell binaries.
 */
export function resolveScannerExecutable(
  runtime: ZapRuntimeKind | TestsslRuntimeKind,
  executableOverride?: string,
): string {
  const candidate = executableOverride ?? DEFAULT_EXECUTABLES[runtime];
  if (
    candidate.includes("\0") ||
    candidate.includes("\n") ||
    candidate.includes("\r")
  ) {
    throw new Error("Rejected invalid executable path");
  }
  const base = path.basename(candidate).toLowerCase();
  if (!ALLOWED_EXECUTABLES[runtime].has(base)) {
    throw new Error(
      `Rejected unapproved executable '${candidate}' for runtime '${runtime}'`,
    );
  }
  return candidate;
}

/**
 * Executes a child process using strict argument arrays (`shell: false`)
 * with deterministic timeout, AbortSignal cancellation, and child/container cleanup.
 */
export async function runRestrictedChildProcess(
  spec: RestrictedProcessSpec,
): Promise<RestrictedProcessResult> {
  assertSafeArgs(spec.args);

  if (spec.signal?.aborted) {
    return {
      exitCode: null,
      signalCode: "SIGTERM",
      timedOut: false,
      cancelled: true,
      stdout: "",
      stderr: "",
    };
  }

  return new Promise<RestrictedProcessResult>((resolve, reject) => {
    const child = spawn(spec.executable, [...spec.args], {
      cwd: spec.cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    let stdout = "";
    let stderr = "";
    const maxLogChars = 32_768;

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdout.length < maxLogChars) {
        stdout += chunk.toString("utf8").slice(0, maxLogChars - stdout.length);
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < maxLogChars) {
        stderr += chunk.toString("utf8").slice(0, maxLogChars - stderr.length);
      }
    });

    let settled = false;
    let timedOut = false;
    let cancelled = false;
    let forceKillTimer: NodeJS.Timeout | undefined;

    const terminateChild = () => {
      if (child.killed) return;
      try {
        child.kill("SIGTERM");
      } catch {
        // Ignore if already exited
      }
      forceKillTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // Ignore if already exited
        }
        if (spec.containerRuntime && spec.containerName) {
          const cleanupChild = spawn(
            spec.containerRuntime,
            ["rm", "-f", spec.containerName],
            { shell: false, stdio: "ignore", windowsHide: true },
          );
          cleanupChild.unref();
        }
      }, 250);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      terminateChild();
    }, spec.timeoutMs);

    const onAbort = () => {
      cancelled = true;
      terminateChild();
    };

    if (spec.signal) {
      spec.signal.addEventListener("abort", onAbort, { once: true });
    }

    const cleanupTimers = () => {
      clearTimeout(timeoutTimer);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      if (spec.signal) {
        spec.signal.removeEventListener("abort", onAbort);
      }
    };

    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      reject(err);
    });

    child.once("close", (code, signalCode) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      resolve({
        exitCode: code,
        signalCode,
        timedOut,
        cancelled,
        stdout,
        stderr,
      });
    });
  });
}

export interface ZapInvocationSpec {
  readonly runtime: ZapRuntimeKind;
  readonly executable: string;
  readonly args: readonly string[];
  readonly containerName?: string;
  readonly planFilePath: string;
  readonly reportFilePath: string;
  readonly profile: ZapProfileName;
  readonly targetUrl: string;
}

export function buildZapInvocationSpec(options: {
  readonly runtime: ZapRuntimeKind;
  readonly executableOverride?: string;
  readonly jobId: string;
  readonly scratchDir: string;
  readonly planFileName?: string;
  readonly reportFileName?: string;
  readonly networkName?: string;
  readonly ceilings: WorkerResourceCeilings;
  readonly planResult: Extract<
    ReturnType<typeof translateZapPlan>,
    { allowed: true }
  >;
}): ZapInvocationSpec {
  const {
    runtime,
    executableOverride,
    jobId,
    scratchDir,
    planFileName = "zap-plan.yaml",
    reportFileName = options.planResult.reportFile,
    networkName = "untrusted_exec_net",
    ceilings,
  } = options;

  const executable = resolveScannerExecutable(runtime, executableOverride);
  const resolvedScratch = path.resolve(scratchDir);
  assertSafeMountPath(resolvedScratch, "zapScratch");

  const safeJobToken =
    jobId.replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 40) || "job";
  const planFilePath = path.join(resolvedScratch, planFileName);
  const reportFilePath = path.join(resolvedScratch, reportFileName);

  if (runtime === "podman" || runtime === "docker") {
    if (FORBIDDEN_NETWORK_NAMES.has(networkName.toLowerCase())) {
      throw new Error(
        `Forbidden ZAP worker network '${networkName}': external scanners cannot join host or management networks`,
      );
    }
    const containerName = `owerva-zap-${safeJobToken}`;
    const args: string[] = [
      "run",
      "--rm",
      "--init",
      `--name=${containerName}`,
      "--read-only",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges:true",
      "--user=1000:1000",
      `--cpus=${ceilings.cpus}`,
      `--memory=${ceilings.memoryMb}m`,
      `--memory-swap=${ceilings.memoryMb}m`,
      `--pids-limit=${ceilings.pidsLimit}`,
      `--network=${networkName}`,
      `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=${ceilings.scratchLimitMb}m`,
      // ZAP copies bundled add-ons into its home on first start. Keep the image
      // read-only while giving that non-root process bounded ephemeral space.
      "--tmpfs=/home/zap/.ZAP:rw,nosuid,nodev,size=512m,mode=1777",
      `--mount=type=bind,src=${resolvedScratch},dst=/zap/wrk`,
      PINNED_ZAP_TOOL.containerImage,
      "zap.sh",
      "-cmd",
      "-autorun",
      `/zap/wrk/${planFileName}`,
    ];
    assertSafeArgs(args);
    return {
      runtime,
      executable,
      args,
      containerName,
      planFilePath,
      reportFilePath,
      profile: options.planResult.profile,
      targetUrl: options.planResult.targetUrl,
    };
  }

  const args: string[] = ["-cmd", "-autorun", planFilePath];
  assertSafeArgs(args);
  return {
    runtime,
    executable,
    args,
    planFilePath,
    reportFilePath,
    profile: options.planResult.profile,
    targetUrl: options.planResult.targetUrl,
  };
}

export interface TestsslInvocationSpec {
  readonly runtime: TestsslRuntimeKind;
  readonly executable: string;
  readonly args: readonly string[];
  readonly containerName?: string;
  readonly reportFilePath: string;
  readonly targetHostPort: string;
}

export function buildTestsslInvocationSpec(options: {
  readonly runtime: TestsslRuntimeKind;
  readonly executableOverride?: string;
  readonly jobId: string;
  readonly scratchDir: string;
  readonly reportFileName?: string;
  readonly networkName?: string;
  readonly ceilings: WorkerResourceCeilings;
  readonly targetHostPort: string;
  /** Job-local TLS CONNECT broker address; never an arbitrary external proxy. */
  readonly proxyHostPort?: string;
}): TestsslInvocationSpec {
  const {
    runtime,
    executableOverride,
    jobId,
    scratchDir,
    reportFileName = "testssl-report.json",
    networkName = "untrusted_exec_net",
    ceilings,
    targetHostPort,
    proxyHostPort,
  } = options;

  if (proxyHostPort !== undefined &&
      (runtime === "testssl-local" ||
       !/^owerva-tls-broker-[a-z0-9-]{1,32}:8444$/.test(proxyHostPort)))
    throw new Error("testssl proxy must be a job-local TLS broker on port 8444");

  const executable = resolveScannerExecutable(runtime, executableOverride);
  const resolvedScratch = path.resolve(scratchDir);
  assertSafeMountPath(resolvedScratch, "testsslScratch");
  const safeJobToken =
    jobId.replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 40) || "job";
  const reportFilePath = path.join(resolvedScratch, reportFileName);

  if (runtime === "podman" || runtime === "docker") {
    if (FORBIDDEN_NETWORK_NAMES.has(networkName.toLowerCase())) {
      throw new Error(
        `Forbidden testssl worker network '${networkName}': external scanners cannot join host or management networks`,
      );
    }
    const containerName = `owerva-tls-${safeJobToken}`;
    const args: string[] = [
      "run",
      "--rm",
      "--init",
      `--name=${containerName}`,
      "--read-only",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges:true",
      "--user=65532:65532",
      `--cpus=${ceilings.cpus}`,
      `--memory=${ceilings.memoryMb}m`,
      `--memory-swap=${ceilings.memoryMb}m`,
      `--pids-limit=${ceilings.pidsLimit}`,
      `--network=${networkName}`,
      `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=${ceilings.scratchLimitMb}m`,
      `--mount=type=bind,src=${resolvedScratch},dst=/scratch`,
      PINNED_TESTSSL_TOOL.containerImage,
      "--quiet",
      "--warnings=batch",
      ...(proxyHostPort ? ["--proxy", proxyHostPort] : []),
      "--jsonfile-pretty",
      `/scratch/${reportFileName}`,
      targetHostPort,
    ];
    assertSafeArgs(args);
    return {
      runtime,
      executable,
      args,
      containerName,
      reportFilePath,
      targetHostPort,
    };
  }

  const args: string[] = [
    "--quiet",
    "--warnings=batch",
    "--jsonfile-pretty",
    reportFilePath,
    targetHostPort,
  ];
  assertSafeArgs(args);
  return {
    runtime,
    executable,
    args,
    reportFilePath,
    targetHostPort,
  };
}

export interface RunZapAuditOptions {
  readonly runId: string;
  readonly jobId: string;
  readonly config: AuditConfig;
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly requestedMode?: ApprovalMode;
  readonly profileOverride?: ZapProfileName;
  readonly requestedTestAccountRef?: string;
  readonly deeperScanningEnabled?: boolean;
  readonly requiresExternalEgress?: boolean;
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly environment: Environment;
  readonly ceilings?: WorkerResourceCeilings;
  readonly runtime?: ZapRuntimeKind;
  readonly executableOverride?: string;
  readonly networkName?: string;
  /** Broker-captured HAR for an offline, network-none passive ZAP run. */
  readonly passiveHar?: string | Buffer;
  readonly scratchRoot?: string;
  readonly resolver?: DnsResolver;
  readonly processRunner?: RestrictedProcessRunner;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
  readonly now?: Date | string;
  readonly signal?: AbortSignal;
  readonly recordEvidence: (input: {
    readonly kind: "network-log" | "metrics";
    readonly mime: string;
    readonly content: string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }) => Promise<{ id: string }>;
}

export type RunZapAuditResult =
  | {
      readonly outcome: "completed";
      readonly profile: ZapProfileName;
      readonly planYaml: string;
      readonly normalized: ParsedZapReportOutput;
      readonly reportEvidenceId: string;
      readonly cleanupCompleted: boolean;
    }
  | {
      readonly outcome: "not-tested" | "scanner-error";
      readonly denied: boolean;
      readonly code?: string;
      readonly reason: string;
      readonly unavailableScans: readonly UnavailableScanRecord[];
      readonly cleanupCompleted: boolean;
    };

const DEFAULT_CEILINGS: WorkerResourceCeilings = {
  cpus: 1,
  memoryMb: 512,
  pidsLimit: 128,
  timeoutMs: 30_000,
  scratchLimitMb: 128,
};

/**
 * Runs OWASP ZAP Automation Framework in a restricted worker/container invocation.
 * Enforces T30 authorization, scope policy, DNS/IP checks, budget ceilings,
 * timeout/cancellation child cleanup, report schema validation, and export sanitization.
 */
export async function runZapAudit(
  options: RunZapAuditOptions,
): Promise<RunZapAuditResult> {
  const {
    runId,
    jobId,
    config,
    approval,
    requestedMode = "passive",
    profileOverride,
    requestedTestAccountRef,
    deeperScanningEnabled = false,
    requiresExternalEgress,
    policy,
    budget,
    environment,
    ceilings = DEFAULT_CEILINGS,
    runtime = "podman",
    executableOverride,
    networkName,
    passiveHar,
    scratchRoot,
    resolver = defaultDnsResolver,
    processRunner = runRestrictedChildProcess,
    lookupLiveApproval,
    activeSecretLeases = [],
    now,
    signal,
    recordEvidence,
  } = options;

  if (signal?.aborted || budget.cancelled) {
    const reason = "Aborted or budget exhausted before ZAP launch";
    return {
      outcome: "not-tested",
      denied: false,
      reason,
      unavailableScans: [
        { scanner: "zap", mode: requestedMode, status: "not-tested", reason },
      ],
      cleanupCompleted: true,
    };
  }

  if (!policy) {
    const reason = "Scope policy unavailable for ZAP (fail closed)";
    return {
      outcome: "not-tested",
      denied: true,
      code: "SCOPE_UNAVAILABLE",
      reason,
      unavailableScans: [
        { scanner: "zap", mode: requestedMode, status: "not-tested", reason },
      ],
      cleanupCompleted: true,
    };
  }

  if (passiveHar !== undefined &&
      (requestedMode !== "passive" ||
       (runtime !== "podman" && runtime !== "docker") ||
       (networkName !== undefined && networkName !== "none"))) {
    const reason = "Recorded HAR scanning requires passive mode and a network-none container";
    return {
      outcome: "not-tested",
      denied: true,
      code: "OFFLINE_CONTAINMENT_REQUIRED",
      reason,
      unavailableScans: [{ scanner: "zap", mode: requestedMode, status: "not-tested", reason }],
      cleanupCompleted: true,
    };
  }

  const baseScratch = path.resolve(
    scratchRoot ?? path.join(os.tmpdir(), "owerva-zap-scratch"),
  );
  await mkdir(baseScratch, { recursive: true, mode: 0o700 });
  const scratchDir = await mkdtemp(path.join(baseScratch, `${jobId}-`));

  try {
    const reportDir =
      runtime === "podman" || runtime === "docker" ? "/zap/wrk" : scratchDir;

    const planResult = translateZapPlan({
      config,
      approval,
      requestedMode,
      ...(profileOverride !== undefined ? { profileOverride } : {}),
      ...(requestedTestAccountRef !== undefined
        ? { requestedTestAccountRef }
        : {}),
      deeperScanningEnabled,
      ...(requiresExternalEgress !== undefined
        ? { requiresExternalEgress }
        : {}),
      ...(passiveHar !== undefined ? { passiveHarImport: true } : {}),
      reportDir,
      reportFile: "zap-report.json",
      ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
      ...(now !== undefined ? { now } : {}),
    });

    if (!planResult.allowed) {
      return {
        outcome: "not-tested",
        denied: true,
        code: planResult.code,
        reason: planResult.reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "not-tested",
            reason: `${planResult.code}: ${planResult.reason}`,
          },
        ],
        cleanupCompleted: true,
      };
    }

    const scopeDecision = evaluateScopePolicy(policy, planResult.targetUrl);
    if (!scopeDecision.allowed) {
      return {
        outcome: "not-tested",
        denied: true,
        code: "SCOPE_REJECTED",
        reason: scopeDecision.reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "not-tested",
            reason: scopeDecision.reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    if (passiveHar !== undefined) {
      const harText = typeof passiveHar === "string" ? passiveHar : passiveHar.toString("utf8");
      const maxHarBytes = Math.min(2_000_000, config.scope.maxBytes, planResult.enforcedLimits.maxBytes ?? config.scope.maxBytes);
      if (Buffer.byteLength(harText) > maxHarBytes) {
        const reason = `Recorded HAR exceeds the ${maxHarBytes}-byte passive input limit`;
        return { outcome: "not-tested", denied: true, code: "HAR_TOO_LARGE", reason,
          unavailableScans: [{ scanner: "zap", mode: requestedMode, status: "not-tested", reason }], cleanupCompleted: true };
      }
      try {
        const parsed = JSON.parse(harText) as { log?: { entries?: unknown } };
        const entries = parsed.log?.entries;
        if (!Array.isArray(entries) || entries.length === 0 || entries.length > config.scope.maxRequests)
          throw new Error("Recorded HAR needs a bounded, nonempty entries array");
        for (const entry of entries) {
          const record = entry as {
            request?: { method?: unknown; url?: unknown; headers?: unknown; cookies?: unknown; postData?: unknown };
            response?: { status?: unknown };
          };
          const request = record.request;
          if (request?.method !== "GET" && request?.method !== "HEAD")
            throw new Error("Recorded HAR contains a non-passive method");
          if (typeof request.url !== "string" ||
              (new URL(request.url).protocol !== "https:" && config.scope.mode !== "fixture") ||
              !evaluateScopePolicy(policy, request.url).allowed)
            throw new Error("Recorded HAR contains an out-of-scope URL");
          if (request.postData !== undefined ||
              (Array.isArray(request.cookies) && request.cookies.length > 0) ||
              (Array.isArray(request.headers) && request.headers.some((header: unknown) =>
                /^(authorization|cookie|proxy-authorization)$/i.test(String((header as { name?: unknown }).name)))))
            throw new Error("Recorded HAR contains request credentials or a body");
          if (typeof record.response?.status !== "number" ||
              record.response.status < 100 || record.response.status > 599)
            throw new Error("Recorded HAR contains an invalid HTTP response");
        }
      } catch (error) {
        const reason = `Recorded HAR rejected: ${error instanceof Error ? error.message : String(error)}`;
        return { outcome: "not-tested", denied: true, code: "INVALID_RECORDED_HAR", reason,
          unavailableScans: [{ scanner: "zap", mode: requestedMode, status: "not-tested", reason }], cleanupCompleted: true };
      }
      await writeFile(path.join(scratchDir, "input.har"), harText, { encoding: "utf8", mode: 0o600 });
    }

    if (passiveHar === undefined) {
    try {
      const resolved = await resolver(scopeDecision.url.hostname);
      if (resolved.length === 0) {
        const reason = `DNS resolution returned no addresses for '${scopeDecision.url.hostname}'`;
        return {
          outcome: "scanner-error",
          denied: false,
          reason,
          unavailableScans: [
            {
              scanner: "zap",
              mode: requestedMode,
              status: "scanner-error",
              reason,
            },
          ],
          cleanupCompleted: true,
        };
      }
      for (const entry of resolved) {
        const addrCheck = validateResolvedAddress(entry.address, policy);
        if (!addrCheck.allowed) {
          return {
            outcome: "not-tested",
            denied: true,
            code: "SSRF_ADDRESS_REJECTED",
            reason: addrCheck.reason,
            unavailableScans: [
              {
                scanner: "zap",
                mode: requestedMode,
                status: "not-tested",
                reason: addrCheck.reason,
              },
            ],
            cleanupCompleted: true,
          };
        }
      }
    } catch (err) {
      const reason = `DNS resolution failed for '${scopeDecision.url.hostname}': ${
        err instanceof Error ? err.message : String(err)
      }`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    const reqBudget = budget.reserveRequest("navigation");
    if (!reqBudget.allowed) {
      return {
        outcome: reqBudget.outcome,
        denied: false,
        reason: reqBudget.reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: reqBudget.outcome,
            reason: reqBudget.reason,
          },
        ],
        cleanupCompleted: true,
      };
    }
    }

    const spec = buildZapInvocationSpec({
      runtime,
      ...(executableOverride ? { executableOverride } : {}),
      jobId,
      scratchDir,
      ...(passiveHar !== undefined ? { networkName: "none" } : networkName ? { networkName } : {}),
      ceilings,
      planResult,
    });

    await writeFile(spec.planFilePath, planResult.yaml, {
      encoding: "utf8",
      mode: 0o600,
    });
    try {
      await chmod(spec.planFilePath, 0o600);
    } catch {
      // Windows NTFS ignores POSIX mode bits
    }

    const effectiveTimeoutMs = Math.max(
      100,
      Math.min(
        ceilings.timeoutMs,
        config.scope.maxDurationMs,
        planResult.enforcedLimits.maxDurationMs,
      ),
    );

    const execRes = await processRunner({
      executable: spec.executable,
      args: spec.args,
      cwd: scratchDir,
      timeoutMs: effectiveTimeoutMs,
      ...(signal ? { signal } : {}),
      ...(spec.containerName ? { containerName: spec.containerName } : {}),
      ...(runtime === "podman" || runtime === "docker"
        ? { containerRuntime: runtime }
        : {}),
    });

    if (execRes.timedOut || execRes.cancelled) {
      const reason = execRes.timedOut
        ? `ZAP execution timed out after ${effectiveTimeoutMs}ms and child process was terminated`
        : "ZAP execution cancelled and child process terminated";
      return {
        outcome: "not-tested",
        denied: false,
        code: execRes.timedOut ? "TIMEOUT" : "CANCELLED",
        reason,
        unavailableScans: [
          { scanner: "zap", mode: requestedMode, status: "not-tested", reason },
        ],
        cleanupCompleted: true,
      };
    }

    if (execRes.exitCode !== 0) {
      const safeErr = sanitizeTextForExport(
        execRes.stderr ||
          execRes.stdout ||
          `exit code ${String(execRes.exitCode)}`,
        activeSecretLeases,
        300,
      );
      const reason = `ZAP Automation Framework exited with status ${String(execRes.exitCode)}: ${safeErr}`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    let rawBytes: Buffer;
    try {
      const reportStat = await stat(spec.reportFilePath);
      const maxBytes = Math.min(
        config.scope.maxBytes,
        planResult.enforcedLimits.maxBytes ?? config.scope.maxBytes,
      );
      if (reportStat.size > maxBytes) {
        const reason = `ZAP report exceeds byte ceiling (${reportStat.size} > ${maxBytes} bytes)`;
        return {
          outcome: "scanner-error",
          denied: false,
          reason,
          unavailableScans: [
            {
              scanner: "zap",
              mode: requestedMode,
              status: "scanner-error",
              reason,
            },
          ],
          cleanupCompleted: true,
        };
      }
      rawBytes = await readFile(spec.reportFilePath);
    } catch (err) {
      const reason = `ZAP report unreadable or missing: ${
        err instanceof Error ? err.message : String(err)
      }`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawBytes.toString("utf8")) as unknown;
    } catch (err) {
      const reason = `Malformed ZAP report JSON: ${
        err instanceof Error ? err.message : String(err)
      }`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    // Validate shape before persisting evidence so malformed reports strictly yield scanner-error
    let parsedWithoutEvidence: ParsedZapReportOutput;
    try {
      parsedWithoutEvidence = parseZapReport({
        runId,
        targetId: planResult.targetUrl,
        environment,
        evidenceIds: [],
        rawReport: rawJson,
        activeSecretLeases,
      });
    } catch (err) {
      const reason =
        err instanceof ZapReportParseError
          ? err.message
          : `ZAP report validation failed: ${err instanceof Error ? err.message : String(err)}`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "zap",
            mode: requestedMode,
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    const sanitizedReport = sanitizeZapReportForEvidence(
      rawJson,
      activeSecretLeases,
    );
    const unavailableScans: UnavailableScanRecord[] = [];
    if (!planResult.activeScanIncluded) {
      unavailableScans.push({
        scanner: "zap",
        mode: "active-scan",
        status: "not-tested",
        reason:
          "Active scanning disabled by default/public profile policy; passive observations only.",
      });
    }

    const evidencePayload = {
      adapter: "@owerva/adapter-zap",
      adapterVersion: ZAP_ADAPTER_VERSION,
      tool: PINNED_ZAP_TOOL,
      profile: planResult.profile,
      methodologyLimits: parsedWithoutEvidence.methodologyLimits,
      falsePositiveReview: parsedWithoutEvidence.falsePositiveReview,
      unavailableScans,
      report: sanitizedReport,
    };

    const reportEv = await recordEvidence({
      kind: "network-log",
      mime: "application/json",
      content: JSON.stringify(evidencePayload, null, 2),
      source: "zap-automation-framework",
      sourceVersion: parsedWithoutEvidence.zapVersion,
      hint: `zap-${planResult.profile}`,
    });

    const normalized = parseZapReport({
      runId,
      targetId: planResult.targetUrl,
      environment,
      evidenceIds: [reportEv.id],
      rawReport: rawJson,
      activeSecretLeases,
      unavailableScans,
    });

    return {
      outcome: "completed",
      profile: planResult.profile,
      planYaml: planResult.yaml,
      normalized,
      reportEvidenceId: reportEv.id,
      cleanupCompleted: true,
    };
  } finally {
    await rm(scratchDir, { recursive: true, force: true }).catch(
      () => undefined,
    );
  }
}

export interface RunTestsslAuditOptions {
  readonly runId: string;
  readonly jobId: string;
  readonly config: AuditConfig;
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly deeperScanningEnabled?: boolean;
  readonly requiresExternalEgress?: boolean;
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly environment: Environment;
  readonly ceilings?: WorkerResourceCeilings;
  readonly runtime?: TestsslRuntimeKind;
  readonly executableOverride?: string;
  readonly networkName?: string;
  readonly scratchRoot?: string;
  readonly resolver?: DnsResolver;
  readonly processRunner?: RestrictedProcessRunner;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
  readonly now?: Date | string;
  readonly signal?: AbortSignal;
  readonly recordEvidence: RunZapAuditOptions["recordEvidence"];
}

export type RunTestsslAuditResult =
  | {
      readonly outcome: "completed";
      readonly normalized: ParsedTestsslReportOutput;
      readonly reportEvidenceId: string;
      readonly cleanupCompleted: boolean;
    }
  | {
      readonly outcome: "not-tested" | "scanner-error";
      readonly denied: boolean;
      readonly code?: string;
      readonly reason: string;
      readonly unavailableScans: readonly UnavailableScanRecord[];
      readonly cleanupCompleted: boolean;
    };

/**
 * Runs optional testssl.sh TLS diagnostics in the same controlled worker model,
 * subject to approval, scope policy, DNS/IP validation, budgets, and sanitization.
 */
export async function runTestsslAudit(
  options: RunTestsslAuditOptions,
): Promise<RunTestsslAuditResult> {
  const {
    runId,
    jobId,
    config,
    approval,
    deeperScanningEnabled = false,
    requiresExternalEgress,
    policy,
    budget,
    environment,
    ceilings = DEFAULT_CEILINGS,
    runtime = "podman",
    executableOverride,
    networkName,
    scratchRoot,
    resolver = defaultDnsResolver,
    processRunner = runRestrictedChildProcess,
    lookupLiveApproval,
    activeSecretLeases = [],
    now,
    signal,
    recordEvidence,
  } = options;

  if (signal?.aborted || budget.cancelled) {
    const reason = "Aborted or budget exhausted before testssl.sh launch";
    return {
      outcome: "not-tested",
      denied: false,
      reason,
      unavailableScans: [
        { scanner: "testssl", mode: "passive", status: "not-tested", reason },
      ],
      cleanupCompleted: true,
    };
  }

  if (!policy) {
    const reason = "Scope policy unavailable for testssl.sh (fail closed)";
    return {
      outcome: "not-tested",
      denied: true,
      code: "SCOPE_UNAVAILABLE",
      reason,
      unavailableScans: [
        { scanner: "testssl", mode: "passive", status: "not-tested", reason },
      ],
      cleanupCompleted: true,
    };
  }

  const plan = translateTestsslPlan({
    config,
    approval,
    deeperScanningEnabled,
    ...(requiresExternalEgress !== undefined ? { requiresExternalEgress } : {}),
    ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
    ...(now !== undefined ? { now } : {}),
  });

  if (!plan.allowed) {
    return {
      outcome: "not-tested",
      denied: plan.code !== "INAPPLICABLE_NON_HTTPS",
      code: plan.code,
      reason: plan.reason,
      unavailableScans: [
        {
          scanner: "testssl",
          mode: "passive",
          status: "not-tested",
          reason: `${plan.code}: ${plan.reason}`,
        },
      ],
      cleanupCompleted: true,
    };
  }

  const scopeDecision = evaluateScopePolicy(policy, plan.targetUrl);
  if (!scopeDecision.allowed) {
    return {
      outcome: "not-tested",
      denied: true,
      code: "SCOPE_REJECTED",
      reason: scopeDecision.reason,
      unavailableScans: [
        {
          scanner: "testssl",
          mode: "passive",
          status: "not-tested",
          reason: scopeDecision.reason,
        },
      ],
      cleanupCompleted: true,
    };
  }

  try {
    const resolved = await resolver(scopeDecision.url.hostname);
    if (resolved.length === 0) {
      const reason = `DNS resolution returned no addresses for '${scopeDecision.url.hostname}'`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "testssl",
            mode: "passive",
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }
    for (const entry of resolved) {
      const addrCheck = validateResolvedAddress(entry.address, policy);
      if (!addrCheck.allowed) {
        return {
          outcome: "not-tested",
          denied: true,
          code: "SSRF_ADDRESS_REJECTED",
          reason: addrCheck.reason,
          unavailableScans: [
            {
              scanner: "testssl",
              mode: "passive",
              status: "not-tested",
              reason: addrCheck.reason,
            },
          ],
          cleanupCompleted: true,
        };
      }
    }
  } catch (err) {
    const reason = `DNS resolution failed for '${scopeDecision.url.hostname}': ${
      err instanceof Error ? err.message : String(err)
    }`;
    return {
      outcome: "scanner-error",
      denied: false,
      reason,
      unavailableScans: [
        {
          scanner: "testssl",
          mode: "passive",
          status: "scanner-error",
          reason,
        },
      ],
      cleanupCompleted: true,
    };
  }

  const reqBudget = budget.reserveRequest("navigation");
  if (!reqBudget.allowed) {
    return {
      outcome: reqBudget.outcome,
      denied: false,
      reason: reqBudget.reason,
      unavailableScans: [
        {
          scanner: "testssl",
          mode: "passive",
          status: reqBudget.outcome,
          reason: reqBudget.reason,
        },
      ],
      cleanupCompleted: true,
    };
  }

  const baseScratch = path.resolve(
    scratchRoot ?? path.join(os.tmpdir(), "owerva-testssl-scratch"),
  );
  await mkdir(baseScratch, { recursive: true, mode: 0o700 });
  const scratchDir = await mkdtemp(path.join(baseScratch, `${jobId}-`));

  try {
    const spec = buildTestsslInvocationSpec({
      runtime,
      ...(executableOverride ? { executableOverride } : {}),
      jobId,
      scratchDir,
      ...(networkName ? { networkName } : {}),
      ceilings,
      targetHostPort: plan.targetHostPort,
    });

    const effectiveTimeoutMs = Math.max(
      100,
      Math.min(
        ceilings.timeoutMs,
        config.scope.maxDurationMs,
        plan.enforcedLimits.maxDurationMs,
      ),
    );

    const execRes = await processRunner({
      executable: spec.executable,
      args: spec.args,
      cwd: scratchDir,
      timeoutMs: effectiveTimeoutMs,
      ...(signal ? { signal } : {}),
      ...(spec.containerName ? { containerName: spec.containerName } : {}),
      ...(runtime === "podman" || runtime === "docker"
        ? { containerRuntime: runtime }
        : {}),
    });

    if (execRes.timedOut || execRes.cancelled) {
      const reason = execRes.timedOut
        ? `testssl.sh timed out after ${effectiveTimeoutMs}ms and child process was terminated`
        : "testssl.sh execution cancelled and child process terminated";
      return {
        outcome: "not-tested",
        denied: false,
        code: execRes.timedOut ? "TIMEOUT" : "CANCELLED",
        reason,
        unavailableScans: [
          { scanner: "testssl", mode: "passive", status: "not-tested", reason },
        ],
        cleanupCompleted: true,
      };
    }

    if (execRes.exitCode !== 0 && execRes.exitCode !== 1) {
      // Note: testssl.sh may return exit code 0 or positive finding count; non-zero with missing report is handled below
      const safeErr = sanitizeTextForExport(
        execRes.stderr ||
          execRes.stdout ||
          `exit code ${String(execRes.exitCode)}`,
        activeSecretLeases,
        300,
      );
      // Still attempt to read report if generated; otherwise treat as scanner-error
      try {
        await stat(spec.reportFilePath);
      } catch {
        const reason = `testssl.sh exited with status ${String(execRes.exitCode)}: ${safeErr}`;
        return {
          outcome: "scanner-error",
          denied: false,
          reason,
          unavailableScans: [
            {
              scanner: "testssl",
              mode: "passive",
              status: "scanner-error",
              reason,
            },
          ],
          cleanupCompleted: true,
        };
      }
    }

    let rawBytes: Buffer;
    try {
      rawBytes = await readFile(spec.reportFilePath);
    } catch (err) {
      const reason = `testssl.sh report unreadable or missing: ${
        err instanceof Error ? err.message : String(err)
      }`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "testssl",
            mode: "passive",
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawBytes.toString("utf8")) as unknown;
    } catch (err) {
      const reason = `Malformed testssl.sh report JSON: ${
        err instanceof Error ? err.message : String(err)
      }`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "testssl",
            mode: "passive",
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    let preCheck: ParsedTestsslReportOutput;
    try {
      preCheck = parseTestsslReport({
        runId,
        targetId: plan.targetUrl,
        targetUrl: plan.targetUrl,
        environment,
        evidenceIds: [],
        rawReport: rawJson,
        activeSecretLeases,
      });
    } catch (err) {
      const reason =
        err instanceof TestsslReportParseError
          ? err.message
          : `testssl.sh report validation failed: ${err instanceof Error ? err.message : String(err)}`;
      return {
        outcome: "scanner-error",
        denied: false,
        reason,
        unavailableScans: [
          {
            scanner: "testssl",
            mode: "passive",
            status: "scanner-error",
            reason,
          },
        ],
        cleanupCompleted: true,
      };
    }

    const sanitizedReport = sanitizeTestsslReportForEvidence(
      rawJson,
      activeSecretLeases,
    );
    const reportEv = await recordEvidence({
      kind: "network-log",
      mime: "application/json",
      content: JSON.stringify(
        {
          adapter: "@owerva/adapter-zap",
          adapterVersion: ZAP_ADAPTER_VERSION,
          tool: PINNED_TESTSSL_TOOL,
          attribution:
            "TLS diagnostic results powered by testssl.sh (https://github.com/testssl/testssl.sh, GPL-2.0-only).",
          methodologyLimits: preCheck.methodologyLimits,
          falsePositiveReview: preCheck.falsePositiveReview,
          report: sanitizedReport,
        },
        null,
        2,
      ),
      source: "testssl.sh",
      sourceVersion: preCheck.testsslVersion,
      hint: "testssl-tls",
    });

    const normalized = parseTestsslReport({
      runId,
      targetId: plan.targetUrl,
      targetUrl: plan.targetUrl,
      environment,
      evidenceIds: [reportEv.id],
      rawReport: rawJson,
      activeSecretLeases,
    });

    return {
      outcome: "completed",
      normalized,
      reportEvidenceId: reportEv.id,
      cleanupCompleted: true,
    };
  } finally {
    await rm(scratchDir, { recursive: true, force: true }).catch(
      () => undefined,
    );
  }
}
