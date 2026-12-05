import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord, AuditResult, AuditRun, VisualBaseline } from "@owerva/schema";
import { evaluateApproval } from "@owerva/scope";

const BROKER_IMAGE = "localhost/owerva-egress-broker:local";
const BROWSER_IMAGE = "localhost/owerva-browser-worker:local";

export async function podman(
  args: string[],
  allowNonzero = false,
  signal?: AbortSignal,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("podman", args, {
      shell: false,
      windowsHide: true,
      signal,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (data: Buffer) => {
      stdout += data.toString();
    });
    child.stderr.on("data", (data: Buffer) => {
      stderr += data.toString();
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0 && !allowNonzero)
        reject(
          new Error(`podman ${args[0]} failed (${code}): ${stderr.trim()}`),
        );
      else resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

export async function runLiveScan(configFile: string, approvalFile: string, baselineFile?: string, baselineImageFile?: string) {
  const resolvedConfig = await loadConfigFile(configFile);
  const config = resolvedConfig.config;
  const approval = ApprovalRecord.parse(
    JSON.parse(await readFile(approvalFile, "utf8")),
  );
  const target = new URL(config.target.baseUrl);
  if (Boolean(baselineFile) !== Boolean(baselineImageFile))
    throw new ConfigValidationError('Both --visual-baseline and --visual-image are required together');
  if (baselineFile && !config.auditors.includes('visual'))
    throw new ConfigValidationError('Visual baseline requires the visual auditor');
  const visualBaseline = baselineFile && baselineImageFile
    ? {
        metadata: VisualBaseline.parse(JSON.parse(await readFile(baselineFile, 'utf8'))),
        image: await readFile(baselineImageFile),
      }
    : undefined;
  if (visualBaseline) {
    const metadata = visualBaseline.metadata;
    if (metadata.approval.status !== 'approved' || metadata.autoPromoted !== false ||
        metadata.target !== target.toString() || metadata.ruleVersion !== '1.0.0' ||
        metadata.browser !== config.browsers[0] ||
        metadata.viewport.width !== config.viewports[0]?.width ||
        metadata.viewport.height !== config.viewports[0]?.height ||
        createHash('sha256').update(visualBaseline.image).digest('hex') !== metadata.captureHash)
      throw new ConfigValidationError('Approved visual baseline does not match target, first environment, rule version, or image hash');
  }
  if (config.auditors.includes('visual') && (config.browsers.length !== 1 || config.viewports.length !== 1))
    throw new ConfigValidationError('Live visual capture requires exactly one engine and one viewport');
  const matrixRequested =
    config.browsers.length > 1 ||
    config.browsers.some((browser) => browser !== "chromium") ||
    config.viewports.length > 2;
  const matrixAllowedAuditors = new Set(["navigation", "responsive", "compatibility"]);
  const matrixMode =
    matrixRequested &&
    config.profile === "standard" &&
    config.browsers.length <= 3 &&
    new Set(config.browsers).size === config.browsers.length &&
    config.viewports.length <= 3 &&
    config.auditors.every((auditor) => matrixAllowedAuditors.has(auditor)) &&
    (config.journeys?.length ?? 0) === 0 &&
    (config.target.routes?.length ?? 0) === 0 &&
    !config.target.includeSitemap;
  if (matrixRequested && !matrixMode)
    throw new ConfigValidationError(
      "Live browser matrix requires the standard profile, <=3 distinct engines, <=3 viewports, navigation/responsive/compatibility auditors only, and no journeys, supplied routes, or sitemap",
    );
  const performanceRequested = config.auditors.includes("performance");
  const privacyRequested = config.auditors.includes("privacy") && Boolean(config.privacyConsent);
  if (privacyRequested && config.privacyConsent?.journey.triggerActionSelector)
    throw new ConfigValidationError('Live consent scans cannot click a secondary trigger control');
  const maxRequests = matrixMode ? 600 : performanceRequested || privacyRequested ? 300 : 100;
  const maxBytes = matrixMode ? 50_000_000 : performanceRequested || privacyRequested ? 20_000_000 : 10_000_000;
  const maxPages = matrixMode ? 1 : 3;
  const maxDepth = matrixMode ? 0 : 2;
  const maxDurationMs = matrixMode ? 600_000 : 180_000;
  if (
    config.scope.mode !== "staging" ||
    target.protocol !== "https:" ||
    config.scope.maxPages > maxPages ||
    config.scope.maxDepth > maxDepth ||
    config.scope.maxRequests > maxRequests ||
    config.scope.maxBytes > maxBytes ||
    (config.target.routes?.length ?? 0) > (matrixMode ? 0 : 3) ||
    config.scope.maxDurationMs > maxDurationMs ||
    (!matrixMode && config.browsers.some((browser) => browser !== "chromium")) ||
    config.viewports.length > (matrixMode ? 3 : 2) ||
    (config.journeys?.length ?? 0) > 2 ||
    (config.journeys?.some((journey) => journey.steps.length > 12) ?? false)
  )
    throw new ConfigValidationError(
      `Live passive scan requires HTTPS staging, <=${maxPages} pages, <=${matrixMode ? 0 : 3} supplied routes, depth <=${maxDepth}, <=${maxRequests} requests, <=${maxBytes / 1_000_000} MB, <=${maxDurationMs / 1_000} seconds, and <=${matrixMode ? 3 : 2} viewports`,
    );
  if ((config.journeys?.length ?? 0) > 0 && !config.auditors.includes("experience"))
    throw new ConfigValidationError(
      "Live journeys require the experience auditor in config.auditors",
    );

  const check = evaluateApproval({
    approval,
    targetUrl: target.toString(),
    environment: "staging",
    requestedMode: "passive",
    requiresExternalEgress: true,
    requestedLimits: {
      maxRequests: config.scope.maxRequests,
      maxDurationMs: config.scope.maxDurationMs,
    },
  });
  if (!check.allowed)
    throw new ConfigValidationError(`${check.code}: ${check.reason}`);

  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const jobDir = await mkdtemp(path.join(artifactRoot, ".live-job-"));
  const suffix = randomBytes(5).toString("hex");
  const internalNet = `ow_live_internal_${suffix}`;
  const externalNet = `ow_live_external_${suffix}`;
  const brokerName = `ow_live_broker_${suffix}`;
  const browserName = `ow_live_browser_${suffix}`;
  const controller = new AbortController();
  const onSignal = () => controller.abort(new Error("Live scan cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId: `job-${suffix}`,
      runId: `run-${suffix}`,
      workerType: "browser",
      config,
      approval,
      requestedMode: "passive",
      requiresExternalEgress: true,
      ceilings: {
        cpus: 1,
        memoryMb: 1024,
        pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs,
        scratchLimitMb: 256,
      },
    });
    const token = randomBytes(32).toString("base64url");
    await writeFile(
      path.join(jobDir, "registration.json"),
      JSON.stringify({
        job,
        liveApproval: approval,
        ...(visualBaseline ? { visualBaseline: visualBaseline.metadata } : {}),
        tokenSha256: createHash("sha256").update(token).digest("hex"),
      }),
      { mode: 0o600 },
    );
    await writeFile(path.join(jobDir, "token"), token, { mode: 0o600 });
    if (visualBaseline)
      await writeFile(path.join(jobDir, 'visual-baseline.png'), visualBaseline.image, { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]);
    internalCreated = true;
    await podman(["network", "create", externalNet]);
    externalCreated = true;
    await podman([
      "run",
      "-d",
      "--name",
      brokerName,
      "--network",
      internalNet,
      "--read-only",
      "--user",
      "65532:65532",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      "--cpus",
      "1",
      "--memory",
      "512m",
      "--pids-limit",
      "128",
      "--mount",
      `type=bind,source=${jobDir},target=/run/owerva,readonly`,
      BROKER_IMAGE,
    ]);
    brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);
    const worker = await podman(
      [
        "run",
        "--rm",
        "--name",
        browserName,
        "--network",
        internalNet,
        "--read-only",
        "--user",
        "pwuser",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "SYS_CHROOT",
        "--security-opt",
        "no-new-privileges:true",
        "--cpus",
        "1",
        "--memory",
        "1024m",
        "--pids-limit",
        "256",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=256m",
        "--tmpfs",
        "/scratch:rw,noexec,nosuid,nodev,size=256m",
        "--mount",
        `type=bind,source=${jobDir},target=/run/owerva,readonly`,
        "--mount",
        `type=bind,source=${artifactRoot},target=/artifacts`,
        "-e",
        `OWERA_EGRESS_BROKER=http://${brokerName}:8443`,
        "-e",
        "OWERA_BROKER_TOKEN_FILE=/run/owerva/token",
        "-e",
        "OWERA_BROWSER_JOB_FILE=/run/owerva/registration.json",
        "-e",
        "OWERA_ARTIFACTS_ROOT=/artifacts",
        "-e",
        "OWERA_LIVE_AUDIT=1",
        BROWSER_IMAGE,
      ],
      true,
      controller.signal,
    );
    const line = worker.stdout.trim().split(/\r?\n/).at(-1);
    if (!line)
      throw new Error(
        `Browser worker produced no result: ${worker.stderr.trim()}`,
      );
    const output = JSON.parse(line) as Record<string, unknown>;
    const run = AuditRun.parse(output.run);
    const result = AuditResult.parse(output.result);
    if (typeof output.artifactDir !== "string")
      throw new Error("Worker omitted artifact directory");
    return {
      run,
      result,
      exitCode: worker.code,
      artifactDir: path.join(artifactRoot, path.basename(output.artifactDir)),
      isStubCoverageOnly: output.isStubCoverageOnly === true,
    };
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    await podman(["rm", "-f", browserName], true).catch(() => {});
    if (brokerCreated)
      await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated)
      await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated)
      await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(jobDir) === artifactRoot)
      await rm(jobDir, { recursive: true, force: true });
  }
}
