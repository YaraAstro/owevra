import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { PINNED_ZAP_TOOL, runZapAudit } from "@owerva/adapter-zap";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval } from "@owerva/scope";
import { podman } from "./live.js";

const BROKER_IMAGE = "localhost/owerva-egress-broker:local";
const BROWSER_IMAGE = "localhost/owerva-browser-worker:local";

/** Record approved responses through the broker, then scan the recording offline. */
export async function runPassiveZapScan(configFile: string, approvalFile: string) {
  const config = (await loadConfigFile(configFile)).config;
  const approval = ApprovalRecord.parse(JSON.parse(await readFile(approvalFile, "utf8")));
  const target = new URL(config.target.baseUrl);
  if (config.scope.mode !== "staging" || target.protocol !== "https:" ||
      config.scope.maxPages > 3 || config.scope.maxDepth > 0 ||
      config.scope.maxRequests > 20 || config.scope.maxBytes > 2_000_000 ||
      config.scope.maxDurationMs > 120_000 ||
      (config.target.routes?.length ?? 0) > 2 || config.target.includeSitemap ||
      (config.journeys?.length ?? 0) > 0 || !approval.allowedMethods.includes("GET"))
    throw new ConfigValidationError("Passive ZAP capture requires HTTPS staging, <=3 pages, depth 0, <=20 GET requests, <=2 MB, <=120 seconds, and no journeys or sitemap");
  const decision = evaluateApproval({ approval, targetUrl: target.toString(),
    environment: "staging", requestedMode: "passive", requiresExternalEgress: true,
    requestedLimits: { maxRequests: config.scope.maxRequests,
      maxDurationMs: config.scope.maxDurationMs } });
  if (!decision.allowed) throw new ConfigValidationError(`${decision.code}: ${decision.reason}`);
  const policy = createScopePolicy(config, { allowNonFixtureModes: true });
  if (!policy) throw new ConfigValidationError("Scope policy unavailable");
  for (const image of [BROKER_IMAGE, BROWSER_IMAGE, PINNED_ZAP_TOOL.containerImage]) {
    const exists = await podman(["image", "exists", image], true);
    if (exists.code !== 0)
      throw new ConfigValidationError(`Required contained worker image is not cached: ${image}`);
  }

  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const scratch = await mkdtemp(path.join(artifactRoot, ".zap-passive-"));
  const suffix = randomBytes(5).toString("hex");
  const internalNet = `ow_zap_internal_${suffix}`;
  const externalNet = `ow_zap_external_${suffix}`;
  const brokerName = `ow_zap_broker_${suffix}`;
  const captureName = `ow_zap_capture_${suffix}`;
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(new Error("Passive capture timed out")), config.scope.maxDurationMs);
  const onSignal = () => abort.abort(new Error("Passive scan cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId: `job-zap-${suffix}`, runId: `run-zap-${suffix}`,
      workerType: "browser", config, approval, requestedMode: "passive",
      requiresExternalEgress: true,
      ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs, scratchLimitMb: 128 },
    });
    const token = randomBytes(32).toString("base64url");
    await writeFile(path.join(scratch, "registration.json"), JSON.stringify({
      job, liveApproval: approval,
      tokenSha256: createHash("sha256").update(token).digest("hex"),
    }), { mode: 0o600 });
    await writeFile(path.join(scratch, "token"), token, { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]);
    internalCreated = true;
    await podman(["network", "create", externalNet]);
    externalCreated = true;
    await podman(["run", "-d", "--name", brokerName, "--network", internalNet,
      "--read-only", "--user", "65532:65532", "--cap-drop", "ALL",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "512m", "--pids-limit", "128",
      "--mount", `type=bind,source=${scratch},target=/run/owerva,readonly`, BROKER_IMAGE]);
    brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);
    const capture = await podman(["run", "--rm", "--name", captureName,
      "--network", internalNet, "--read-only", "--user", "pwuser",
      "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "1024m", "--pids-limit", "256",
      "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
      "--mount", `type=bind,source=${scratch},target=/run/owerva,readonly`,
      "--mount", `type=bind,source=${scratch},target=/capture`,
      "-e", `OWERA_EGRESS_BROKER=http://${brokerName}:8443`,
      "-e", "OWERA_BROKER_TOKEN_FILE=/run/owerva/token",
      "-e", "OWERA_BROWSER_JOB_FILE=/run/owerva/registration.json",
      "-e", "OWERA_CAPTURE_HAR=1", BROWSER_IMAGE], false, abort.signal);
    const metadata = JSON.parse(capture.stdout.trim().split(/\r?\n/).at(-1) ?? "null") as
      { entries?: number; bytes?: number; sha256?: string } | null;
    const har = await readFile(path.join(scratch, "input.har"));
    if (!metadata || !metadata.entries || metadata.entries > config.scope.maxRequests ||
        metadata.bytes !== har.length ||
        metadata.sha256 !== createHash("sha256").update(har).digest("hex"))
      throw new Error("Brokered capture metadata does not match the recorded HAR");
    // Stop the only external egress path before the scanner starts.
    await podman(["rm", "-f", brokerName]);
    brokerCreated = false;
    await podman(["network", "rm", externalNet]);
    externalCreated = false;
    await podman(["network", "rm", internalNet]);
    internalCreated = false;

    const evidence: { id: string; kind: string; sha256: string; content: string }[] = [];
    const result = await runZapAudit({
      runId: job.runId, jobId: job.jobId, config, approval,
      requestedMode: "passive", requiresExternalEgress: false,
      policy, budget: new BudgetTracker(config.scope),
      environment: { browser: "chromium", viewport: config.viewports[0]! },
      runtime: "podman", networkName: "none", passiveHar: har,
      ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs, scratchLimitMb: 128 },
      recordEvidence: async (item) => {
        const sha256 = createHash("sha256").update(item.content).digest("hex");
        const id = `zap-${sha256.slice(0, 16)}`;
        evidence.push({ id, kind: item.kind, sha256, content: item.content });
        return { id };
      },
    });
    const outputPath = path.join(artifactRoot, `zap-passive-${suffix}.json`);
    await writeFile(outputPath, JSON.stringify({
      target: target.toString(), runId: job.runId, approvalId: approval.approvalId,
      capture: { entries: metadata.entries, bytes: metadata.bytes, sha256: metadata.sha256 },
      scannerNetwork: "none", result, evidence,
    }, null, 2), { flag: "wx", mode: 0o600 });
    return { outputPath, result, capture: metadata };
  } finally {
    clearTimeout(timer);
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    await podman(["rm", "-f", captureName], true).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated) await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated) await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(scratch) === artifactRoot)
      await rm(scratch, { recursive: true, force: true });
  }
}
