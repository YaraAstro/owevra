import { readFile } from "node:fs/promises";
import { loadConfigFromString } from "@owerva/config";
import { runAudit, selectAllowedAuditors } from "@owerva/core";
import { ApprovalRecord, VisualBaseline, WorkerJobPayload } from "@owerva/schema";
import type { PinnedTransport } from "@owerva/scope";
import { createBrokerTransport } from "./index.js";

const PASSIVE_AUDITORS = new Set([
  "navigation",
  "responsive",
  "responsive-extended",
  "security",
  "discoverability",
  "technical-seo",
  "privacy",
  "compatibility",
  "experience",
  "accessibility",
  "performance",
  "visual",
]);

/** Runs the full passive audit inside the network-isolated browser container. */
export async function runLiveAuditJob() {
  const registrationPath = process.env.OWERA_BROWSER_JOB_FILE;
  const tokenPath = process.env.OWERA_BROKER_TOKEN_FILE;
  const brokerUrl = process.env.OWERA_EGRESS_BROKER;
  const artifactsRoot = process.env.OWERA_ARTIFACTS_ROOT;
  if (!registrationPath || !tokenPath || !brokerUrl || !artifactsRoot)
    throw new Error(
      "Live audit worker requires job, token, broker, and artifacts root",
    );

  const registration = JSON.parse(
    await readFile(registrationPath, "utf8"),
  ) as Record<string, unknown>;
  const job = WorkerJobPayload.parse(registration.job);
  const liveApproval = ApprovalRecord.parse(registration.liveApproval);
  if (
    job.workerType !== "browser" ||
    job.requestedMode !== "passive" ||
    job.config.scope.mode !== "staging"
  )
    throw new Error(
      "Live audit worker accepts passive staging browser jobs only",
    );
  if (liveApproval.approvalId !== job.approvalSnapshot.record.approvalId)
    throw new Error("Live approval does not match job snapshot");

  const token = (await readFile(tokenPath, "utf8")).trim();
  const visualBaseline = registration.visualBaseline
    ? {
        metadata: VisualBaseline.parse(registration.visualBaseline),
        image: await readFile('/run/owerva/visual-baseline.png'),
      }
    : undefined;
  const brokerFetch = createBrokerTransport(brokerUrl, job.jobId, token);
  const transport: PinnedTransport = (request) =>
    brokerFetch({
      url: request.url,
      method: request.method,
      headers: request.headers,
      signal: request.signal,
      maxResponseBytes: request.maxResponseBytes ?? job.config.scope.maxBytes,
    });

  const config = loadConfigFromString(JSON.stringify(job.config), {
    format: "json",
  });
  return runAudit({
    resolvedConfig: config,
    approval: job.approvalSnapshot,
    requestedMode: "passive",
    scopePolicyOptions: { allowNonFixtureModes: true },
    artifactsRoot,
    transport,
    brokerFetch,
    ...(visualBaseline ? { visualBaseline } : {}),
    auditors: selectAllowedAuditors(
      config.config.auditors.filter((name) => PASSIVE_AUDITORS.has(name)),
    ),
  });
}
