import {
  openApprovedPage,
  type BrowserLauncher,
  type BrokerFetch,
} from "@owerva/browser";
import {
  assertNoStorageStateExport,
  runWorkerProcess,
  type RunWorkerProcessOptions,
  type WorkerHandler,
} from "@owerva/core";
import { AuditResult, type WorkerResultEnvelope } from "@owerva/schema";
import { readFile } from "node:fs/promises";
import http from "node:http";
import type { DnsResolver } from "@owerva/scope";

export interface BrowserWorkerOptions {
  readonly chromiumSandbox?: boolean;
  readonly resolver?: DnsResolver;
  readonly browserLauncher?: BrowserLauncher;
  readonly storageStatePath?: unknown;
  readonly exportStorageState?: unknown;
  readonly egressBrokerUrl?: string;
  readonly brokerTokenFile?: string;
}

/** Sends a bounded HTTP request to the job-authorized broker. The broker ignores
 * worker-side DNS claims and resolves, validates, and pins the destination itself. */
export function createBrokerTransport(
  url: string,
  jobId: string,
  token: string,
): BrokerFetch {
  const endpoint = new URL("/v1/fetch", url);
  if (endpoint.protocol !== "http:" || !endpoint.hostname || !token)
    throw new Error("Invalid egress broker configuration");
  return (request) =>
    new Promise((resolve, reject) => {
      const payload = Buffer.from(
        JSON.stringify({
          jobId,
          url: request.url.toString(),
          method: request.method,
          headers: request.headers,
          ...(request.body ? { bodyBase64: request.body.toString("base64") } : {}),
        }),
      );
      const connection = http.request(
        {
          hostname: endpoint.hostname,
          port: endpoint.port || 80,
          path: endpoint.pathname,
          method: "POST",
          signal: request.signal,
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
            "content-length": payload.length,
          },
        },
        (response) => {
          const chunks: Buffer[] = [];
          let bytes = 0;
          response.on("data", (chunk: Buffer) => {
            bytes += chunk.length;
            if (
              bytes >
              Math.ceil(((request.maxResponseBytes ?? 10_000_000) * 4) / 3) +
                65536
            ) {
              response.destroy(
                new Error("Broker response exceeds byte budget"),
              );
              return;
            }
            chunks.push(chunk);
          });
          response.on("error", reject);
          response.on("end", () => {
            try {
              const result = JSON.parse(
                Buffer.concat(chunks).toString("utf8"),
              ) as Record<string, unknown>;
              if (
                response.statusCode !== 200 ||
                typeof result.status !== "number" ||
                typeof result.bodyBase64 !== "string" ||
                typeof result.headers !== "object" ||
                result.headers === null
              )
                throw new Error(
                  typeof result.error === "string"
                    ? result.error
                    : "Egress broker denied request",
                );
              const body = Buffer.from(result.bodyBase64, "base64");
              if (body.length > (request.maxResponseBytes ?? 10_000_000))
                throw new Error("Broker response exceeds byte budget");
              resolve({
                status: result.status,
                headers: result.headers as Record<
                  string,
                  string | string[] | undefined
                >,
                body,
              });
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      connection.on("error", reject);
      connection.end(payload);
    });
}

export function createBrowserWorkerHandler(
  workerOptions: BrowserWorkerOptions = {},
): WorkerHandler {
  assertNoStorageStateExport(workerOptions);

  return {
    workerType: "browser",
    version: "0.1.0",

    async execute(ctx) {
      const brokerUrl =
        workerOptions.egressBrokerUrl ?? process.env.OWERA_EGRESS_BROKER;
      let brokerFetch: BrokerFetch | undefined;
      if (ctx.policy.mode !== "fixture") {
        if (!brokerUrl)
          throw new Error("Live browser worker requires egress broker");
        const tokenPath =
          workerOptions.brokerTokenFile ?? process.env.OWERA_BROKER_TOKEN_FILE;
        if (!tokenPath)
          throw new Error("Live browser worker requires broker token file");
        const token = (await readFile(tokenPath, "utf8")).trim();
        brokerFetch = createBrokerTransport(brokerUrl, ctx.job.jobId, token);
      }
      const browser = ctx.job.config.browsers[0] ?? "chromium";
      const viewport = ctx.job.config.viewports[0] ?? {
        width: 375,
        height: 812,
      };
      const isAuthenticated = ctx.job.requestedTestAccountRef !== undefined;
      const allowCapture =
        ctx.job.allowAuthenticatedCapture === true || !isAuthenticated;
      const captureScreenshot =
        allowCapture && ctx.job.config.evidence.screenshots === "always";

      const pageOutcome = await openApprovedPage(
        {
          url: ctx.job.config.target.baseUrl,
          browser,
          viewport,
          captureScreenshot,
        },
        {
          policy: ctx.policy,
          budget: ctx.budget,
          chromiumSandbox: workerOptions.chromiumSandbox ?? true,
          ...(workerOptions.resolver
            ? { resolver: workerOptions.resolver }
            : {}),
          ...(brokerFetch ? { brokerFetch } : {}),
          ...(workerOptions.browserLauncher
            ? { browserLauncher: workerOptions.browserLauncher }
            : {}),
        },
        ctx.signal,
      );

      if (pageOutcome.outcome !== "completed") {
        return AuditResult.parse({
          runId: ctx.job.runId,
          results: [
            {
              ruleId: "worker.browser.navigation",
              ruleVersion: "1.0.0",
              targetId: ctx.job.config.target.baseUrl,
              outcome: pageOutcome.outcome,
              evidenceIds: [],
              reason: pageOutcome.reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: ctx.job.config.target.baseUrl,
              ruleId: "worker.browser.navigation",
              environment: { browser, viewport },
              planned: true,
              outcome: pageOutcome.outcome,
              reason: pageOutcome.reason,
            },
          ],
          artifacts: [],
        });
      }

      const artifacts = [];
      const logEvidence = await ctx.evidenceStore.put({
        kind: "network-log",
        mime: "application/json",
        content: JSON.stringify({
          finalUrl: pageOutcome.snapshot.finalUrl,
          status: pageOutcome.snapshot.status,
          requests: pageOutcome.snapshot.requests,
        }),
        source: "worker-browser",
        sourceVersion: "0.1.0",
        hint: "browser-network",
      });
      artifacts.push(logEvidence);

      if (pageOutcome.snapshot.screenshot && allowCapture) {
        const shotEvidence = await ctx.evidenceStore.put({
          kind: "screenshot",
          mime: "image/png",
          content: pageOutcome.snapshot.screenshot,
          source: "worker-browser",
          sourceVersion: "0.1.0",
          hint: "browser-page",
        });
        artifacts.push(shotEvidence);
      }

      return AuditResult.parse({
        runId: ctx.job.runId,
        results: [
          {
            ruleId: "worker.browser.navigation",
            ruleVersion: "1.0.0",
            targetId: ctx.job.config.target.baseUrl,
            outcome: "passed",
            evidenceIds: artifacts.map((a) => a.id),
          },
        ],
        findings: [],
        coverage: [
          {
            targetId: ctx.job.config.target.baseUrl,
            ruleId: "worker.browser.navigation",
            environment: { browser, viewport },
            planned: true,
            outcome: "passed",
          },
        ],
        artifacts,
      });
    },
  };
}

export async function runBrowserWorkerJob(
  options: RunWorkerProcessOptions,
  workerOptions: BrowserWorkerOptions = {},
): Promise<WorkerResultEnvelope> {
  const brokerConfigured = Boolean(
    workerOptions.egressBrokerUrl ?? process.env.OWERA_EGRESS_BROKER,
  );
  return runWorkerProcess(createBrowserWorkerHandler(workerOptions), {
    ...options,
    scopePolicyOptions: {
      ...options.scopePolicyOptions,
      allowNonFixtureModes:
        brokerConfigured &&
        options.scopePolicyOptions?.allowNonFixtureModes === true,
    },
  });
}
