import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import type { BrokerFetch } from "@owerva/browser";
import { ApprovalRecord, WorkerJobPayload, type WorkerJobPayload as WorkerJob } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval, evaluateScopePolicy, hashApprovalRecord } from "@owerva/scope";
import { createBrokerTransport } from "./index.js";

const MAX_CAPTURE_PAGES = 3;
const MAX_RESPONSE_BYTES = 1_000_000;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

type Header = { name: string; value: string };

function headersToHar(headers: Record<string, string | string[] | undefined>): Header[] {
  const result: Header[] = [];
  for (const [name, raw] of Object.entries(headers)) {
    if (raw === undefined) continue;
    for (const value of Array.isArray(raw) ? raw : [raw]) {
      // Keep cookie attributes for passive checks without retaining cookie values.
      const safeValue = name.toLowerCase() === "set-cookie"
        ? value.replace(/^([^=;]+)=([^;]*)/, "$1=[redacted]") : value;
      result.push({ name, value: safeValue });
    }
  }
  return result;
}

function headerValue(headers: Record<string, string | string[] | undefined>, name: string): string {
  const raw = Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1];
  return Array.isArray(raw) ? (raw[0] ?? "") : (raw ?? "");
}

function harEntry(url: string, status: number, headers: Record<string, string | string[] | undefined>, body: Buffer) {
  const mimeType = headerValue(headers, "content-type").split(";")[0]?.trim() || "application/octet-stream";
  const textContent = /^(?:text\/|application\/(?:json|javascript|xml|.+\+json|.+\+xml))/.test(mimeType);
  return {
    startedDateTime: new Date().toISOString(), time: 0,
    request: {
      method: "GET", url, httpVersion: "HTTP/1.1", cookies: [],
      headers: [{ name: "Accept", value: "text/html,application/xhtml+xml" }],
      queryString: [], headersSize: -1, bodySize: 0,
    },
    response: {
      status, statusText: "", httpVersion: "HTTP/1.1", cookies: [],
      headers: headersToHar(headers),
      content: {
        size: body.length, mimeType,
        text: textContent ? body.toString("utf8") : body.toString("base64"),
        ...(textContent ? {} : { encoding: "base64" }),
      },
      redirectURL: headerValue(headers, "location"), headersSize: -1, bodySize: body.length,
    },
    cache: {}, timings: { send: 0, wait: 0, receive: 0 },
  };
}

/** Capture only owner-approved GET responses through the broker; no direct target socket. */
export async function captureApprovedHar(input: {
  job: WorkerJob;
  liveApproval: ApprovalRecord;
  brokerFetch: BrokerFetch;
  outputPath: string;
}): Promise<{ entries: number; bytes: number; sha256: string }> {
  const { job, liveApproval, brokerFetch, outputPath } = input;
  if (job.workerType !== "browser" || job.requestedMode !== "passive" ||
      job.config.scope.mode !== "staging" || job.requestedTestAccountRef ||
      job.config.scope.maxPages > MAX_CAPTURE_PAGES ||
      job.config.scope.maxRequests > 100 || job.config.scope.maxBytes > 10_000_000 ||
      !liveApproval.allowedMethods.includes("GET"))
    throw new Error("HAR capture accepts bounded unauthenticated passive staging GET jobs only");
  if (hashApprovalRecord(liveApproval) !== job.approvalSnapshot.approvalDigest)
    throw new Error("Live approval differs from the captured job approval");
  for (const approval of [job.approvalSnapshot, liveApproval]) {
    const decision = evaluateApproval({
      approval, targetUrl: job.config.target.baseUrl, environment: "staging",
      requestedMode: "passive", requiresExternalEgress: true,
      requestedLimits: {
        maxRequests: job.config.scope.maxRequests,
        maxDurationMs: job.config.scope.maxDurationMs,
      },
    });
    if (!decision.allowed) throw new Error(`${decision.code}: ${decision.reason}`);
  }
  const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
  if (!policy) throw new Error("Scope policy unavailable");
  const budget = new BudgetTracker(job.config.scope);
  const urls = [job.config.target.baseUrl,
    ...(job.config.target.routes ?? []).map((route) => new URL(route, job.config.target.baseUrl).toString())];
  if (urls.length > job.config.scope.maxPages)
    throw new Error("HAR capture routes exceed the approved page ceiling");
  const entries: ReturnType<typeof harEntry>[] = [];
  for (const initialUrl of urls) {
    const page = budget.reservePage(0);
    if (!page.allowed) throw new Error(page.reason);
    let current = initialUrl;
    for (let redirect = 0; redirect <= 5; redirect += 1) {
      const scope = evaluateScopePolicy(policy, current);
      if (!scope.allowed) throw new Error(`HAR capture scope denied: ${scope.reason}`);
      if (scope.url.protocol !== "https:") throw new Error("HAR capture requires HTTPS");
      const request = budget.reserveRequest(redirect ? "redirect" : "navigation");
      if (!request.allowed) throw new Error(request.reason);
      const response = await brokerFetch({
        url: scope.url, method: "GET",
        headers: { accept: "text/html,application/xhtml+xml" },
        signal: budget.signal,
        maxResponseBytes: Math.min(MAX_RESPONSE_BYTES, budget.remainingBytes),
      });
      const bytes = budget.recordBytes(response.body.length);
      if (!bytes.allowed) throw new Error(bytes.reason);
      entries.push(harEntry(scope.normalized, response.status, response.headers, response.body));
      if (!REDIRECT_STATUSES.has(response.status)) break;
      if (redirect === 5) throw new Error("HAR capture redirect limit exceeded");
      const location = headerValue(response.headers, "location");
      if (!location) throw new Error("Redirect response missing Location");
      current = new URL(location, scope.url).toString();
    }
  }
  if (entries.length === 0) throw new Error("HAR capture produced no responses");
  const har = JSON.stringify({ log: { version: "1.2",
    creator: { name: "Owerva brokered capture", version: "1.0.0" }, entries } });
  await writeFile(outputPath, har, { flag: "wx", mode: 0o600 });
  return { entries: entries.length, bytes: Buffer.byteLength(har),
    sha256: createHash("sha256").update(har).digest("hex") };
}

export async function runHarCaptureFromEnvironment() {
  const registrationPath = process.env.OWERA_BROWSER_JOB_FILE;
  const tokenPath = process.env.OWERA_BROKER_TOKEN_FILE;
  const brokerUrl = process.env.OWERA_EGRESS_BROKER;
  if (!registrationPath || !tokenPath || !brokerUrl)
    throw new Error("HAR capture requires registration, token, and broker");
  const registration = JSON.parse(await readFile(registrationPath, "utf8")) as Record<string, unknown>;
  const job = WorkerJobPayload.parse(registration.job);
  const liveApproval = ApprovalRecord.parse(registration.liveApproval);
  const token = (await readFile(tokenPath, "utf8")).trim();
  return captureApprovedHar({ job, liveApproval,
    brokerFetch: createBrokerTransport(brokerUrl, job.jobId, token),
    outputPath: "/capture/input.har" });
}
