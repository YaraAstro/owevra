import { createHash, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import {
  ApprovalRecord,
  WorkerJobPayload,
  type WorkerJobPayload as Job,
} from "@owerva/schema";
import {
  BudgetTracker,
  constrainedFetch,
  createScopePolicy,
  evaluateApproval,
  evaluateScopePolicy,
  type DnsResolver,
  type PinnedTransport,
} from "@owerva/scope";

const MAX_API_BYTES = 64 * 1024;
const MAX_AUTH_BODY_BYTES = 4 * 1024;
const MAX_REQUEST_HEADERS = 32;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const HOP_HEADERS =
  /^(host|connection|proxy-.*|transfer-encoding|content-length|upgrade|te|trailer)$/i;

export interface BrokerRegistration {
  readonly job: Job;
  readonly tokenSha256: string;
  readonly liveApproval: Job["approvalSnapshot"]["record"];
}

export interface BrokerOptions {
  readonly loadRegistration: () => Promise<unknown>;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
}

function json(res: ServerResponse, status: number, value: unknown): void {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": body.length,
    "cache-control": "no-store",
  });
  res.end(body);
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > MAX_API_BYTES) throw new Error("Broker request too large");
    chunks.push(buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function safeHeaders(input: unknown): Record<string, string> | null {
  if (typeof input !== "object" || input === null || Array.isArray(input))
    return null;
  const entries = Object.entries(input);
  if (entries.length > MAX_REQUEST_HEADERS) return null;
  const result: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (
      !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key) ||
      HOP_HEADERS.test(key) ||
      typeof value !== "string" ||
      /[\r\n]/.test(value) ||
      value.length > 8192
    )
      return null;
    result[key] = value;
  }
  return result;
}

function parseRegistration(input: unknown): BrokerRegistration {
  if (typeof input !== "object" || input === null)
    throw new Error("Missing broker registration");
  const raw = input as Record<string, unknown>;
  const job = WorkerJobPayload.parse(raw.job);
  const liveApproval = ApprovalRecord.parse(raw.liveApproval);
  if (
    job.workerType !== "browser" ||
    job.config.scope.mode === "fixture" ||
    typeof raw.tokenSha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(raw.tokenSha256)
  )
    throw new Error("Invalid broker registration");
  if (
    job.approvalSnapshot.jobId !== job.jobId ||
    job.approvalSnapshot.runId !== job.runId ||
    liveApproval.approvalId !== job.approvalSnapshot.record.approvalId
  )
    throw new Error("Mismatched broker registration");
  return { job, tokenSha256: raw.tokenSha256, liveApproval };
}

function readApprovedAuthBody(
  input: Record<string, unknown>,
  headers: Record<string, string>,
  target: URL,
  job: Job,
): Buffer | undefined {
  if (input.method !== "POST") {
    if (input.bodyBase64 !== undefined) throw new Error("Unexpected broker request body");
    return undefined;
  }
  if (
    job.requestedMode !== "authenticated-read" ||
    job.deeperScanningEnabled !== true ||
    !job.requestedTestAccountRef ||
    target.protocol !== "https:" ||
    !target.hostname.endsWith(".supabase.co") ||
    target.pathname !== "/auth/v1/token" ||
    target.searchParams.size !== 1 ||
    target.searchParams.get("grant_type") !== "password" ||
    !Object.entries(headers).some(([name, value]) =>
      name.toLowerCase() === "content-type" && /^application\/json(?:;|$)/i.test(value)) ||
    typeof input.bodyBase64 !== "string" ||
    input.bodyBase64.length > Math.ceil(MAX_AUTH_BODY_BYTES * 4 / 3) + 4 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(input.bodyBase64)
  ) throw new Error("Unapproved authentication request");
  const body = Buffer.from(input.bodyBase64, "base64");
  if (body.length > MAX_AUTH_BODY_BYTES ||
      body.toString("base64") !== input.bodyBase64)
    throw new Error("Invalid authentication request body");
  let parsed: unknown;
  try { parsed = JSON.parse(body.toString("utf8")); }
  catch { throw new Error("Invalid authentication request body"); }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
    throw new Error("Invalid authentication request body");
  const data = parsed as Record<string, unknown>;
  const keys = Object.keys(data).sort().join(",");
  const hasEmptyMeta = keys === "email,gotrue_meta_security,password" &&
    typeof data.gotrue_meta_security === "object" &&
    data.gotrue_meta_security !== null &&
    !Array.isArray(data.gotrue_meta_security) &&
    Object.keys(data.gotrue_meta_security).length === 0;
  if ((keys !== "email,password" && !hasEmptyMeta) ||
      typeof data.email !== "string" || !data.email.includes("@") ||
      typeof data.password !== "string" || data.password.length < 1)
    throw new Error("Invalid authentication request body");
  return body;
}

function authorizedToken(raw: string | undefined, digest: string): boolean {
  if (!raw || !/^Bearer [A-Za-z0-9_-]{32,256}$/.test(raw)) return false;
  const actual = createHash("sha256").update(raw.slice(7)).digest();
  return timingSafeEqual(actual, Buffer.from(digest, "hex"));
}

/** The registry is read for every request so revocation or removal fails closed. */
export function createEgressBroker(options: BrokerOptions): http.Server {
  const budgets = new Map<string, BudgetTracker>();
  const requestTimes = new Map<string, number[]>();
  const authAttempts = new Set<string>();
  const server = http.createServer(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/v1/fetch") {
      json(res, 404, { error: "Unknown broker endpoint" });
      return;
    }
    try {
      const registration = parseRegistration(await options.loadRegistration());
      if (
        !authorizedToken(
          headerValue(req.headers.authorization),
          registration.tokenSha256,
        )
      ) {
        json(res, 403, { error: "Broker job token denied" });
        return;
      }
      const body = await readJson(req);
      if (typeof body !== "object" || body === null || Array.isArray(body))
        throw new Error("Invalid broker request");
      const input = body as Record<string, unknown>;
      const { job, liveApproval } = registration;
      if (
        input.jobId !== job.jobId ||
        typeof input.url !== "string" ||
        input.url.length > 8192 ||
        !["GET", "HEAD", "OPTIONS", "POST"].includes(String(input.method))
      )
        throw new Error("Unapproved broker request");
      const headers = safeHeaders(input.headers);
      if (!headers) throw new Error("Invalid broker headers");
      const requestBody = readApprovedAuthBody(input, headers, new URL(input.url), job);
      const policy = createScopePolicy(job.config, {
        allowNonFixtureModes: true,
      });
      const scope = evaluateScopePolicy(policy, input.url);
      if (!scope.allowed || !policy)
        throw new Error(
          scope.allowed ? "Scope policy unavailable" : scope.reason,
        );
      const approval = evaluateApproval({
        approval: job.approvalSnapshot,
        targetUrl: scope.normalized,
        environment: job.config.scope.mode,
        requestedMode: job.requestedMode,
        requestedMethod: input.method as "GET" | "HEAD" | "OPTIONS" | "POST",
        requiresExternalEgress: job.config.scope.mode !== "fixture",
        deeperScanningEnabled: job.deeperScanningEnabled ?? false,
        ...(job.requestedTestAccountRef
          ? {
              authenticated: true,
              requestedTestAccountRef: job.requestedTestAccountRef,
            }
          : {}),
        lookupLiveApproval: (id) =>
          id === liveApproval.approvalId ? liveApproval : undefined,
      });
      if (!approval.allowed)
        throw new Error(`${approval.code}: ${approval.reason}`);
      const snapshotApproval = evaluateApproval({
        approval: job.approvalSnapshot,
        targetUrl: scope.normalized,
        environment: job.config.scope.mode,
        requestedMode: job.requestedMode,
        requestedMethod: input.method as "GET" | "HEAD" | "OPTIONS" | "POST",
        requiresExternalEgress: true,
        deeperScanningEnabled: job.deeperScanningEnabled ?? false,
        ...(job.requestedTestAccountRef
          ? {
              authenticated: true,
              requestedTestAccountRef: job.requestedTestAccountRef,
            }
          : {}),
      });
      if (!snapshotApproval.allowed)
        throw new Error(`${snapshotApproval.code}: ${snapshotApproval.reason}`);
      const key = `${job.jobId}:${registration.tokenSha256}`;
      if (requestBody) {
        if (authAttempts.has(key)) throw new Error("Authentication attempt limit exceeded");
        authAttempts.add(key);
      }
      let budget = budgets.get(key);
      if (!budget) {
        budget = new BudgetTracker({
          maxPages: Math.min(
            job.config.scope.maxPages,
            approval.enforcedLimits.maxPages ?? job.config.scope.maxPages,
            snapshotApproval.enforcedLimits.maxPages ??
              job.config.scope.maxPages,
          ),
          maxDepth: job.config.scope.maxDepth,
          maxRequests: Math.min(
            job.config.scope.maxRequests,
            approval.enforcedLimits.maxRequests,
            snapshotApproval.enforcedLimits.maxRequests,
          ),
          maxDurationMs: Math.min(
            job.config.scope.maxDurationMs,
            approval.enforcedLimits.maxDurationMs,
            snapshotApproval.enforcedLimits.maxDurationMs,
            job.ceilings.timeoutMs,
          ),
          maxBytes: Math.min(
            job.config.scope.maxBytes,
            approval.enforcedLimits.maxBytes ?? job.config.scope.maxBytes,
            snapshotApproval.enforcedLimits.maxBytes ??
              job.config.scope.maxBytes,
          ),
        });
        budgets.set(key, budget);
      }
      const now = Date.now();
      const rate = Math.min(
        approval.enforcedLimits.maxRequestsPerSecond,
        snapshotApproval.enforcedLimits.maxRequestsPerSecond,
      );
      const recent = (requestTimes.get(key) ?? []).filter(
        (time) => now - time < Math.max(1000, 1000 / rate),
      );
      if (
        (rate < 1 && recent.some((time) => now - time < 1000 / rate)) ||
        (rate >= 1 && recent.length >= Math.floor(rate))
      )
        throw new Error("Request rate budget exceeded");
      recent.push(now);
      requestTimes.set(key, recent);
      const fetchOptions = {
        policy,
        budget,
        method: input.method as string,
        headers,
        ...(requestBody ? { body: requestBody } : {}),
        followRedirects: false,
        ...(options.resolver ? { resolver: options.resolver } : {}),
        ...(options.transport ? { transport: options.transport } : {}),
      };
      let result = await constrainedFetch(scope.normalized, fetchOptions);
      // A read-only asset may be reset by the remote server during a burst.
      // Each attempt rechecks DNS/IP and consumes another request from the job budget.
      if (input.method === "GET" && result.outcome === "scanner-error" &&
          result.reason.startsWith("Transport error for ") && !budget.cancelled) {
        result = await constrainedFetch(scope.normalized, fetchOptions);
      }
      if (result.outcome !== "completed") {
        json(res, result.outcome === "not-tested" ? 403 : 502, {
          error: result.reason,
        });
        return;
      }
      if (REDIRECTS.has(result.status)) {
        const location = headerValue(result.headers.location);
        if (location) {
          const redirected = new URL(location, scope.url).toString();
          const redirectScope = evaluateScopePolicy(policy, redirected);
          const redirectApproval = evaluateApproval({
            approval: job.approvalSnapshot,
            targetUrl: redirected,
            environment: job.config.scope.mode,
            requestedMode: job.requestedMode,
            requestedMethod: input.method as "GET" | "HEAD" | "OPTIONS" | "POST",
            requiresExternalEgress: job.config.scope.mode !== "fixture",
            deeperScanningEnabled: job.deeperScanningEnabled ?? false,
            lookupLiveApproval: (id) =>
              id === liveApproval.approvalId ? liveApproval : undefined,
          });
          if (!redirectScope.allowed || !redirectApproval.allowed)
            throw new Error("Redirect destination denied");
        }
      }
      json(res, 200, {
        status: result.status,
        headers: result.headers,
        bodyBase64: result.body.toString("base64"),
      });
    } catch (error) {
      json(res, 403, {
        error: error instanceof Error ? error.message : "Broker request denied",
      });
    }
  });
  // The API only brokers bounded HTTP requests. Never turn it into a tunnel,
  // even if a client bypasses Playwright's request and WebSocket handlers.
  server.on("upgrade", (_request, socket) => socket.destroy());
  server.on("connect", (_request, socket) => socket.destroy());
  return server;
}

export async function startEgressBroker(): Promise<http.Server> {
  const file = process.env.OWERA_BROKER_REGISTRATION_FILE;
  if (!file) throw new Error("OWERA_BROKER_REGISTRATION_FILE is required");
  const broker = createEgressBroker({
    loadRegistration: async () => JSON.parse(await readFile(file, "utf8")),
  });
  const port = Number(process.env.OWERA_BROKER_PORT ?? 8443);
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error("Invalid broker port");
  await new Promise<void>((resolve, reject) =>
    broker.once("error", reject).listen(port, "0.0.0.0", resolve),
  );
  return broker;
}
