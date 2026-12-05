import http from "node:http";
import net, { type Socket } from "node:net";
import { ApprovalRecord, WorkerJobPayload, type WorkerJobPayload as Job } from "@owerva/schema";
import { createScopePolicy, defaultDnsResolver, evaluateApproval,
  evaluateScopePolicy, hashApprovalRecord, validateResolvedAddress,
  type DnsResolver } from "@owerva/scope";

export interface TlsConnectBrokerOptions {
  readonly loadRegistration: () => Promise<unknown>;
  readonly resolver?: DnsResolver;
  /** Test seam only. Production always dials the verified numeric address. */
  readonly dial?: (address: string, port: number) => Socket;
}

const MAX_CONNECTIONS = 600;
const MAX_CONCURRENT = 8;
const MAX_TOTAL_BYTES = 20_000_000;
const MAX_SOCKET_BYTES = 512_000;
const MAX_DURATION_MS = 180_000;

function parseRegistration(raw: unknown): { job: Job; approval: ApprovalRecord; target: URL } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Missing TLS registration");
  const input = raw as Record<string, unknown>;
  const job = WorkerJobPayload.parse(input.job);
  const approval = ApprovalRecord.parse(input.liveApproval);
  const target = new URL(job.config.target.baseUrl);
  if (job.workerType !== "security" || job.requestedMode !== "passive" ||
      job.config.scope.mode !== "staging" || target.protocol !== "https:" ||
      (target.port && target.port !== "443") ||
      job.approvalSnapshot.record.approvalId !== approval.approvalId ||
      hashApprovalRecord(approval) !== job.approvalSnapshot.approvalDigest)
    throw new Error("Invalid TLS registration");
  const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
  if (!evaluateScopePolicy(policy, target.toString()).allowed)
    throw new Error("TLS target outside job scope");
  const decision = evaluateApproval({ approval: job.approvalSnapshot,
    targetUrl: target.toString(), environment: "staging", requestedMode: "passive",
    requestedMethod: "GET", requiresExternalEgress: true,
    requestedLimits: { maxRequests: job.config.scope.maxRequests,
      maxDurationMs: job.config.scope.maxDurationMs },
    lookupLiveApproval: id => id === approval.approvalId ? approval : undefined });
  if (!decision.allowed) throw new Error(`TLS approval denied: ${decision.code}`);
  return { job, approval, target };
}

/** Dedicated one-job CONNECT proxy. Attach it only to a private TLS scanner network. */
export function createTlsConnectBroker(options: TlsConnectBrokerOptions): http.Server {
  const resolver = options.resolver ?? defaultDnsResolver;
  const dial = options.dial ?? ((address: string, port: number) => net.connect({ host: address, port }));
  const started = Date.now();
  let connections = 0;
  let active = 0;
  let totalBytes = 0;
  const sockets = new Set<Socket>();
  const server = http.createServer((_req, res) => {
    res.writeHead(405, { connection: "close" }); res.end();
  });
  server.on("upgrade", (_req, socket) => socket.destroy());
  server.on("connect", (request, rawClient, head) => {
    const client = rawClient as Socket;
    void (async () => {
      const { job, target } = parseRegistration(await options.loadRegistration());
      const expected = `${target.hostname}:443`;
      if (request.url !== expected || head.length !== 0 ||
          connections >= Math.min(MAX_CONNECTIONS, job.config.scope.maxRequests) ||
          active >= MAX_CONCURRENT ||
          Date.now() - started >= Math.min(MAX_DURATION_MS, job.config.scope.maxDurationMs) ||
          totalBytes >= Math.min(MAX_TOTAL_BYTES, job.config.scope.maxBytes))
        throw new Error("TLS CONNECT denied by job scope or budget");
      const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
      const addresses = await resolver(target.hostname);
      if (addresses.length === 0) throw new Error("TLS DNS returned no addresses");
      for (const entry of addresses) {
        if (!validateResolvedAddress(entry.address, policy!).allowed)
          throw new Error("TLS DNS contained a forbidden address");
      }
      // Count before dialing so concurrent attempts cannot exceed the ceiling.
      connections += 1; active += 1;
      let upstream: Socket;
      try { upstream = dial(addresses[0]!.address, 443); }
      catch { active -= 1; throw new Error("TLS upstream dial failed"); }
      sockets.add(client); sockets.add(upstream);
      let socketBytes = 0;
      const closePair = () => { client.destroy(); upstream.destroy(); };
      const count = (chunk: Buffer) => {
        socketBytes += chunk.length; totalBytes += chunk.length;
        if (socketBytes > MAX_SOCKET_BYTES ||
            totalBytes > Math.min(MAX_TOTAL_BYTES, job.config.scope.maxBytes) ||
            Date.now() - started >= Math.min(MAX_DURATION_MS, job.config.scope.maxDurationMs))
          closePair();
      };
      client.on("data", count); upstream.on("data", count);
      client.setTimeout(15_000, closePair); upstream.setTimeout(15_000, closePair);
      upstream.once("connect", () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        client.pipe(upstream); upstream.pipe(client);
      });
      client.once("close", () => { active -= 1; sockets.delete(client); sockets.delete(upstream); upstream.destroy(); });
      upstream.once("close", () => client.destroy());
      upstream.once("error", closePair); client.once("error", closePair);
    })().catch(() => {
      client.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n", () => client.destroy());
    });
  });
  server.on("close", () => { for (const socket of sockets) socket.destroy(); });
  return server;
}
