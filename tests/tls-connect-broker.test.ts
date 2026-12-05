import net from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import { WorkerBroker } from "../packages/core/dist/index.js";
import { ApprovalRecord } from "../packages/schema/dist/index.js";
import { createTlsConnectBroker } from "../workers/egress-broker/dist/tls-connect.js";
import type { Server } from "node:net";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))));
});

function registration() {
  const now = Date.now();
  const origin = "https://tls.example.com";
  const config = loadConfigFromString(JSON.stringify({ version: 1, profile: "quick",
    target: { baseUrl: origin }, scope: { mode: "staging", allowedOrigins: [origin],
      maxRequests: 10, maxBytes: 100000, maxDurationMs: 30000 } }), { format: "json" }).config;
  const approval = ApprovalRecord.parse({ approvalId: "tls-connect-test", project: "test",
    operator: "tester", permissionReference: "TLS-TEST", permissionBasis: "written-authorization",
    domainOwnershipOnly: false, environment: "staging", allowedOrigins: [origin],
    allowedModes: ["passive"], allowedMethods: ["GET"], permittedTestAccountRefs: [],
    limits: { maxRequestsPerSecond: 100, maxRequests: 10, maxDurationMs: 30000,
      maxPages: 1, maxBytes: 100000 },
    issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60000).toISOString(),
    revoked: false, reviewer: { reviewerId: "reviewer", status: "approved",
      reviewedAt: new Date(now - 1000).toISOString(), writtenApprovalRef: "TLS-TEST",
      approvedModes: ["passive"], approvedEgress: true } });
  const job = new WorkerBroker().prepareJob({ jobId: "tls-job", runId: "tls-run",
    workerType: "security", config, approval, requestedMode: "passive",
    requiresExternalEgress: true, ceilings: { cpus: 1, memoryMb: 256,
      pidsLimit: 64, timeoutMs: 30000, scratchLimitMb: 64 } });
  return { job, liveApproval: approval };
}

async function connectRequest(port: number, authority: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    let response = "";
    socket.setTimeout(3000, () => socket.destroy(new Error("CONNECT timed out")));
    socket.on("connect", () => socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`));
    socket.on("data", chunk => { response += chunk.toString(); socket.end(); });
    socket.on("error", reject);
    socket.on("close", () => resolve(response));
  });
}

describe("T31 TLS-only CONNECT boundary", () => {
  it("dials only an approved authority at a validated numeric address", async () => {
    const upstream = net.createServer(socket => socket.on("data", bytes => socket.write(bytes)));
    servers.push(upstream);
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const addr = upstream.address();
    if (!addr || typeof addr === "string") throw new Error("No upstream port");
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      dial: (address, port) => {
        expect(address).toBe("93.184.215.14"); expect(port).toBe(443);
        dialCount += 1;
        return net.connect(addr.port, "127.0.0.1");
      } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    expect(await connectRequest(proxy.port, "other.example.com:443")).toContain("403 Forbidden");
    expect(dialCount).toBe(0);
    expect(await connectRequest(proxy.port, "tls.example.com:443")).toContain("200 Connection Established");
    expect(dialCount).toBe(1);
  });

  it("rejects mixed public/private DNS answers before opening a socket", async () => {
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 },
        { address: "169.254.169.254", family: 4 }],
      dial: () => { dialCount += 1; throw new Error("Must not dial"); } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    expect(await connectRequest(proxy.port, "tls.example.com:443")).toContain("403 Forbidden");
    expect(dialCount).toBe(0);
  });
});
