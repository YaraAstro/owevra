import { createHash, randomBytes } from "node:crypto";
import { connect } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import { WorkerBroker } from "../packages/core/dist/index.js";
import { ApprovalRecord } from "../packages/schema/dist/index.js";
import { createEgressBroker } from "../workers/egress-broker/dist/index.js";
import { createBrokerTransport } from "../workers/browser/dist/index.js";
import type { Server } from "node:http";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(
    servers
      .splice(0)
      .map(
        (server) =>
          new Promise<void>((resolve) => server.close(() => resolve())),
      ),
  );
});

function registration() {
  const now = Date.now();
  const origin = "https://staging.example.com";
  const config = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: "quick",
      target: { baseUrl: `${origin}/good` },
      scope: { mode: "staging", allowedOrigins: [origin], maxRequests: 2 },
    }),
    { format: "json" },
  ).config;
  const approval = ApprovalRecord.parse({
    approvalId: "egress-test",
    project: "broker-test",
    operator: "tester",
    permissionReference: "AUTH-1",
    permissionBasis: "written-authorization",
    domainOwnershipOnly: false,
    environment: "staging",
    allowedOrigins: [origin],
    allowedPaths: ["/good"],
    allowedModes: ["passive"],
    allowedMethods: ["GET"],
    limits: {
      maxRequestsPerSecond: 100,
      maxRequests: 2,
      maxDurationMs: 30000,
      maxPages: 2,
      maxBytes: 1024,
    },
    permittedTestAccountRefs: [],
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 60000).toISOString(),
    revoked: false,
    reviewer: {
      reviewerId: "reviewer",
      status: "approved",
      reviewedAt: new Date(now - 1000).toISOString(),
      writtenApprovalRef: "REV-1",
      approvedModes: ["passive"],
      approvedEgress: true,
    },
  });
  const job = new WorkerBroker().prepareJob({
    jobId: "job-egress-1",
    runId: "run-egress-1",
    workerType: "browser",
    config,
    approval,
    requestedMode: "passive",
    requiresExternalEgress: true,
    ceilings: {
      cpus: 1,
      memoryMb: 512,
      pidsLimit: 64,
      timeoutMs: 30000,
      scratchLimitMb: 64,
    },
  });
  const token = randomBytes(32).toString("base64url");
  return {
    job,
    tokenSha256: createHash("sha256").update(token).digest("hex"),
    liveApproval: approval,
    token,
  };
}

function authRegistration() {
  const now = Date.now();
  const site = "https://staging.example.com";
  const auth = "https://project.supabase.co";
  const config = loadConfigFromString(JSON.stringify({
    version: 1, profile: "quick", target: { baseUrl: `${site}/admin` },
    scope: { mode: "staging", allowedOrigins: [site, auth], maxRequests: 5,
      maxBytes: 10000, maxDurationMs: 30000 },
  }), { format: "json" }).config;
  const approval = ApprovalRecord.parse({
    approvalId: "egress-auth-test", project: "broker-test", operator: "tester",
    permissionReference: "AUTH-LOGIN-1", permissionBasis: "written-authorization",
    domainOwnershipOnly: false, environment: "staging",
    allowedOrigins: [site, auth], allowedModes: ["authenticated-read"],
    allowedMethods: ["GET", "POST"],
    limits: { maxRequestsPerSecond: 100, maxRequests: 5,
      maxDurationMs: 30000, maxPages: 2, maxBytes: 10000 },
    permittedTestAccountRefs: [{ accountRef: "test-admin", role: "admin",
      credentialRef: "lab/test-admin", maxTtlSeconds: 300,
      allowedOrigins: [site, auth] }],
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 60000).toISOString(), revoked: false,
    reviewer: { reviewerId: "reviewer", status: "approved",
      reviewedAt: new Date(now - 1000).toISOString(),
      writtenApprovalRef: "REV-AUTH-1",
      approvedModes: ["authenticated-read"], approvedEgress: true },
  });
  const job = new WorkerBroker().prepareJob({
    jobId: "job-egress-auth", runId: "run-egress-auth", workerType: "browser",
    config, approval, requestedMode: "authenticated-read",
    requestedTestAccountRef: "test-admin", deeperScanningEnabled: true,
    requiresExternalEgress: true,
    ceilings: { cpus: 1, memoryMb: 512, pidsLimit: 64,
      timeoutMs: 30000, scratchLimitMb: 64 },
  });
  const token = randomBytes(32).toString("base64url");
  return { job, tokenSha256: createHash("sha256").update(token).digest("hex"),
    liveApproval: approval, token };
}

async function start(
  input: ReturnType<typeof registration>,
  address = "93.184.215.14",
  reply: { status: number; headers: Record<string, string>; body: Buffer } = {
    status: 200,
    headers: { "content-type": "text/html" },
    body: Buffer.from("ok"),
  },
) {
  let calls = 0;
  const broker = createEgressBroker({
    loadRegistration: async () => input,
    resolver: async () => [{ address, family: 4 }],
    transport: async () => {
      calls += 1;
      return reply;
    },
  });
  servers.push(broker);
  await new Promise<void>((resolve) => broker.listen(0, "127.0.0.1", resolve));
  const bound = broker.address();
  if (!bound || typeof bound === "string") throw new Error("No broker port");
  return { url: `http://127.0.0.1:${bound.port}/v1/fetch`, calls: () => calls };
}

async function request(
  url: string,
  token: string,
  target = "https://staging.example.com/good",
) {
  return fetch(url, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      jobId: "job-egress-1",
      url: target,
      method: "GET",
      headers: {},
    }),
  });
}

async function rawTunnelAttempt(
  url: string,
  requestLine: string,
): Promise<string> {
  const endpoint = new URL(url);
  return new Promise((resolve, reject) => {
    const socket = connect(Number(endpoint.port), endpoint.hostname);
    let received = "";
    socket.setTimeout(2000, () =>
      socket.destroy(new Error("Tunnel stayed open")),
    );
    socket.on("connect", () => {
      socket.write(
        `${requestLine}\r\nHost: ${endpoint.host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`,
      );
    });
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("utf8");
    });
    socket.on("close", (hadError) => {
      if (!hadError) resolve(received);
    });
    socket.on("error", reject);
  });
}

describe("T30 egress broker boundary", () => {
  it("retries one transient GET transport failure within the request budget", async () => {
    const record = registration();
    let calls = 0;
    const broker = createEgressBroker({
      loadRegistration: async () => record,
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport: async () => {
        calls += 1;
        if (calls === 1) throw new Error("socket hang up");
        return { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from("ok") };
      },
    });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const bound = broker.address();
    if (!bound || typeof bound === "string") throw new Error("No broker port");
    const endpoint = `http://127.0.0.1:${bound.port}/v1/fetch`;
    expect((await request(endpoint, record.token)).status).toBe(200);
    expect(calls).toBe(2);
    expect((await request(endpoint, record.token)).status).toBe(403);
  });
  it("allows one approved password-sign-in POST and denies replay or other POSTs", async () => {
    const record = authRegistration();
    let calls = 0;
    const broker = createEgressBroker({
      loadRegistration: async () => record,
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport: async (request) => {
        calls += 1;
        expect(request.url.toString()).toBe("https://project.supabase.co/auth/v1/token?grant_type=password");
        expect(request.method).toBe("POST");
        expect(JSON.parse(String(request.body))).toEqual({
          email: "admin@example.test", password: "fixture-only-secret",
          gotrue_meta_security: {},
        });
        return { status: 200, headers: { "content-type": "application/json" },
          body: Buffer.from('{"access_token":"fixture-token"}') };
      },
    });
    servers.push(broker);
    await new Promise<void>((resolve) => broker.listen(0, "127.0.0.1", resolve));
    const bound = broker.address();
    if (!bound || typeof bound === "string") throw new Error("No broker port");
    const endpoint = `http://127.0.0.1:${bound.port}/v1/fetch`;
    const bodyBase64 = Buffer.from(JSON.stringify({
      email: "admin@example.test", password: "fixture-only-secret",
      gotrue_meta_security: {},
    })).toString("base64");
    const send = (url: string, body = bodyBase64) => fetch(endpoint, {
      method: "POST", headers: { authorization: `Bearer ${record.token}`,
        "content-type": "application/json" },
      body: JSON.stringify({ jobId: record.job.jobId, url, method: "POST",
        headers: { "content-type": "application/json" }, bodyBase64: body }),
    });
    expect((await send("https://project.supabase.co/rest/v1/store_admins")).status).toBe(403);
    expect((await send("https://project.supabase.co/auth/v1/token?grant_type=password",
      Buffer.from(JSON.stringify({ email: "admin@example.test", password: "fixture-only-secret",
        gotrue_meta_security: { captcha_token: "unapproved" } })).toString("base64"))).status).toBe(403);
    const transport = createBrokerTransport(endpoint, record.job.jobId, record.token);
    const first = await transport({
      url: new URL("https://project.supabase.co/auth/v1/token?grant_type=password"),
      method: "POST", headers: { "content-type": "application/json" },
      body: Buffer.from(bodyBase64, "base64"), signal: new AbortController().signal,
      maxResponseBytes: 1000,
    });
    expect(first.status).toBe(200);
    const replay = await send("https://project.supabase.co/auth/v1/token?grant_type=password");
    expect(replay.status).toBe(403);
    expect(JSON.stringify(await replay.json())).not.toContain("fixture-only-secret");
    expect(calls).toBe(1);
  });
  it("allows the registered job and denies another token, path, and request after budget exhaustion", async () => {
    const record = registration();
    const broker = await start(record);
    expect((await request(broker.url, "wrong-token")).status).toBe(403);
    expect(
      (
        await request(
          broker.url,
          record.token,
          "https://staging.example.com/admin",
        )
      ).status,
    ).toBe(403);
    expect((await request(broker.url, record.token)).status).toBe(200);
    expect((await request(broker.url, record.token)).status).toBe(200);
    expect((await request(broker.url, record.token)).status).toBe(403);
    expect(broker.calls()).toBe(2);
  });

  it("rejects a private resolved address before any socket is opened", async () => {
    const record = registration();
    const broker = await start(record, "169.254.169.254");
    expect((await request(broker.url, record.token)).status).toBe(403);
    expect(broker.calls()).toBe(0);
  });

  it("revalidates DNS after a same-origin redirect before a second connection", async () => {
    const record = registration();
    let resolutions = 0;
    let connections = 0;
    const broker = createEgressBroker({
      loadRegistration: async () => record,
      resolver: async () => {
        resolutions += 1;
        return [
          {
            address: resolutions === 1 ? "93.184.215.14" : "169.254.169.254",
            family: 4,
          },
        ];
      },
      transport: async ({ pinnedAddress }) => {
        expect(pinnedAddress).toBe("93.184.215.14");
        connections += 1;
        return {
          status: 302,
          headers: { location: "/good" },
          body: Buffer.alloc(0),
        };
      },
    });
    servers.push(broker);
    await new Promise<void>((resolve) =>
      broker.listen(0, "127.0.0.1", resolve),
    );
    const bound = broker.address();
    if (!bound || typeof bound === "string") throw new Error("No broker port");
    const endpoint = `http://127.0.0.1:${bound.port}/v1/fetch`;
    expect((await request(endpoint, record.token)).status).toBe(200);
    expect((await request(endpoint, record.token)).status).toBe(403);
    expect(resolutions).toBe(2);
    expect(connections).toBe(1);
  });

  it("round trips through the browser transport and rejects an off-scope redirect", async () => {
    const record = registration();
    const broker = await start(record);
    const transport = createBrokerTransport(
      broker.url,
      record.job.jobId,
      record.token,
    );
    const response = await transport({
      url: new URL("https://staging.example.com/good"),
      method: "GET",
      headers: {},
      signal: new AbortController().signal,
      maxResponseBytes: 1024,
    });
    expect(response.body.toString()).toBe("ok");
    const redirectRecord = registration();
    const redirectBroker = await start(redirectRecord, "93.184.215.14", {
      status: 302,
      headers: { location: "http://169.254.169.254/latest/meta-data" },
      body: Buffer.alloc(0),
    });
    expect(
      (await request(redirectBroker.url, redirectRecord.token)).status,
    ).toBe(403);
    expect(redirectBroker.calls()).toBe(1);
  });

  it("checks revocation from the broker-owned registration for every request", async () => {
    const record = registration();
    const broker = await start(record);
    expect((await request(broker.url, record.token)).status).toBe(200);
    record.liveApproval = ApprovalRecord.parse({
      ...record.liveApproval,
      revoked: true,
      revokedAt: new Date().toISOString(),
      revocationReason: "Stopped",
      revokedBy: "owner",
    });
    expect((await request(broker.url, record.token)).status).toBe(403);
    expect(broker.calls()).toBe(1);
  });

  it("never accepts CONNECT or WebSocket upgrade as an outbound tunnel", async () => {
    const record = registration();
    const broker = await start(record);
    expect(
      await rawTunnelAttempt(
        broker.url,
        "CONNECT staging.example.com:443 HTTP/1.1",
      ),
    ).not.toMatch(/^HTTP\/1\.1 200/m);
    expect(
      await rawTunnelAttempt(broker.url, "GET /v1/fetch HTTP/1.1"),
    ).not.toMatch(/^HTTP\/1\.1 101/m);
    expect(broker.calls()).toBe(0);
  });
});
