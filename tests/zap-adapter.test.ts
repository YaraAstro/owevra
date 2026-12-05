import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  EXTERNAL_SCANNER_LICENSES,
  PINNED_TESTSSL_TOOL,
  PINNED_ZAP_TOOL,
  buildTestsslInvocationSpec,
  buildZapInvocationSpec,
  parseTestsslReport,
  parseZapPlanYaml,
  parseZapReport,
  resolveScannerExecutable,
  runRestrictedChildProcess,
  runTestsslAudit,
  runZapAudit,
  sanitizeTextForExport,
  sanitizeUrlForExport,
  translateTestsslPlan,
  translateZapPlan,
  type RestrictedProcessRunner,
} from "../packages/adapters/zap/dist/index.js";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import { WorkerBroker } from "../packages/core/dist/index.js";
import {
  EvidenceStore,
  readEvidence,
} from "../packages/evidence/dist/index.js";
import { ApprovalRecord } from "../packages/schema/dist/index.js";
import {
  ApprovalRegistry,
  BudgetTracker,
  createScopePolicy,
} from "../packages/scope/dist/index.js";
import { runSecurityWorkerJob } from "../workers/security/dist/index.js";
import { startFixtureServer } from "../fixtures/web/server.mjs";
import { readFile } from "node:fs/promises";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir(prefix = "owerva-t31-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeApproval(overrides: Record<string, unknown> = {}): ApprovalRecord {
  const now = Date.now();
  return ApprovalRecord.parse({
    approvalId: "apr-t31-001",
    project: "owevra-lab",
    operator: "operator-1",
    permissionReference: "AUTHZ-T31-2026-001",
    permissionBasis: "lab-fixture-policy",
    domainOwnershipOnly: false,
    environment: "fixture",
    allowedOrigins: ["http://127.0.0.1:4173"],
    allowedPaths: ["/good"],
    allowedModes: ["passive"],
    allowedMethods: ["GET", "HEAD"],
    limits: {
      maxRequestsPerSecond: 5,
      maxRequests: 50,
      maxDurationMs: 30_000,
      maxPages: 5,
      maxBytes: 2_000_000,
    },
    permittedTestAccountRefs: [],
    issuedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    revoked: false,
    reviewer: {
      reviewerId: "sec-reviewer-1",
      status: "approved",
      reviewedAt: new Date(now - 30_000).toISOString(),
      writtenApprovalRef: "REVIEW-T31-001",
      approvedModes: ["passive"],
      approvedEgress: false,
    },
    ...overrides,
  });
}

function makeFixtureConfig(
  origin: string,
  extra: Record<string, unknown> = {},
) {
  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: "fixture",
      target: { baseUrl: `${origin}/good` },
      scope: {
        mode: "fixture",
        allowedOrigins: [origin],
        maxPages: 1,
        maxDepth: 0,
      },
      ...extra,
    }),
    { format: "json" },
  ).config;
}

describe("T31: ZAP Automation Framework & optional testssl.sh adapter", () => {
  it("imports a bounded recorded HAR only in a passive network-none container", async () => {
    const origin = "http://127.0.0.1:4173";
    const config = makeFixtureConfig(origin);
    const approval = makeApproval({ allowedOrigins: [origin] });
    const policy = createScopePolicy(config);
    const scratchRoot = await makeTempDir();
    const artifactsRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: "run-har", runRoot: artifactsRoot });
    const har = JSON.stringify({ log: { version: "1.2", entries: [{
      request: { method: "GET", url: `${origin}/good` },
      response: { status: 200 },
    }] } });
    let invoked = false;
    const processRunner: RestrictedProcessRunner = async (spec) => {
      invoked = true;
      expect(spec.args).toContain("--network=none");
      const planFile = spec.args.at(-1)!;
      expect(planFile).toBe("/zap/wrk/zap-plan.yaml");
      const plan = parseZapPlanYaml(await readFile(path.join(spec.cwd, "zap-plan.yaml"), "utf8"));
      expect(plan.jobs.map((job) => job.type)).toEqual([
        "passiveScan-config", "import", "passiveScan-wait", "report",
      ]);
      expect(await readFile(path.join(spec.cwd, "input.har"), "utf8")).toBe(har);
      await writeFile(path.join(spec.cwd, "zap-report.json"), JSON.stringify({
        "@version": "2.17.1", site: [{ "@name": origin, alerts: [] }],
      }));
      return { exitCode: 0, signalCode: null, timedOut: false,
        cancelled: false, stdout: "", stderr: "" };
    };
    const run = (recorded: string, networkName?: string) => runZapAudit({
      runId: "run-har", jobId: "job-har", config, approval, policy,
      budget: new BudgetTracker(config.scope),
      environment: { browser: "chromium", viewport: { width: 375, height: 812 } },
      runtime: "podman", passiveHar: recorded, scratchRoot,
      ...(networkName ? { networkName } : {}), processRunner,
      recordEvidence: (input) => store.put(input),
    });
    const deniedNetwork = await run(har, "egress_net");
    expect(deniedNetwork.outcome).toBe("not-tested");
    expect(invoked).toBe(false);
    const deniedWrite = await run(JSON.stringify({ log: { entries: [{
      request: { method: "POST", url: `${origin}/good` }, response: { status: 200 },
    }] } }));
    expect(deniedWrite.outcome).toBe("not-tested");
    expect(invoked).toBe(false);
    const deniedCredentials = await run(JSON.stringify({ log: { entries: [{
      request: { method: "GET", url: `${origin}/good`,
        headers: [{ name: "Authorization", value: "redacted-test-value" }] },
      response: { status: 200 },
    }] } }));
    expect(deniedCredentials.outcome).toBe("not-tested");
    expect(invoked).toBe(false);
    const completed = await run(har);
    expect(completed.outcome).toBe("completed");
    expect(invoked).toBe(true);
  });

  it("pins tool versions and licenses and validates the official passive fixture example plan", async () => {
    expect(PINNED_ZAP_TOOL.version).toBe("2.17.1");
    expect(PINNED_ZAP_TOOL.containerImage).toBe(
      "ghcr.io/zaproxy/zaproxy:2.17.1",
    );
    expect(PINNED_ZAP_TOOL.license).toBe("Apache-2.0");

    expect(PINNED_TESTSSL_TOOL.version).toBe("3.2.0");
    expect(PINNED_TESTSSL_TOOL.containerImage).toBe(
      "docker.io/drwetter/testssl.sh:3.2.0",
    );
    expect(PINNED_TESTSSL_TOOL.license).toBe("GPL-2.0-only");
    expect(PINNED_TESTSSL_TOOL.attributionRequired).toBe(true);
    expect(EXTERNAL_SCANNER_LICENSES.zap).toBe(PINNED_ZAP_TOOL);

    const exampleYaml = await readFile(
      path.resolve("packages/adapters/zap/examples/passive-fixture.yaml"),
      "utf8",
    );
    const parsedExample = parseZapPlanYaml(exampleYaml);
    expect(parsedExample.jobs.some((j) => j.type === "activeScan")).toBe(false);
    expect(parsedExample.jobs.some((j) => j.type === "passiveScan-wait")).toBe(
      true,
    );
  });

  it("translates approved passive profile, disables active mode in public profiles, and enforces fixed executables & argument arrays", () => {
    const origin = "http://127.0.0.1:4173";
    const config = makeFixtureConfig(origin);
    const approval = makeApproval({ allowedOrigins: [origin] });

    const passivePlan = translateZapPlan({
      config,
      approval,
      requestedMode: "passive",
      reportDir: "/zap/wrk",
    });
    expect(passivePlan.allowed).toBe(true);
    if (!passivePlan.allowed) return;
    expect(passivePlan.profile).toBe("fixture-passive");
    expect(passivePlan.activeScanIncluded).toBe(false);
    expect(passivePlan.plan.jobs.map((j) => j.type)).toEqual([
      "passiveScan-config",
      "spider",
      "passiveScan-wait",
      "report",
    ]);

    // Unsafe path traversal in reportDir/reportFile rejected
    const badPath = translateZapPlan({
      config,
      approval,
      requestedMode: "passive",
      reportDir: "../../etc",
    });
    expect(badPath.allowed).toBe(false);

    const windowsTempPath = String.raw`C:\Users\runner admin\AppData\Local\Temp\owerva (CI) #!{job}`;
    const windowsPlan = translateZapPlan({
      config,
      approval,
      requestedMode: "passive",
      reportDir: windowsTempPath,
    });
    expect(windowsPlan.allowed).toBe(true);
    if (windowsPlan.allowed) {
      const reportJob = windowsPlan.plan.jobs.find(
        (job) => job.type === "report",
      );
      expect(reportJob?.parameters.reportDir).toBe(
        windowsTempPath.replace(/\\/g, "/"),
      );
    }

    const controlPath = translateZapPlan({
      config,
      approval,
      requestedMode: "passive",
      reportDir: "/tmp/unsafe\npath",
    });
    expect(controlPath.allowed).toBe(false);

    // Public staging profile cannot enable active mode without T30 deeperScanningEnabled + reviewer approval
    const stagingConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://staging.example.com/good" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://staging.example.com"],
        },
      }),
      { format: "json" },
    ).config;
    const stagingApproval = makeApproval({
      environment: "staging",
      allowedOrigins: ["https://staging.example.com"],
      allowedModes: ["passive", "active-scan"],
      reviewer: {
        reviewerId: "sec-reviewer-1",
        status: "approved",
        reviewedAt: new Date().toISOString(),
        writtenApprovalRef: "REV-STG-1",
        approvedModes: ["passive", "active-scan"],
        approvedEgress: true,
      },
    });

    const blockedWithoutDeeper = translateZapPlan({
      config: stagingConfig,
      approval: stagingApproval,
      requestedMode: "active-scan",
      deeperScanningEnabled: false,
      reportDir: "/zap/wrk",
    });
    expect(blockedWithoutDeeper.allowed).toBe(false);
    if (!blockedWithoutDeeper.allowed) {
      expect(blockedWithoutDeeper.code).toBe("DEEPER_SCANNING_DISABLED");
    }

    const blockedInQuickPublic = translateZapPlan({
      config: stagingConfig,
      approval: stagingApproval,
      requestedMode: "active-scan",
      deeperScanningEnabled: true,
      reportDir: "/zap/wrk",
    });
    expect(blockedInQuickPublic.allowed).toBe(false);
    if (!blockedInQuickPublic.allowed) {
      expect(blockedInQuickPublic.code).toBe("ACTIVE_MODE_DISABLED");
    }

    // Standard non-quick profile with explicit T30 deeperScanningEnabled + reviewer approval succeeds with bounded activeScan
    const standardStagingConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "standard",
        target: { baseUrl: "https://staging.example.com/good" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://staging.example.com"],
        },
        evidence: {
          screenshots: "on-failure",
          traces: "never",
          har: false,
        },
      }),
      { format: "json" },
    ).config;
    const approvedActive = translateZapPlan({
      config: standardStagingConfig,
      approval: stagingApproval,
      requestedMode: "active-scan",
      deeperScanningEnabled: true,
      requiresExternalEgress: true,
      reportDir: "/zap/wrk",
    });
    expect(approvedActive.allowed).toBe(true);
    if (approvedActive.allowed) {
      expect(approvedActive.activeScanIncluded).toBe(true);
      expect(approvedActive.profile).toBe("active-approved");
    }

    const now = Date.now();
    const ownerApprovedActive = translateZapPlan({
      config: standardStagingConfig,
      approval: makeApproval({
        environment: "staging",
        permissionBasis: "written-authorization",
        allowedOrigins: ["https://staging.example.com"],
        allowedModes: ["active-scan"],
        reviewer: {
          reviewerId: "pending-independent-review",
          status: "pending",
          approvedModes: [],
          approvedEgress: false,
        },
        temporaryOwnerApproval: {
          ownerId: "project-owner",
          writtenApprovalRef: "V1-STAGING-DECISION-001",
          approvedAt: new Date(now - 1_000).toISOString(),
          expiresAt: new Date(now + 600_000).toISOString(),
          approvedModes: ["active-scan"],
          approvedEgress: true,
          reason: "Bounded v1 staging verification",
        },
      }),
      requestedMode: "active-scan",
      deeperScanningEnabled: true,
      reportDir: "/zap/wrk",
    });
    expect(ownerApprovedActive).toMatchObject({
      allowed: true,
      activeScanIncluded: true,
    });

    // Fixed executable identity & hardened OCI argument arrays
    expect(() => resolveScannerExecutable("podman", "/bin/sh")).toThrow();
    expect(() => resolveScannerExecutable("zap-local", "bash")).toThrow();
    expect(resolveScannerExecutable("podman")).toBe("podman");

    const spec = buildZapInvocationSpec({
      runtime: "podman",
      jobId: "job-spec-1",
      scratchDir: path.join(os.tmpdir(), "owerva-zap-spec-test"),
      ceilings: {
        cpus: 1,
        memoryMb: 512,
        pidsLimit: 128,
        timeoutMs: 20_000,
        scratchLimitMb: 64,
      },
      planResult: passivePlan,
    });
    expect(spec.args).toContain("--read-only");
    expect(spec.args).toContain("--tmpfs=/home/zap/.ZAP:rw,nosuid,nodev,size=512m,mode=1777");
    expect(spec.args).toContain("--cap-drop=ALL");
    expect(spec.args).toContain("--security-opt=no-new-privileges:true");
    expect(spec.args).toContain(PINNED_ZAP_TOOL.containerImage);
    expect(spec.args).toContain("/zap/wrk/zap-plan.yaml");

    expect(() =>
      buildZapInvocationSpec({
        runtime: "podman",
        jobId: "job-bad-net",
        scratchDir: path.join(os.tmpdir(), "owerva-zap-spec-test"),
        networkName: "mgmt_net",
        ceilings: {
          cpus: 1,
          memoryMb: 512,
          pidsLimit: 128,
          timeoutMs: 20_000,
          scratchLimitMb: 64,
        },
        planResult: passivePlan,
      }),
    ).toThrow(/Forbidden ZAP worker network/);
  });

  it("prevents launch on missing, expired, or revoked authorization and SSRF IPs", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);

    const config = makeFixtureConfig(fixture.origin);
    const policy = createScopePolicy(config);
    const artifactsDir = await makeTempDir("owerva-zap-auth-");
    const env = {
      browser: "chromium" as const,
      viewport: { width: 375, height: 812 },
    };

    let runnerInvoked = false;
    const neverCalledRunner: RestrictedProcessRunner = async () => {
      runnerInvoked = true;
      throw new Error("Scanner must not be launched when authorization fails");
    };

    const runWithApproval = async (
      approval: ApprovalRecord | null | undefined,
      lookupLiveApproval?: (id: string) => ApprovalRecord | undefined,
    ) => {
      const store = new EvidenceStore({
        runId: "run-auth",
        runRoot: artifactsDir,
      });
      return runZapAudit({
        runId: "run-auth",
        jobId: "job-auth",
        config,
        approval,
        policy,
        budget: new BudgetTracker(config.scope),
        environment: env,
        runtime: "zap-local",
        processRunner: neverCalledRunner,
        ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
        recordEvidence: (input) => store.put(input),
      });
    };

    // Missing authorization
    const missingRes = await runWithApproval(null);
    expect(missingRes.outcome).toBe("not-tested");
    if (missingRes.outcome !== "completed") {
      expect(missingRes.denied).toBe(true);
      expect(missingRes.code).toBe("MISSING_APPROVAL");
    }

    // Expired authorization
    const past = Date.now() - 120_000;
    const expiredApproval = makeApproval({
      allowedOrigins: [fixture.origin],
      issuedAt: new Date(past - 60_000).toISOString(),
      expiresAt: new Date(past).toISOString(),
    });
    const expiredRes = await runWithApproval(expiredApproval);
    expect(expiredRes.outcome).toBe("not-tested");
    if (expiredRes.outcome !== "completed") {
      expect(expiredRes.denied).toBe(true);
      expect(expiredRes.code).toBe("EXPIRED");
    }

    // Revoked live authorization
    const valid = makeApproval({ allowedOrigins: [fixture.origin] });
    const registry = new ApprovalRegistry();
    registry.register(valid);
    registry.revoke(valid.approvalId, {
      revokedBy: "sec-lead",
      reason: "Target maintenance window closed",
    });
    const revokedRes = await runWithApproval(valid, (id) => registry.get(id));
    expect(revokedRes.outcome).toBe("not-tested");
    if (revokedRes.outcome !== "completed") {
      expect(revokedRes.denied).toBe(true);
      expect(revokedRes.code).toBe("REVOKED");
    }

    expect(runnerInvoked).toBe(false);
  });

  it("runs fixture-only passive observation through security worker, sanitizes exports, and flags false-positive review without exploitability certainty", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);

    const approval = makeApproval({
      allowedOrigins: [fixture.origin],
      allowedPaths: ["/good"],
    });
    const config = makeFixtureConfig(fixture.origin);
    const broker = new WorkerBroker();
    const job = broker.prepareJob({
      jobId: "job-t31-fixture",
      runId: "run-t31-fixture",
      workerType: "security",
      config,
      approval,
      requestedMode: "passive",
      ceilings: {
        cpus: 1,
        memoryMb: 512,
        pidsLimit: 128,
        timeoutMs: 15_000,
        scratchLimitMb: 64,
      },
    });

    const artifactsRoot = await makeTempDir("owerva-t31-art-");
    const leasedToken = "owerva-lab-lease-987654321";
    const rawBearerJwt =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123456789";

    // Controlled worker runner that fetches the approved fixture endpoint and writes a ZAP traditional-json-plus report
    const fixtureRunner: RestrictedProcessRunner = async (spec) => {
      const planArgIndex = spec.args.indexOf("-autorun");
      const planPath = spec.args[planArgIndex + 1]!;
      const planText = await readFile(planPath, "utf8");
      const parsedPlan = parseZapPlanYaml(planText);
      const reportJob = parsedPlan.jobs.find((j) => j.type === "report");
      if (!reportJob || reportJob.type !== "report") {
        throw new Error("Missing report job in generated ZAP plan");
      }

      // Actually hit the isolated fixture page to verify live fixture target interaction
      const res = await fetch(`${fixture.origin}/good`);
      const bodyHtml = await res.text();

      const reportOutPath = path.join(
        reportJob.parameters.reportDir,
        reportJob.parameters.reportFile,
      );
      const syntheticZapReport = {
        "@version": "2.17.1",
        "@generated": new Date().toISOString(),
        site: [
          {
            "@name": fixture.origin,
            "@host": "127.0.0.1",
            "@port": new URL(fixture.origin).port,
            "@ssl": "false",
            alerts: [
              {
                pluginid: "10038",
                alertRef: "10038-1",
                name: "Content Security Policy (CSP) Header Not Set",
                riskcode: "2",
                confidence: "3",
                desc: "<p>Content Security Policy (CSP) is an added layer of security.</p>",
                solution:
                  "<p>Ensure your web server sets the Content-Security-Policy header.</p>",
                cweid: "693",
                instances: [
                  {
                    uri: `${fixture.origin}/good?access_token=${leasedToken}&ok=1`,
                    method: "GET",
                    param: "CSP",
                    evidence: `Bearer ${rawBearerJwt}`,
                    "request-header": `GET /good HTTP/1.1\r\nAuthorization: Bearer ${rawBearerJwt}\r\nCookie: sid=${leasedToken}\r\n`,
                    "request-body": `password=supersecret123&token=${leasedToken}`,
                    "response-header":
                      "HTTP/1.1 200 OK\r\nSet-Cookie: session=rawcookie123\r\nContent-Type: text/html\r\n",
                    "response-body": `${bodyHtml} <!-- secret=${leasedToken} -->`,
                  },
                ],
              },
              {
                pluginid: "10096",
                alertRef: "10096",
                name: "Timestamp Disclosure - Unix",
                riskcode: "0",
                confidence: "1",
                desc: "<p>A timestamp was disclosed by the application.</p>",
                solution:
                  "<p>Manually confirm whether this timestamp is benign.</p>",
                instances: [
                  {
                    uri: `${fixture.origin}/good`,
                    method: "GET",
                    evidence: "1700000000",
                  },
                ],
              },
            ],
          },
        ],
      };

      await writeFile(
        reportOutPath,
        JSON.stringify(syntheticZapReport, null, 2),
        "utf8",
      );
      return {
        exitCode: 0,
        signalCode: null,
        timedOut: false,
        cancelled: false,
        stdout: "",
        stderr: "",
      };
    };

    const envelope = broker.acceptResult(
      job,
      await runSecurityWorkerJob(
        { jobInput: job, artifactsRoot },
        {
          enableZap: true,
          zapRuntime: "zap-local",
          zapProcessRunner: fixtureRunner,
          activeSecretLeases: [
            {
              credentialRef: "lab/users/1",
              secretValue: leasedToken,
              leaseId: "lease-1",
            },
          ],
        },
      ),
    );

    expect(envelope.status).toBe("completed");
    expect(envelope.cleanupCompleted).toBe(true);
    expect(envelope.result).toBeDefined();
    const result = envelope.result!;

    expect(
      result.results.find((r) => r.ruleId === "OWERVA-ZAP-10038")?.outcome,
    ).toBe("failed");
    expect(
      result.results.find((r) => r.ruleId === "OWERVA-ZAP-10096")?.outcome,
    ).toBe("manual-review");
    expect(result.findings).toHaveLength(2);

    // No exploitability certainty based solely on scanner alerts
    for (const finding of result.findings) {
      expect(finding.verification).not.toBe("verified");
    }

    const cspFinding = result.findings.find(
      (f) => f.ruleId === "OWERVA-ZAP-10038",
    )!;
    expect(cspFinding.severity).toBe("medium");
    expect(cspFinding.verification).toBe("unverified");
    expect(cspFinding.location.url).not.toContain(leasedToken);
    expect(cspFinding.actual).not.toContain(leasedToken);
    expect(cspFinding.actual).not.toContain(rawBearerJwt);
    expect(cspFinding.actual).not.toContain("rawcookie123");
    expect(cspFinding.actual).not.toContain("supersecret123");

    // Stored evidence artifact must be sanitized (no real tokens or raw request/response bodies)
    expect(result.artifacts).toHaveLength(1);
    const readBack = await readEvidence(artifactsRoot, result.artifacts[0]!);
    expect(readBack.ok).toBe(true);
    if (readBack.ok) {
      const text = readBack.bytes.toString("utf8");
      expect(text).not.toContain(leasedToken);
      expect(text).not.toContain(rawBearerJwt);
      expect(text).not.toContain("rawcookie123");
      expect(text).not.toContain("supersecret123");
      expect(text).toContain("[REDACTED-REQUEST-BODY");
      expect(text).toContain("[REDACTED-RESPONSE-BODY");
      const parsedArtifact = JSON.parse(text) as {
        methodologyLimits: string[];
        falsePositiveReview: unknown[];
        unavailableScans: unknown[];
      };
      expect(parsedArtifact.methodologyLimits.length).toBeGreaterThan(0);
      expect(parsedArtifact.falsePositiveReview.length).toBe(1);
      expect(parsedArtifact.unavailableScans.length).toBe(1);
    }
  });

  it("yields scanner-error on malformed ZAP or testssl.sh reports", async () => {
    const origin = "http://127.0.0.1:4173";
    const config = makeFixtureConfig(origin);
    const approval = makeApproval({ allowedOrigins: [origin] });
    const policy = createScopePolicy(config);
    const artifactsDir = await makeTempDir("owerva-zap-bad-");
    const store = new EvidenceStore({
      runId: "run-bad",
      runRoot: artifactsDir,
    });
    const env = {
      browser: "chromium" as const,
      viewport: { width: 375, height: 812 },
    };

    // 1. Parser unit check
    expect(() =>
      parseZapReport({
        runId: "r1",
        targetId: origin,
        environment: env,
        evidenceIds: ["ev-1"],
        rawReport: "{bad json",
      }),
    ).toThrow();
    expect(() =>
      parseZapReport({
        runId: "r1",
        targetId: origin,
        environment: env,
        evidenceIds: ["ev-1"],
        rawReport: { site: "invalid" },
      }),
    ).toThrow();
    expect(() =>
      parseTestsslReport({
        runId: "r1",
        targetId: "https://example.com",
        targetUrl: "https://example.com",
        environment: env,
        evidenceIds: ["ev-1"],
        rawReport: { scanResult: "invalid" },
      }),
    ).toThrow();

    // 2. End-to-end runner malformed report yields scanner-error
    const malformedRunner: RestrictedProcessRunner = async (spec) => {
      const planPath = spec.args[spec.args.indexOf("-autorun") + 1]!;
      const plan = parseZapPlanYaml(await readFile(planPath, "utf8"));
      const reportJob = plan.jobs.find((j) => j.type === "report")!;
      if (reportJob.type === "report") {
        await writeFile(
          path.join(
            reportJob.parameters.reportDir,
            reportJob.parameters.reportFile,
          ),
          '{"invalid": "missing-site-and-version"}',
          "utf8",
        );
      }
      return {
        exitCode: 0,
        signalCode: null,
        timedOut: false,
        cancelled: false,
        stdout: "",
        stderr: "",
      };
    };

    const errRes = await runZapAudit({
      runId: "run-bad",
      jobId: "job-bad",
      config,
      approval,
      policy,
      budget: new BudgetTracker(config.scope),
      environment: env,
      runtime: "zap-local",
      processRunner: malformedRunner,
      recordEvidence: (input) => store.put(input),
    });

    expect(errRes.outcome).toBe("scanner-error");
    expect(errRes.cleanupCompleted).toBe(true);
    if (errRes.outcome !== "completed") {
      expect(errRes.reason).toContain("Invalid ZAP report shape");
    }
  });

  it("terminates child processes on timeout and cleans up scratch directories", async () => {
    const scratch = await makeTempDir("owerva-proc-timeout-");
    const startedAt = Date.now();
    const res = await runRestrictedChildProcess({
      executable: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000);"],
      cwd: scratch,
      timeoutMs: 150,
    });
    const elapsedMs = Date.now() - startedAt;

    expect(res.timedOut).toBe(true);
    expect(elapsedMs).toBeLessThan(3_000);

    // Also verify runZapAudit timeout cleans up scratch directory
    const origin = "http://127.0.0.1:4173";
    const config = makeFixtureConfig(origin);
    const approval = makeApproval({ allowedOrigins: [origin] });
    const policy = createScopePolicy(config);
    const customScratchRoot = await makeTempDir("owerva-zap-clean-");
    const store = new EvidenceStore({
      runId: "run-to",
      runRoot: customScratchRoot,
    });
    let observedScratchCwd = "";

    const timeoutRunner: RestrictedProcessRunner = async (spec) => {
      observedScratchCwd = spec.cwd;
      expect(existsSync(observedScratchCwd)).toBe(true);
      return {
        exitCode: null,
        signalCode: "SIGTERM",
        timedOut: true,
        cancelled: false,
        stdout: "",
        stderr: "",
      };
    };

    const out = await runZapAudit({
      runId: "run-to",
      jobId: "job-to",
      config,
      approval,
      policy,
      budget: new BudgetTracker(config.scope),
      environment: {
        browser: "chromium",
        viewport: { width: 375, height: 812 },
      },
      runtime: "zap-local",
      scratchRoot: customScratchRoot,
      processRunner: timeoutRunner,
      recordEvidence: (input) => store.put(input),
    });

    expect(out.outcome).toBe("not-tested");
    expect(out.cleanupCompleted).toBe(true);
    expect(existsSync(observedScratchCwd)).toBe(false);
  });

  it("runs optional testssl.sh diagnostics inside controlled security worker for approved HTTPS targets and skips plain HTTP", async () => {
    // 1. Plain HTTP target is marked inapplicable without launching testssl.sh
    const httpConfig = makeFixtureConfig("http://127.0.0.1:4173");
    const httpApproval = makeApproval({
      allowedOrigins: ["http://127.0.0.1:4173"],
    });
    expect(
      translateTestsslPlan({ config: httpConfig, approval: httpApproval }),
    ).toMatchObject({ allowed: false, code: "INAPPLICABLE_NON_HTTPS" });

    // 2. Approved HTTPS staging target with mocked public DNS + testssl output
    const httpsConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://tls.example.com/good" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://tls.example.com"],
        },
      }),
      { format: "json" },
    ).config;

    const httpsApproval = makeApproval({
      environment: "staging",
      allowedOrigins: ["https://tls.example.com"],
      reviewer: {
        reviewerId: "sec-reviewer-1",
        status: "approved",
        reviewedAt: new Date().toISOString(),
        writtenApprovalRef: "REV-TLS-1",
        approvedModes: ["passive"],
        approvedEgress: true,
      },
    });

    const policy = createScopePolicy(httpsConfig, {
      allowNonFixtureModes: true,
    });
    const artifactsRoot = await makeTempDir("owerva-tls-art-");
    const store = new EvidenceStore({
      runId: "run-tls",
      runRoot: artifactsRoot,
    });

    const tlsRunner: RestrictedProcessRunner = async (spec) => {
      const reportPath = spec.args[spec.args.indexOf("--jsonfile-pretty") + 1]!;
      await writeFile(
        reportPath,
        JSON.stringify({
          version: "3.2.0",
          scanResult: [
            { id: "TLS1_3", severity: "OK", finding: "offered", port: "443" },
            {
              id: "TLS1_1",
              severity: "MEDIUM",
              finding: "offered (deprecated)",
              port: "443",
              cwe: "CWE-326",
            },
            {
              id: "cert_ocsp",
              severity: "WARN",
              finding: "OCSP stapling not offered",
              port: "443",
            },
          ],
        }),
        "utf8",
      );
      return {
        exitCode: 0,
        signalCode: null,
        timedOut: false,
        cancelled: false,
        stdout: "",
        stderr: "",
      };
    };

    const tlsOut = await runTestsslAudit({
      runId: "run-tls",
      jobId: "job-tls",
      config: httpsConfig,
      approval: httpsApproval,
      requiresExternalEgress: true,
      policy,
      budget: new BudgetTracker(httpsConfig.scope),
      environment: {
        browser: "chromium",
        viewport: { width: 1280, height: 720 },
      },
      runtime: "testssl-local",
      resolver: async () => [{ address: "93.184.216.34", family: 4 }],
      processRunner: tlsRunner,
      recordEvidence: (input) => store.put(input),
    });

    expect(tlsOut.outcome).toBe("completed");
    if (tlsOut.outcome === "completed") {
      expect(
        tlsOut.normalized.results.find((r) => r.ruleId === "OWERVA-TLS-TLS1_3")
          ?.outcome,
      ).toBe("passed");
      expect(
        tlsOut.normalized.results.find((r) => r.ruleId === "OWERVA-TLS-TLS1_1")
          ?.outcome,
      ).toBe("failed");
      expect(
        tlsOut.normalized.results.find(
          (r) => r.ruleId === "OWERVA-TLS-CERT_OCSP",
        )?.outcome,
      ).toBe("manual-review");
      for (const f of tlsOut.normalized.findings) {
        expect(f.verification).not.toBe("verified");
      }
    }

    // 3. Testssl OCI invocation spec check
    const tlsSpec = buildTestsslInvocationSpec({
      runtime: "podman",
      jobId: "job-tls-spec",
      scratchDir: path.join(os.tmpdir(), "owerva-tls-spec-test"),
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
      targetHostPort: "tls.example.com:443",
      proxyHostPort: "owerva-tls-broker-fixture:8444",
    });
    expect(tlsSpec.args).toContain(PINNED_TESTSSL_TOOL.containerImage);
    expect(tlsSpec.args).toContain("tls.example.com:443");
    expect(tlsSpec.args).toContain("--proxy");
    expect(tlsSpec.args).toContain("owerva-tls-broker-fixture:8444");
    expect(() => buildTestsslInvocationSpec({
      runtime: "podman", jobId: "job-tls-spec",
      scratchDir: path.join(os.tmpdir(), "owerva-tls-spec-test"),
      ceilings: { cpus: 1, memoryMb: 256, pidsLimit: 64, timeoutMs: 10_000, scratchLimitMb: 64 },
      targetHostPort: "tls.example.com:443", proxyHostPort: "public.example.com:8444",
    })).toThrow(/job-local TLS broker/);

    // 4. Sanitizer checks
    expect(
      sanitizeUrlForExport(
        "https://user:pass@example.com/cb?token=abc123&ok=1",
      ),
    ).toBe(
      "https://REDACTED:REDACTED@example.com/cb?token=%5BREDACTED%5D&ok=1",
    );
    expect(
      sanitizeTextForExport(
        "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----",
      ),
    ).toContain("[REDACTED-PRIVATE-KEY]");
  });
});
