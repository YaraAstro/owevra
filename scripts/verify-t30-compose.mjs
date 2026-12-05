import { randomBytes, createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";

const [configFile, approvalFile] = process.argv.slice(2);
if (!configFile || !approvalFile) {
  throw new Error("Usage: node scripts/verify-t30-compose.mjs CONFIG APPROVAL");
}

const { loadConfigFile } = await import("../packages/config/dist/index.js");
const { WorkerBroker } = await import("../packages/core/dist/index.js");
const { ApprovalRecord } = await import("../packages/schema/dist/index.js");
const { evaluateApproval } = await import("../packages/scope/dist/index.js");

const config = (await loadConfigFile(configFile)).config;
const approval = ApprovalRecord.parse(
  JSON.parse(await readFile(approvalFile, "utf8")),
);
if (
  config.scope.mode !== "staging" ||
  new URL(config.target.baseUrl).protocol !== "https:" ||
  config.scope.maxPages > 1 ||
  config.scope.maxRequests > 40 ||
  config.scope.maxDurationMs > 90_000 ||
  config.scope.maxBytes > 5_000_000
) {
  throw new Error(
    "Compose verification accepts one bounded HTTPS staging page only",
  );
}
const decision = evaluateApproval({
  approval,
  targetUrl: config.target.baseUrl,
  environment: "staging",
  requestedMode: "passive",
  requiresExternalEgress: true,
  requestedLimits: {
    maxRequests: config.scope.maxRequests,
    maxDurationMs: config.scope.maxDurationMs,
  },
});
if (!decision.allowed) throw new Error(`${decision.code}: ${decision.reason}`);

const suffix = randomBytes(5).toString("hex");
const project = `ow_t30_compose_${suffix}`;
const jobDir = await mkdtemp(
  path.resolve("artifacts", `.t30-compose-${suffix}-`),
);
const composeFiles = [
  "-f",
  "infrastructure/docker/compose.isolation.yaml",
  "-f",
  "infrastructure/docker/compose.podman.yaml",
  "-f",
  path.join(jobDir, "images.yaml"),
];
const env = {
  ...process.env,
  DOCKER_HOST: "npipe:////./pipe/podman-machine-default",
  OWERA_BROKER_JOB_DIR: jobDir.replaceAll("\\", "/"),
};

function command(program, args, timeoutMs = 120_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, {
      cwd: process.cwd(),
      env,
      shell: false,
      windowsHide: true,
      signal: AbortSignal.timeout(timeoutMs),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.once("error", reject);
    child.once("close", (code) => resolve({ code, stdout, stderr }));
  });
}
async function checked(program, args, timeoutMs) {
  const result = await command(program, args, timeoutMs);
  if (result.code !== 0) {
    throw new Error(
      `${program} ${args[0]} exited ${result.code}: stderr=${result.stderr.trim().slice(-1200)} stdout=${result.stdout.trim().slice(-1200)}`,
    );
  }
  return result;
}
const compose = (args, timeoutMs) =>
  checked(
    "docker",
    ["compose", "-p", project, ...composeFiles, ...args],
    timeoutMs,
  );

try {
  const rootless = await checked("podman", [
    "info",
    "--format",
    "{{.Host.Security.Rootless}}",
  ]);
  if (rootless.stdout.trim() !== "true")
    throw new Error("Rootless Podman is required");
  for (const image of [
    "localhost/owerva-egress-broker:local",
    "localhost/owerva-browser-worker:local",
  ]) {
    await checked("podman", ["image", "exists", image]);
  }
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
      tokenSha256: createHash("sha256").update(token).digest("hex"),
    }),
    { mode: 0o600 },
  );
  await writeFile(path.join(jobDir, "token"), token, { mode: 0o600 });
  await writeFile(
    path.join(jobDir, "images.yaml"),
    [
      "services:",
      "  broker:",
      "    image: localhost/owerva-egress-broker:local",
      "  browser-worker:",
      "    image: localhost/owerva-browser-worker:local",
      "",
    ].join("\n"),
  );
  await compose(["config", "--quiet"]);
  await compose(["up", "-d", "--no-build", "broker"], 120_000);
  const brokerId = (await compose(["ps", "-q", "broker"])).stdout.trim();
  const brokerNetworks = JSON.parse(
    (
      await checked("podman", [
        "inspect",
        brokerId,
        "--format",
        "{{json .NetworkSettings.Networks}}",
      ])
    ).stdout,
  );
  const brokerNetworkNames = Object.keys(brokerNetworks);
  if (
    brokerNetworkNames.length !== 2 ||
    !brokerNetworkNames.some((name) => name.endsWith("untrusted_exec_net")) ||
    !brokerNetworkNames.some((name) => name.endsWith("egress_net"))
  ) {
    throw new Error(
      `Unexpected broker networks: ${brokerNetworkNames.join(", ")}`,
    );
  }
  const internalName = brokerNetworkNames.find((name) =>
    name.endsWith("untrusted_exec_net"),
  );
  const internal = (
    await checked("podman", [
      "network",
      "inspect",
      internalName,
      "--format",
      "{{.Internal}}",
    ])
  ).stdout.trim();
  if (internal !== "true") throw new Error("Worker network is not internal");

  const effective = JSON.parse(
    (await compose(["config", "--format", "json"])).stdout,
  );
  const workerNetworks = Object.keys(
    effective.services["browser-worker"].networks,
  );
  if (
    workerNetworks.length !== 1 ||
    workerNetworks[0] !== "untrusted_exec_net"
  ) {
    throw new Error(
      `Unexpected browser-worker networks: ${workerNetworks.join(", ")}`,
    );
  }
  await compose(
    [
      "run",
      "--rm",
      "--no-deps",
      "--entrypoint",
      "node",
      "browser-worker",
      "-e",
      "const n=require('node:net');const s=n.connect(80,'1.1.1.1');s.on('connect',()=>process.exit(2));s.on('error',()=>process.exit(0));setTimeout(()=>process.exit(3),5000)",
    ],
    60_000,
  );
  const worker = await compose(
    ["run", "--rm", "--no-deps", "browser-worker"],
    120_000,
  );
  const envelope = JSON.parse(worker.stdout.trim().split(/\r?\n/).at(-1));
  const navigation = envelope.result?.results?.find(
    (item) => item.ruleId === "worker.browser.navigation",
  );
  if (envelope.status !== "completed" || navigation?.outcome !== "passed") {
    throw new Error(
      `Browser job did not navigate successfully: ${worker.stdout.slice(-1000)}`,
    );
  }
  process.stdout.write(
    JSON.stringify(
      {
        rootless: true,
        composeProvider: "docker compose via Podman named pipe",
        brokerNetworks: brokerNetworkNames,
        internalNetwork: internalName,
        workerNetworks,
        directPublicTcpBlocked: true,
        browserJobStatus: envelope.status,
        navigation: navigation.outcome,
        targetStatus: navigation.evidence?.status ?? null,
      },
      null,
      2,
    ) + "\n",
  );
} finally {
  const down = await command(
    "docker",
    ["compose", "-p", project, ...composeFiles, "down", "--remove-orphans"],
    60_000,
  );
  if (down.code !== 0)
    process.stderr.write(`Compose cleanup failed: ${down.stderr}\n`);
  await rm(jobDir, { recursive: true, force: true });
}
