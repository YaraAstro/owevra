import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { lookup } from "node:dns/promises";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [configFile, approvalFile] = process.argv.slice(2);
if (!configFile || !approvalFile) {
  throw new Error(
    "Usage: node scripts/verify-t30-dns-rebinding.mjs CONFIG APPROVAL",
  );
}
const { loadConfigFile } = await import("../packages/config/dist/index.js");
const { WorkerBroker } = await import("../packages/core/dist/index.js");
const { ApprovalRecord } = await import("../packages/schema/dist/index.js");
const { evaluateApproval } = await import("../packages/scope/dist/index.js");
const config = (await loadConfigFile(configFile)).config;
const approval = ApprovalRecord.parse(
  JSON.parse(await readFile(approvalFile, "utf8")),
);
const target = new URL(config.target.baseUrl);
if (
  target.protocol !== "https:" ||
  config.scope.mode !== "staging" ||
  config.scope.maxPages > 1 ||
  config.scope.maxRequests > 40 ||
  config.scope.maxDurationMs > 90_000 ||
  config.scope.maxBytes > 5_000_000
) {
  throw new Error("DNS probe requires one bounded HTTPS staging page");
}
const decision = evaluateApproval({
  approval,
  targetUrl: target.toString(),
  environment: "staging",
  requestedMode: "passive",
  requiresExternalEgress: true,
  requestedLimits: {
    maxRequests: config.scope.maxRequests,
    maxDurationMs: config.scope.maxDurationMs,
  },
});
if (!decision.allowed) throw new Error(`${decision.code}: ${decision.reason}`);
const publicAddress = (await lookup(target.hostname, { family: 4 })).address;
const suffix = randomBytes(5).toString("hex");
const internal = `ow_t30_dns_internal_${suffix}`;
const external = `ow_t30_dns_external_${suffix}`;
const dnsName = `ow_t30_dns_fixture_${suffix}`;
const brokerName = `ow_t30_dns_broker_${suffix}`;
const jobDir = await mkdtemp(path.resolve("artifacts", `.t30-dns-${suffix}-`));
const fixtureFile = fileURLToPath(
  new URL("./t30-dns-fixture.mjs", import.meta.url),
);
const brokerImage = "localhost/owerva-egress-broker:local";
const browserImage = "localhost/owerva-browser-worker:local";
const probeCode = `
const fs=require('node:fs');
const job=JSON.parse(fs.readFileSync('/run/owerva/registration.json')).job;
const token=fs.readFileSync('/run/owerva/token','utf8').trim();
fetch('http://'+process.env.OWERA_BROKER_IP+':8443/v1/fetch',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:JSON.stringify({jobId:job.jobId,url:process.env.OWERA_PROBE_TARGET,method:'GET',headers:{}})}).then(async r=>{const body=await r.json();console.log(JSON.stringify({status:r.status,upstreamStatus:body.status??null,error:body.error??null}));}).catch(e=>{console.error(e.message);process.exitCode=1;});`;

async function podman(args, allowFailure = false, timeoutMs = 90_000) {
  const result = await new Promise((resolve, reject) => {
    const child = spawn("podman", args, {
      shell: false,
      windowsHide: true,
      signal: AbortSignal.timeout(timeoutMs),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (part) => (stdout += part));
    child.stderr.on("data", (part) => (stderr += part));
    child.once("error", reject);
    child.once("close", (code) => resolve({ code, stdout, stderr }));
  });
  if (!allowFailure && result.code !== 0) {
    throw new Error(
      `podman ${args[0]} exited ${result.code}: ${result.stderr.trim()}`,
    );
  }
  return result;
}

let internalCreated = false;
let externalCreated = false;
let dnsCreated = false;
let brokerCreated = false;
try {
  const rootless = await podman([
    "info",
    "--format",
    "{{.Host.Security.Rootless}}",
  ]).then((r) => r.stdout.trim());
  if (rootless !== "true") throw new Error("Rootless Podman is required");
  for (const image of [brokerImage, browserImage])
    await podman(["image", "exists", image]);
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
  await writeFile(path.join(jobDir, "dns-state"), "public\n");
  await podman(["network", "create", "--internal", "--disable-dns", internal]);
  internalCreated = true;
  await podman(["network", "create", "--disable-dns", external]);
  externalCreated = true;
  await podman([
    "run",
    "-d",
    "--name",
    dnsName,
    "--network",
    external,
    "--user",
    "0",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--cap-add",
    "NET_BIND_SERVICE",
    "--mount",
    `type=bind,source=${fixtureFile},target=/app/dns-fixture.mjs,readonly`,
    "--mount",
    `type=bind,source=${jobDir},target=/run/owerva,readonly`,
    "--entrypoint",
    "node",
    brokerImage,
    "/app/dns-fixture.mjs",
    target.hostname,
    publicAddress,
    "/run/owerva/dns-state",
  ]);
  dnsCreated = true;
  const dnsIp = JSON.parse(
    (
      await podman([
        "inspect",
        dnsName,
        "--format",
        "{{json .NetworkSettings.Networks}}",
      ])
    ).stdout,
  )[external].IPAddress;
  if (!dnsIp) throw new Error("DNS fixture has no egress network IP");
  await podman([
    "run",
    "-d",
    "--name",
    brokerName,
    "--network",
    internal,
    "--network-alias",
    "broker",
    "--dns",
    dnsIp,
    "--read-only",
    "--user",
    "65532:65532",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--cpus",
    "1",
    "--memory",
    "512m",
    "--pids-limit",
    "128",
    "--mount",
    `type=bind,source=${jobDir},target=/run/owerva,readonly`,
    brokerImage,
  ]);
  brokerCreated = true;
  await podman(["network", "connect", external, brokerName]);
  const brokerIp = JSON.parse(
    (
      await podman([
        "inspect",
        brokerName,
        "--format",
        "{{json .NetworkSettings.Networks}}",
      ])
    ).stdout,
  )[internal].IPAddress;
  if (!brokerIp) throw new Error("Broker has no internal IP");
  const request = async () => {
    const result = await podman(
      [
        "run",
        "--rm",
        "--network",
        internal,
        "--read-only",
        "--user",
        "pwuser",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "SYS_CHROOT",
        "--security-opt",
        "no-new-privileges:true",
        "--cpus",
        "1",
        "--memory",
        "1024m",
        "--pids-limit",
        "256",
        "--mount",
        `type=bind,source=${jobDir},target=/run/owerva,readonly`,
        "--env",
        `OWERA_PROBE_TARGET=${target.toString()}`,
        "--env",
        `OWERA_BROKER_IP=${brokerIp}`,
        "--entrypoint",
        "node",
        browserImage,
        "-e",
        probeCode,
      ],
      false,
      60_000,
    );
    return JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
  };
  const first = await request();
  if (
    !(first.status === 200 && first.upstreamStatus === 200) &&
    !(first.status === 502 && /Transport error/.test(first.error ?? ""))
  ) {
    throw new Error(
      `Public DNS answer did not complete: ${JSON.stringify(first)}`,
    );
  }
  await writeFile(path.join(jobDir, "dns-state"), "private\n");
  const fixtureState = (
    await podman(["exec", dnsName, "cat", "/run/owerva/dns-state"])
  ).stdout.trim();
  const brokerResolv = (
    await podman(["exec", brokerName, "cat", "/etc/resolv.conf"])
  ).stdout.trim();
  const second = await request();
  const brokerDnsLog = (await podman(["logs", dnsName])).stdout
    .trim()
    .split(/\r?\n/);
  if (
    fixtureState !== "private" ||
    brokerResolv !== `nameserver ${dnsIp}` ||
    brokerDnsLog[0] !== "public A query" ||
    brokerDnsLog[1] !== "private A query"
  ) {
    throw new Error(
      `DNS fixture was not authoritative: ${JSON.stringify({ fixtureState, brokerResolv, brokerDnsLog })}`,
    );
  }
  if (
    second.status !== 403 ||
    !/address|private|metadata|scope/i.test(second.error ?? "")
  ) {
    throw new Error(
      `Private rebound answer was not denied: ${JSON.stringify(second)}`,
    );
  }
  process.stdout.write(
    JSON.stringify(
      {
        rootless: true,
        target: target.origin,
        dnsFixture: dnsIp,
        first,
        second,
        privateAnswer: "169.254.169.254",
        brokerDnsLog,
      },
      null,
      2,
    ) + "\n",
  );
} finally {
  if (brokerCreated) await podman(["rm", "-f", brokerName], true);
  if (dnsCreated) await podman(["rm", "-f", dnsName], true);
  if (internalCreated) await podman(["network", "rm", internal], true);
  if (externalCreated) await podman(["network", "rm", external], true);
  await rm(jobDir, { recursive: true, force: true });
}
