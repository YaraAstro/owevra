import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

const browserImage = "localhost/owerva-browser-worker:local";
const brokerImage = "localhost/owerva-egress-broker:local";
const probeFile = fileURLToPath(
  new URL("./t30-network-probe.mjs", import.meta.url),
);
const suffix = randomBytes(4).toString("hex");
const network = `ow_t30_verify_${suffix}`;
const peer = `ow_t30_peer_${suffix}`;
const probeName = `ow_t30_probe_${suffix}`;

async function podman(args, allowFailure = false, timeoutMs = 90_000) {
  const result = await new Promise((resolve, reject) => {
    const child = spawn("podman", args, {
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
  if (!allowFailure && result.code !== 0)
    throw new Error(`podman ${args[0]} failed: ${result.stderr.trim()}`);
  return result;
}

const rootless = await podman([
  "info",
  "--format",
  "{{.Host.Security.Rootless}}",
]).then((result) => result.stdout.trim());
if (rootless !== "true")
  throw new Error("T30 verification requires rootless Podman");
for (const image of [browserImage, brokerImage])
  await podman(["image", "exists", image]);

let networkCreated = false;
let peerCreated = false;
try {
  await podman(["network", "create", "--internal", network]);
  networkCreated = true;
  const inspected = await podman([
    "network",
    "inspect",
    network,
    "--format",
    "{{.Internal}}",
  ]).then((result) => result.stdout.trim());
  if (inspected !== "true")
    throw new Error("Podman did not create an internal network");
  await podman([
    "run",
    "-d",
    "--name",
    peer,
    "--network",
    network,
    "--network-alias",
    "t30_peer",
    "--read-only",
    "--user",
    "65532:65532",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--entrypoint",
    "node",
    brokerImage,
    "-e",
    "require('node:net').createServer(s=>s.end()).listen(8765,'0.0.0.0')",
  ]);
  peerCreated = true;
  const probe = await podman(
    [
      "run",
      "--rm",
      "--name",
      probeName,
      "--network",
      network,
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
      "--tmpfs",
      "/tmp:rw,noexec,nosuid,nodev,size=256m",
      "--mount",
      `type=bind,source=${probeFile},target=/app/t30-network-probe.mjs,readonly`,
      "--entrypoint",
      "node",
      browserImage,
      "/app/t30-network-probe.mjs",
    ],
    true,
  );
  process.stdout.write(probe.stdout);
  if (probe.code !== 0)
    throw new Error(`T30 probe failed: ${probe.stderr.trim()}`);
  const result = JSON.parse(probe.stdout.trim());
  if (result.passed !== true)
    throw new Error("T30 probe omitted a passing result");
} finally {
  await podman(["rm", "-f", probeName], true);
  if (peerCreated) await podman(["rm", "-f", peer], true);
  if (networkCreated) await podman(["network", "rm", network], true);
}
