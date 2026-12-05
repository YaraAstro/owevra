import { randomBytes, createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";

async function worker() {
  const { openApprovedPage } = await import("@owerva/browser");
  const { BudgetTracker, createScopePolicy } = await import("@owerva/scope");
  const { WorkerJobPayload } = await import("@owerva/schema");
  const { createBrokerTransport } = await import("/app/dist/index.js");
  const registration = JSON.parse(
    await readFile(process.env.OWERA_BROWSER_JOB_FILE, "utf8"),
  );
  const job = WorkerJobPayload.parse(registration.job);
  const token = (
    await readFile(process.env.OWERA_BROKER_TOKEN_FILE, "utf8")
  ).trim();
  const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
  if (!policy || job.requestedMode !== "passive" || policy.mode !== "staging") {
    throw new Error("The menu probe requires a passive staging job");
  }
  const brokerFetch = createBrokerTransport(
    process.env.OWERA_EGRESS_BROKER,
    job.jobId,
    token,
  );
  const interaction = { buttonCount: 0, clicked: false, pageErrors: [] };
  const result = await openApprovedPage(
    {
      url: job.config.target.baseUrl,
      viewport: { width: 375, height: 812 },
      timeoutMs: 30_000,
      ...(process.env.OWERA_MENU_PROBE_FIXED_CLOCK === "1"
        ? {
            clockSettings: {
              deterministic: true,
              fixedTime: "2026-01-01T00:00:00.000Z",
            },
          }
        : {}),
      onPageReady: async (page) => {
        page.on("pageerror", (error) => {
          interaction.pageErrors.push(String(error.message).slice(0, 500));
        });
        await page
          .waitForLoadState("load", { timeout: 10_000 })
          .catch(() => {});
        await page.waitForTimeout(1500);
        const buttons = page.locator("button[aria-expanded]");
        interaction.buttonCount = await buttons.count();
        let button = page.getByRole("button", { name: /menu/i }).first();
        if ((await button.count()) === 0) button = buttons.first();
        if ((await button.count()) === 0) {
          interaction.error = "No mobile-menu button found";
          return;
        }
        interaction.label = await button.getAttribute("aria-label");
        interaction.before = await button.getAttribute("aria-expanded");
        // The DOM interaction is observed without allowing the click to send
        // any further request, including a same-origin GET with side effects.
        await page.route("**/*", (route) => route.abort("blockedbyclient"));
        try {
          await button.click({ timeout: 5000 });
          interaction.clicked = true;
          await page.waitForTimeout(500);
          interaction.after = await button.getAttribute("aria-expanded");
          const dialog = page.getByRole("dialog").first();
          interaction.dialogVisible =
            (await dialog.count()) > 0 && (await dialog.isVisible());
        } catch (error) {
          interaction.error = String(error).slice(0, 500);
        }
      },
    },
    { policy, budget: new BudgetTracker(job.config.scope), brokerFetch },
  );
  process.stdout.write(
    JSON.stringify({
      outcome: result.outcome,
      ...(result.outcome === "completed"
        ? {
            status: result.snapshot.status,
            clockSettings: result.snapshot.environmentMetadata.clockSettings,
            pageErrors: result.snapshot.pageErrors,
          }
        : { reason: result.reason }),
      interaction,
    }) + "\n",
  );
}

function podman(args, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const child = spawn("podman", args, {
      shell: false,
      windowsHide: true,
      signal: AbortSignal.timeout(timeoutMs),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk) => (stderr += chunk.toString()));
    child.on("error", reject);
    child.on("close", (code) =>
      code === 0
        ? resolve({ stdout, stderr })
        : reject(new Error(`podman ${args[0]} failed (${code}): ${stderr}`)),
    );
  });
}

async function host() {
  const [configFile, approvalFile] = process.argv.slice(2);
  if (!configFile || !approvalFile) {
    throw new Error(
      "Usage: node scripts/diagnose-contained-menu.mjs CONFIG APPROVAL",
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
  if (
    config.scope.mode !== "staging" ||
    new URL(config.target.baseUrl).protocol !== "https:" ||
    config.scope.maxPages > 1 ||
    config.scope.maxRequests > 40 ||
    config.scope.maxDurationMs > 90_000 ||
    config.scope.maxBytes > 5_000_000
  ) {
    throw new Error("Menu probe accepts one bounded HTTPS staging page only");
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
  if (!decision.allowed)
    throw new Error(`${decision.code}: ${decision.reason}`);
  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const jobDir = await mkdtemp(path.join(artifactRoot, ".menu-probe-"));
  const suffix = randomBytes(5).toString("hex");
  const internal = `ow_menu_internal_${suffix}`;
  const external = `ow_menu_external_${suffix}`;
  const broker = `ow_menu_broker_${suffix}`;
  const browser = `ow_menu_browser_${suffix}`;
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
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
    await podman(["network", "create", "--internal", internal]);
    internalCreated = true;
    await podman(["network", "create", external]);
    externalCreated = true;
    await podman([
      "run",
      "-d",
      "--name",
      broker,
      "--network",
      internal,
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
      "localhost/owerva-egress-broker:local",
    ]);
    brokerCreated = true;
    await podman(["network", "connect", external, broker]);
    await new Promise((resolve) => setTimeout(resolve, 1000));
    const probe = await podman(
      [
        "run",
        "--rm",
        "--name",
        browser,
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
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=256m",
        "--tmpfs",
        "/scratch:rw,noexec,nosuid,nodev,size=256m",
        "--mount",
        `type=bind,source=${jobDir},target=/run/owerva,readonly`,
        "--mount",
        `type=bind,source=${fileURLToPath(import.meta.url)},target=/app/probe.mjs,readonly`,
        "-e",
        `OWERA_EGRESS_BROKER=http://${broker}:8443`,
        "-e",
        "OWERA_BROKER_TOKEN_FILE=/run/owerva/token",
        "-e",
        "OWERA_BROWSER_JOB_FILE=/run/owerva/registration.json",
        "-e",
        "OWERA_MENU_PROBE_WORKER=1",
        ...(process.env.OWERA_MENU_PROBE_FIXED_CLOCK === "1"
          ? ["-e", "OWERA_MENU_PROBE_FIXED_CLOCK=1"]
          : []),
        "--entrypoint",
        "node",
        "localhost/owerva-browser-worker:local",
        "/app/probe.mjs",
      ],
      120_000,
    );
    const output = JSON.parse(probe.stdout.trim().split(/\r?\n/).at(-1));
    process.stdout.write(JSON.stringify(output, null, 2) + "\n");
  } finally {
    await podman(["rm", "-f", browser]).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", broker]).catch(() => {});
    if (externalCreated)
      await podman(["network", "rm", external]).catch(() => {});
    if (internalCreated)
      await podman(["network", "rm", internal]).catch(() => {});
    if (path.dirname(jobDir) === artifactRoot) {
      await rm(jobDir, { recursive: true, force: true });
    }
  }
}

try {
  if (process.env.OWERA_MENU_PROBE_WORKER === "1") await worker();
  else await host();
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exitCode = 1;
}
