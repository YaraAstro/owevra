#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { Command } from "commander";
import {
  loadConfigFile,
  loadConfigFromString,
  type ResolvedConfig,
} from "@owerva/config";
import { approveBaseline, computeCaptureHash, rejectBaseline, reviewBaselineRevision } from "@owerva/auditor-visual";
import {
  ConfigValidationError,
  EXIT_CODES,
  TOOL_VERSION,
} from "@owerva/core/meta";
import { compareRuns, type RunComparisonMetadata } from "@owerva/findings";
import { PolicyThresholdConfigSchema, evaluatePolicy } from "@owerva/policy";
import {
  formatAuditReport,
  formatCanonicalJsonReport,
  formatHtmlReport,
  type ReportFormat,
} from "@owerva/reporters";
import { AuditResult, AuditRun, VisualBaseline } from "@owerva/schema";

const APPROVED_FIXTURE_ORIGINS = new Set([
  "http://127.0.0.1:4173",
  "http://localhost:4173",
  "http://[::1]:4173",
]);

interface ScanCliOptions {
  config?: string;
  profile?: string;
  format?: string;
}

function buildFixturePresetConfig(
  targetUrl: string,
  profile: string,
): ResolvedConfig {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new ConfigValidationError(`Invalid target URL: ${targetUrl}`);
  }

  if (!APPROVED_FIXTURE_ORIGINS.has(parsed.origin)) {
    throw new ConfigValidationError(
      `URL-only fixture preset only permits approved fixture origins (${Array.from(
        APPROVED_FIXTURE_ORIGINS,
      ).join(", ")}); use --config for custom origins`,
    );
  }

  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile,
      target: { baseUrl: targetUrl },
      scope: {
        mode: "fixture",
        allowedOrigins: [parsed.origin],
      },
    }),
    { format: "json" },
  );
}

async function resolveScanConfig(
  urlArg: string | undefined,
  opts: ScanCliOptions,
): Promise<ResolvedConfig> {
  if (urlArg && opts.config) {
    throw new ConfigValidationError(
      "Ambiguous target: provide either [url] or --config <file>, not both",
    );
  }
  if (!urlArg && !opts.config) {
    throw new ConfigValidationError(
      "Missing target: provide either [url] or --config <file>",
    );
  }

  if (opts.config) {
    const loaded = await loadConfigFile(opts.config);
    if (opts.profile && opts.profile !== loaded.config.profile) {
      throw new ConfigValidationError(
        `Ambiguous profile override: --profile '${opts.profile}' conflicts with config profile '${loaded.config.profile}'`,
      );
    }
    return loaded;
  }

  return buildFixturePresetConfig(urlArg!, opts.profile ?? "quick");
}

function parseFormat(raw: string | undefined): ReportFormat {
  const fmt = raw ?? "text";
  if (fmt !== "json" && fmt !== "text" && fmt !== "html") {
    throw new ConfigValidationError(
      `Unsupported --format '${fmt}'; expected 'json', 'text', or 'html'`,
    );
  }
  return fmt;
}

async function loadResultAndManifest(resultsFilePath: string): Promise<{
  result: AuditResult;
  manifest?: AuditRun;
}> {
  const rawResult = await readFile(resultsFilePath, "utf8");
  const result = AuditResult.parse(JSON.parse(rawResult));
  const manifestPath = path.join(
    path.dirname(resultsFilePath),
    "manifest.json",
  );
  try {
    const rawManifest = await readFile(manifestPath, "utf8");
    const manifest = AuditRun.parse(JSON.parse(rawManifest));
    return { result, manifest };
  } catch {
    return { result };
  }
}

function toComparisonMeta(
  result: AuditResult,
  manifest?: AuditRun,
): RunComparisonMetadata {
  return {
    runId: result.runId,
    ...(manifest?.toolVersion ? { toolVersion: manifest.toolVersion } : {}),
    ...(manifest?.configDigest ? { configDigest: manifest.configDigest } : {}),
    ...(manifest?.state ? { state: manifest.state } : {}),
  };
}

const program = new Command();

program
  .name("owerva")
  .description("Owerva deterministic web quality & security audit CLI")
  .version(TOOL_VERSION);

program
  .command("scan-hosted")
  .description(
    "Inspect an authorized public HTTPS site with HEAD or bounded static crawling",
  )
  .argument("<url>", "HTTPS URL of a site you are authorized to inspect")
  .requiredOption(
    "--authorized",
    "Confirm you are authorized to inspect this site",
  )
  .option("--crawl", "Crawl up to five same-origin static HTML pages")
  .option(
    "--sitemap",
    "Include same-origin /sitemap.xml after HTML links (requires --crawl)",
  )
  .option("--max-pages <count>", "Crawl page limit (1–10; requires --crawl)")
  .action(
    async (
      url: string,
      opts: { crawl?: boolean; sitemap?: boolean; maxPages?: string },
    ) => {
      try {
        const { crawlHostedSite, inspectHostedSite } =
          await import("@owerva/core");
        if (opts.maxPages !== undefined && !opts.crawl) {
          throw new Error("--max-pages requires --crawl");
        }
        if (opts.sitemap && !opts.crawl) {
          throw new Error("--sitemap requires --crawl");
        }
        const maxPages =
          opts.maxPages === undefined ? undefined : Number(opts.maxPages);
        const result = opts.crawl
          ? await crawlHostedSite(url, {
              ...(maxPages === undefined ? {} : { maxPages }),
              includeSitemap: opts.sitemap ?? false,
            })
          : await inspectHostedSite(url);
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
        if (
          opts.crawl &&
          "ledger" in result &&
          result.ledger.counts.error > 0
        ) {
          process.exitCode = EXIT_CODES.INFRA_OR_INCOMPLETE;
        }
      } catch (err) {
        process.stderr.write(
          `Error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        process.exitCode = EXIT_CODES.INVALID_CONFIG;
      }
    },
  );

program
  .command("visual-baseline-review")
  .description("Explicitly approve or reject a captured visual baseline candidate")
  .argument("<candidate>", "Candidate baseline JSON from visual scan evidence")
  .requiredOption("--image <file>", "Candidate PNG from the same scan")
  .requiredOption("--decision <decision>", "approve or reject")
  .requiredOption("--actor <name>", "Person making the baseline decision")
  .requiredOption("--reason <text>", "Reason for the decision")
  .option("--previous <file>", "Previously approved baseline JSON for revision history")
  .option("--previous-image <file>", "PNG matching the previously approved baseline")
  .requiredOption("--output <file>", "New reviewed baseline JSON file")
  .action(async (candidate: string, opts: { image: string; decision: string; actor: string; reason: string; previous?: string; previousImage?: string; output: string }) => {
    try {
      if (opts.decision !== 'approve' && opts.decision !== 'reject')
        throw new ConfigValidationError('Decision must be approve or reject');
      const baseline = VisualBaseline.parse(JSON.parse(await readFile(candidate, 'utf8')));
      const image = await readFile(opts.image);
      if (computeCaptureHash(image) !== baseline.captureHash)
        throw new ConfigValidationError('Candidate PNG hash does not match baseline metadata');
      if (baseline.approval.status !== 'pending')
        throw new ConfigValidationError('Only a pending candidate can be reviewed');
      if (Boolean(opts.previous) !== Boolean(opts.previousImage))
        throw new ConfigValidationError('--previous and --previous-image must be supplied together');
      let reviewed;
      if (opts.previous && opts.previousImage) {
        const previous = VisualBaseline.parse(JSON.parse(await readFile(opts.previous, 'utf8')));
        const previousImage = await readFile(opts.previousImage);
        if (computeCaptureHash(previousImage) !== previous.captureHash)
          throw new ConfigValidationError('Previous PNG hash does not match baseline metadata');
        reviewed = reviewBaselineRevision({
          previous, candidate: baseline, decision: opts.decision,
          actor: opts.actor, reason: opts.reason,
        });
      } else {
        reviewed = opts.decision === 'approve'
          ? approveBaseline({ baseline, actor: opts.actor, reason: opts.reason })
          : rejectBaseline({ baseline, actor: opts.actor, reason: opts.reason });
      }
      await writeFile(opts.output, `${JSON.stringify(reviewed, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
      process.stdout.write(`${JSON.stringify({ status: reviewed.approval.status, baselineId: reviewed.baselineId, output: path.resolve(opts.output), captureHash: reviewed.captureHash }, null, 2)}\n`);
    } catch (err) {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = EXIT_CODES.INVALID_CONFIG;
    }
  });

program
  .command("scan-zap-passive")
  .description("Capture approved staging GET responses through the broker and scan the recording in network-none ZAP")
  .requiredOption("--config <file>", "Validated bounded staging audit config")
  .requiredOption("--approval <file>", "Current written ApprovalRecord JSON")
  .action(async (opts: { config: string; approval: string }) => {
    try {
      const { runPassiveZapScan } = await import("./zap-passive.js");
      const output = await runPassiveZapScan(opts.config, opts.approval);
      process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
      if (output.result.outcome !== "completed") process.exitCode = 1;
    } catch (err) {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = err instanceof ConfigValidationError ? EXIT_CODES.INVALID_CONFIG : 1;
    }
  });

program
  .command("scan-auth-read")
  .description("Check approved staging admin paths with a contained read-only login")
  .requiredOption("--config <file>", "Bounded staging config")
  .requiredOption("--approval <file>", "Authenticated-read ApprovalRecord")
  .requiredOption("--credential-file <file>", "Local JSON containing email and password; never put secrets on the command line")
  .requiredOption("--account-ref <ref>", "Approved test account reference")
  .requiredOption("--login-path <path>", "Login path")
  .requiredOption("--protected-path <path...>", "One to three protected read-only paths")
  .action(async (opts: { config: string; approval: string; credentialFile: string; accountRef: string; loginPath: string; protectedPath: string[] }) => {
    try {
      const { runAuthReadScan } = await import("./auth-read.js");
      const result = await runAuthReadScan(opts.config, opts.approval, opts.credentialFile,
        opts.accountRef, opts.loginPath, opts.protectedPath);
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      if (result.outcome !== "completed") process.exitCode = EXIT_CODES.INFRA_OR_INCOMPLETE;
    } catch (err) {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = err instanceof ConfigValidationError ? EXIT_CODES.INVALID_CONFIG : EXIT_CODES.INFRA_OR_INCOMPLETE;
    }
  });

program
  .command("scan-live")
  .description("Run a bounded passive staging audit in isolated Podman workers")
  .requiredOption("--config <file>", "Validated staging audit config")
  .requiredOption("--approval <file>", "Current written ApprovalRecord JSON")
  .option("--visual-baseline <file>", "Explicitly approved visual baseline JSON")
  .option("--visual-image <file>", "PNG referenced by the approved visual baseline")
  .option(
    "-f, --format <format>",
    "Output format (json, text, or html)",
    "json",
  )
  .action(
    async (opts: { config: string; approval: string; format: string; visualBaseline?: string; visualImage?: string }) => {
      try {
        const format = parseFormat(opts.format);
        const { runLiveScan } = await import("./live.js");
        const output = await runLiveScan(opts.config, opts.approval, opts.visualBaseline, opts.visualImage);
        process.stdout.write(
          `${formatAuditReport(
            {
              run: output.run,
              result: output.result,
              exitCode: output.exitCode,
              artifactDir: output.artifactDir,
              notice:
                "Bounded passive staging scan; unsupported checks report not-tested coverage.",
            },
            format,
          )}\n`,
        );
        process.exitCode = output.exitCode;
      } catch (err) {
        process.stderr.write(
          `Error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        process.exitCode =
          err instanceof ConfigValidationError
            ? EXIT_CODES.INVALID_CONFIG
            : EXIT_CODES.INFRA_OR_INCOMPLETE;
      }
    },
  );

program
  .command("doctor")
  .description("Check local Node.js environment and CLI readiness")
  .action(() => {
    const major = Number(process.versions.node.split(".")[0] ?? "0");
    const ok = major === 22;
    const report = {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      supportedNode: ok,
      toolVersion: TOOL_VERSION,
      publicModeEnabled: false,
    };
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exitCode = ok ? EXIT_CODES.SUCCESS : EXIT_CODES.INFRA_OR_INCOMPLETE;
  });

program
  .command("scan")
  .description("Run a constrained audit against a fixture URL or config file")
  .argument("[url]", "Approved fixture target URL")
  .option("-c, --config <file>", "Path to YAML or JSON audit config file")
  .option("-p, --profile <name>", "Config profile (quick, standard, deep)")
  .option("-f, --format <format>", "Output format (json or text)", "text")
  .action(async (urlArg: string | undefined, opts: ScanCliOptions) => {
    const controller = new AbortController();
    const onSignal = () => {
      process.stderr.write("Cancellation signal received, stopping...\n");
      controller.abort(new Error("Cancelled by user signal"));
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);

    try {
      const format = parseFormat(opts.format);
      const resolvedConfig = await resolveScanConfig(urlArg, opts);
      const { runAudit } = await import("@owerva/core");

      const output = await runAudit({
        resolvedConfig,
        signal: controller.signal,
        onEvent: (event) => {
          process.stderr.write(
            `[${event.seq}] ${event.stage}: ${event.message}\n`,
          );
        },
      });

      const notice = output.isStubCoverageOnly
        ? "Fixture-only stub check executed; real auditors are marked not-tested and this is not website quality coverage."
        : "Audit execution completed.";

      const formatted = formatAuditReport(
        {
          run: output.run,
          result: output.result,
          exitCode: output.exitCode,
          artifactDir: output.artifactDir,
          notice,
        },
        format,
      );
      process.stdout.write(`${formatted}\n`);
      process.exitCode = output.exitCode;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${message}\n`);
      if (controller.signal.aborted) {
        process.exitCode = EXIT_CODES.CANCELLED;
      } else if (
        err instanceof ConfigValidationError ||
        (err instanceof Error && err.name === "ZodError")
      ) {
        process.exitCode = EXIT_CODES.INVALID_CONFIG;
      } else {
        process.exitCode = EXIT_CODES.INFRA_OR_INCOMPLETE;
      }
    } finally {
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
    }
  });

program
  .command("compare")
  .description("Compare a baseline results.json against a latest results.json")
  .argument("<baseline>", "Path to baseline results.json")
  .argument("<latest>", "Path to latest results.json")
  .option("--policy <file>", "Optional JSON policy threshold config")
  .option(
    "-f, --format <format>",
    "Output format (json, text, or html)",
    "json",
  )
  .action(
    async (
      baselinePath: string,
      latestPath: string,
      opts: { policy?: string; format?: string },
    ) => {
      try {
        const format = parseFormat(opts.format);
        const [baseLoaded, latestLoaded] = await Promise.all([
          loadResultAndManifest(baselinePath),
          loadResultAndManifest(latestPath),
        ]);

        const policyConfig = opts.policy
          ? PolicyThresholdConfigSchema.parse(
              JSON.parse(await readFile(opts.policy, "utf8")),
            )
          : undefined;

        const comparison = compareRuns({
          baseline: baseLoaded.result,
          latest: latestLoaded.result,
          baselineMeta: toComparisonMeta(
            baseLoaded.result,
            baseLoaded.manifest,
          ),
          latestMeta: toComparisonMeta(
            latestLoaded.result,
            latestLoaded.manifest,
          ),
          ...(policyConfig ? { suppressions: policyConfig.suppressions } : {}),
        });

        const policyEval = evaluatePolicy({
          result: latestLoaded.result,
          ...(latestLoaded.manifest?.state
            ? { runState: latestLoaded.manifest.state }
            : {}),
          comparison,
          ...(policyConfig ? { policyConfig } : {}),
        });

        if (format === "json") {
          process.stdout.write(
            `${formatCanonicalJsonReport({ comparison, policy: policyEval })}\n`,
          );
        } else if (format === "html") {
          process.stdout.write(
            `${formatHtmlReport({
              ...(latestLoaded.manifest ? { run: latestLoaded.manifest } : {}),
              result: latestLoaded.result,
              exitCode: policyEval.exitCode,
              comparison,
              notice: `Policy outcome: ${policyEval.outcome}`,
            })}\n`,
          );
        } else {
          const lines = [
            `Comparison: ${comparison.baselineRunId} -> ${comparison.latestRunId}`,
            `Comparable: ${comparison.comparable}`,
            `Policy Outcome: ${policyEval.outcome} (exit ${policyEval.exitCode})`,
            `Counts: new=${comparison.counts.new}, persisting=${comparison.counts.persisting}, resolved=${comparison.counts.resolved}, worsened=${comparison.counts.worsened}, suppressed=${comparison.counts.suppressed}, incomparable=${comparison.counts.incomparable}`,
          ];
          process.stdout.write(`${lines.join("\n")}\n`);
        }
        process.exitCode = policyEval.exitCode;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        process.stderr.write(`Error: ${message}\n`);
        process.exitCode =
          err instanceof ConfigValidationError ||
          (err instanceof Error && err.name === "ZodError")
            ? EXIT_CODES.INVALID_CONFIG
            : EXIT_CODES.INFRA_OR_INCOMPLETE;
      }
    },
  );

program
  .command("report")
  .description("Render a standalone report from a run results.json file")
  .argument("<resultsFile>", "Path to results.json")
  .option(
    "-f, --format <format>",
    "Output format (html, json, or text)",
    "html",
  )
  .option("-o, --out <file>", "Optional output file path")
  .action(
    async (resultsPath: string, opts: { format?: string; out?: string }) => {
      try {
        const format = parseFormat(opts.format ?? "html");
        const loaded = await loadResultAndManifest(resultsPath);

        let rendered: string;
        if (format === "html") {
          rendered = formatHtmlReport({
            ...(loaded.manifest ? { run: loaded.manifest } : {}),
            result: loaded.result,
          });
        } else if (format === "json") {
          rendered = formatCanonicalJsonReport({
            ...(loaded.manifest ? { run: loaded.manifest } : {}),
            result: loaded.result,
          });
        } else {
          rendered = [
            `Run ID: ${loaded.result.runId}`,
            `Results: ${loaded.result.results.length}`,
            `Findings: ${loaded.result.findings.length}`,
            `Coverage: ${loaded.result.coverage.length}`,
            `Artifacts: ${loaded.result.artifacts.length}`,
          ].join("\n");
        }

        if (opts.out) {
          await writeFile(opts.out, `${rendered}\n`, "utf8");
        } else {
          process.stdout.write(`${rendered}\n`);
        }
        process.exitCode = EXIT_CODES.SUCCESS;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        process.stderr.write(`Error: ${message}\n`);
        process.exitCode =
          err instanceof ConfigValidationError ||
          (err instanceof Error && err.name === "ZodError")
            ? EXIT_CODES.INVALID_CONFIG
            : EXIT_CODES.INFRA_OR_INCOMPLETE;
      }
    },
  );

await program.parseAsync(process.argv);
