import { readFile } from "node:fs/promises";
import { runBrowserWorkerJob } from "./index.js";
import { runLiveAuditJob } from "./live-audit.js";
import { runHarCaptureFromEnvironment } from "./capture-har.js";
import { runAuthReadJob } from "./auth-read.js";

if (process.env.OWERA_AUTH_READ === "1") {
  void runAuthReadJob()
    .then(output => process.stdout.write(`${JSON.stringify(output)}\n`))
    .catch(() => { process.stderr.write("Authenticated read worker failed\n"); process.exitCode = 1; });
} else if (process.env.OWERA_CAPTURE_HAR === "1") {
  void runHarCaptureFromEnvironment()
    .then((output) => process.stdout.write(`${JSON.stringify(output)}\n`))
    .catch((error: unknown) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
} else if (process.env.OWERA_LIVE_AUDIT === "1") {
  void runLiveAuditJob()
    .then((output) => {
      process.stdout.write(
        `${JSON.stringify({
          run: output.run,
          result: output.result,
          exitCode: output.exitCode,
          artifactDir: output.artifactDir,
          isStubCoverageOnly: output.isStubCoverageOnly,
        })}\n`,
      );
      process.exitCode = output.exitCode;
    })
    .catch((error: unknown) => {
      process.stderr.write(
        `${error instanceof Error ? error.message : String(error)}\n`,
      );
      process.exitCode = 1;
    });
} else {
  const jobFile = process.env.OWERA_BROWSER_JOB_FILE;
  if (!jobFile) {
    process.stderr.write("OWERA_BROWSER_JOB_FILE is required\n");
    process.exitCode = 1;
  } else {
    void readFile(jobFile, "utf8")
      .then((content) => JSON.parse(content) as { job?: unknown })
      .then(({ job }) =>
        runBrowserWorkerJob({
          jobInput: job,
          scopePolicyOptions: { allowNonFixtureModes: true },
        }),
      )
      .then((result) => {
        process.stdout.write(`${JSON.stringify(result)}\n`);
        const navigation = result.result?.results.find(
          (item) => item.ruleId === "worker.browser.navigation",
        );
        if (result.status !== "completed" || navigation?.outcome !== "passed") {
          process.exitCode = 1;
        }
      })
      .catch((error: unknown) => {
        process.stderr.write(
          `${error instanceof Error ? error.message : String(error)}\n`,
        );
        process.exitCode = 1;
      });
  }
}
