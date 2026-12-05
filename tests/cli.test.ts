import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { startFixtureServer } from "../fixtures/web/server.mjs";

const execFileAsync = promisify(execFile);
const CLI_ENTRY = path.resolve("apps/cli/dist/index.js");

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
});

async function runCli(
  args: string[],
  cwd?: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [CLI_ENTRY, ...args],
      { cwd },
    );
    return { code: 0, stdout, stderr };
  } catch (err: unknown) {
    const execErr = err as {
      code?: number;
      stdout?: string;
      stderr?: string;
    };
    return {
      code: typeof execErr.code === "number" ? execErr.code : 1,
      stdout: execErr.stdout ?? "",
      stderr: execErr.stderr ?? "",
    };
  }
}

describe("owerva CLI (built entrypoint)", () => {
  it("reports an incomplete hosted crawl with exit code 3", async () => {
    const res = await runCli([
      "scan-hosted",
      "https://unresolvable.invalid/",
      "--authorized",
      "--crawl",
      "--max-pages",
      "2",
    ]);
    expect(res.code).toBe(3);
    expect(JSON.parse(res.stdout).ledger.counts.error).toBeGreaterThan(0);
  }, 30_000);

  it("supports --help, --version, and doctor", async () => {
    const help = await runCli(["--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("scan");
    expect(help.stdout).toContain("doctor");

    const version = await runCli(["--version"]);
    expect(version.code).toBe(0);
    expect(version.stdout.trim()).toBe("0.2.0-pre");

    const doctor = await runCli(["doctor"]);
    expect(doctor.code).toBe(0);
    const parsed = JSON.parse(doctor.stdout);
    expect(parsed.supportedNode).toBe(true);
    expect(parsed.publicModeEnabled).toBe(false);
  }, 30_000);

  it("rejects ambiguous URL/config arguments and unapproved origins with exit code 2", async () => {
    const ambiguous = await runCli([
      "scan",
      "http://127.0.0.1:4173/good",
      "--config",
      "examples/configs/quick.yaml",
    ]);
    expect(ambiguous.code).toBe(2);

    const missing = await runCli(["scan"]);
    expect(missing.code).toBe(2);

    const unapproved = await runCli([
      "scan",
      "https://example.com/",
      "--profile",
      "quick",
    ]);
    expect(unapproved.code).toBe(2);
  }, 30_000);

  it("executes scan with --config against live fixture server and outputs JSON to stdout", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);

    const workDir = await mkdtemp(path.join(os.tmpdir(), "owerva-cli-"));
    cleanups.push(() => rm(workDir, { recursive: true, force: true }));

    const configPath = path.join(workDir, "fixture.json");
    await writeFile(
      configPath,
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
        },
      }),
      "utf8",
    );

    const res = await runCli(
      ["scan", "--config", configPath, "--format", "json"],
      workDir,
    );

    expect(res.code).toBe(0);
    expect(res.stderr).toContain("validating");
    const report = JSON.parse(res.stdout);
    expect(report.run.state).toBe("completed");
    expect(report.exitCode).toBe(0);
    expect(report.result.results[0].outcome).toBe("passed");
  }, 60_000);
});
