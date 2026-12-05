import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  openApprovedPage,
  type BrowserLauncher,
} from "../packages/browser/dist/index.js";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import { EXIT_CODES, runAudit } from "../packages/core/dist/index.js";
import {
  BudgetTracker,
  createScopePolicy,
} from "../packages/scope/dist/index.js";
import {
  startFixtureServer,
  startSinkServer,
} from "../fixtures/web/server.mjs";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempArtifactsDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "owerva-browser-"));
  tempDirs.push(dir);
  return dir;
}

describe("browser session, crawler integration, and failure handling", () => {
  it("keeps a DOM snapshot when a slow resource delays the full load event", async () => {
    const resolved = loadConfigFromString(JSON.stringify({
      version: 1,
      profile: "quick",
      target: { baseUrl: "https://staging.example.com/" },
      scope: {
        mode: "staging",
        allowedOrigins: ["https://staging.example.com"],
        maxRequests: 10,
        maxBytes: 100000,
      },
    }), { format: "json" });
    const policy = createScopePolicy(resolved.config, {
      allowNonFixtureModes: true,
    })!;
    const budget = new BudgetTracker(resolved.config.scope);
    const result = await openApprovedPage(
      { url: "https://staging.example.com/", timeoutMs: 300 },
      {
        policy,
        budget,
        brokerFetch: async (request) => {
          if (request.url.pathname === "/slow.png") {
            await new Promise((resolve) => setTimeout(resolve, 3000));
            return { status: 200, headers: { "content-type": "image/png" }, body: Buffer.alloc(0) };
          }
          return {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8" },
            body: Buffer.from('<!doctype html><title>Partial load</title><h1>Rendered</h1><img src="/slow.png">'),
          };
        },
      },
    );
    expect(result.outcome).toBe("completed");
    if (result.outcome === "completed") {
      expect(result.snapshot.status).toBe(200);
      expect(result.snapshot.title).toBe("Partial load");
      expect(result.snapshot.loadEventObserved).toBe(false);
    }
  }, 10_000);

  it("retains bounded console and response evidence when DOMContentLoaded times out", async () => {
    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://staging.example.com/" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://staging.example.com"],
          maxRequests: 10,
          maxBytes: 100000,
        },
      }),
      { format: "json" },
    );
    const policy = createScopePolicy(resolved.config, {
      allowNonFixtureModes: true,
    })!;
    const budget = new BudgetTracker(resolved.config.scope);
    const result = await openApprovedPage(
      { url: "https://staging.example.com/", timeoutMs: 300 },
      {
        policy,
        budget,
        brokerFetch: async (request) => {
          if (request.url.pathname === "/slow.js") {
            await new Promise((resolve) => setTimeout(resolve, 1000));
            return { status: 200, headers: { "content-type": "text/javascript" }, body: Buffer.from("") };
          }
          return {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8" },
            body: Buffer.from(
              '<!doctype html><title>Slow DOM</title><script>console.error("preload error")</script><script src="/slow.js"></script>',
            ),
          };
        },
      },
    );
    expect(result.outcome).toBe("scanner-error");
    if (result.outcome !== "completed") {
      expect(result.reason).toMatch(/timeout/i);
      expect(result.status).toBe(200);
      expect(result.responseCount).toBeGreaterThan(0);
      expect(result.consoleErrors).toEqual(
        expect.arrayContaining([{ type: "error", text: "preload error" }]),
      );
    }
  }, 10_000);

  it("uses the current clock for a brokered staging page", async () => {
    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://staging.example.com/" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://staging.example.com"],
          maxRequests: 10,
          maxBytes: 100000,
        },
      }),
      { format: "json" },
    );
    const policy = createScopePolicy(resolved.config, {
      allowNonFixtureModes: true,
    })!;
    const budget = new BudgetTracker(resolved.config.scope);
    let browserTime = 0;
    const result = await openApprovedPage(
      {
        url: "https://staging.example.com/",
        onPageReady: async (page) => {
          browserTime = await page.evaluate(() => Date.now());
        },
      },
      {
        policy,
        budget,
        brokerFetch: async () => ({
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: Buffer.from(
            '<!doctype html><title>Clock probe</title><script>setTimeout(() => { throw new Error("first runtime issue") }, 300); setTimeout(() => { throw new TypeError("second runtime issue") }, 500); setTimeout(() => console.error("third console issue"), 700)</script>',
          ),
        }),
      },
    );
    expect(result.outcome).toBe("completed");
    expect(Math.abs(browserTime - Date.now())).toBeLessThan(60_000);
    if (result.outcome === "completed") {
      expect(result.snapshot.environmentMetadata.clockSettings).toEqual({
        deterministic: false,
      });
      expect(result.snapshot.pageErrors).toEqual(
        expect.arrayContaining(["first runtime issue", "second runtime issue"]),
      );
      expect(result.snapshot.consoleMessages).toEqual(
        expect.arrayContaining([
          { type: "error", text: "third console issue" },
        ]),
      );
    }
  }, 15_000);

  it("separates scan-policy resource aborts from page console errors", async () => {
    const origin = "https://staging.example.com";
    const config = loadConfigFromString(JSON.stringify({
      version: 1,
      profile: "quick",
      target: { baseUrl: `${origin}/` },
      scope: { mode: "staging", allowedOrigins: [origin], maxRequests: 10,
        maxBytes: 100000, maxDurationMs: 30000 },
    }), { format: "json" });
    const result = await openApprovedPage(`${origin}/`, {
      policy: createScopePolicy(config.config, { allowNonFixtureModes: true }),
      budget: new BudgetTracker(config.config.scope),
      brokerFetch: async () => ({
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        body: Buffer.from('<!doctype html><title>Blocked resource probe</title><img src="https://out-of-scope.example.test/logo.png">'),
      }),
    });
    expect(result.outcome).toBe("completed");
    if (result.outcome === "completed") {
      expect(result.snapshot.requests.some((request) => request.blockedReason)).toBe(true);
      expect(result.snapshot.consoleMessages.some((message) =>
        message.type === "error" && message.source === "scan-policy")).toBe(true);
      expect(result.snapshot.pageErrors).toEqual([]);
    }
  }, 15_000);

  it("opens an approved fixture page at 375x812 with chromiumSandbox, reads title, viewport, and optional screenshot", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "fixture",
        target: { baseUrl: `${fixture.origin}/overflow` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
        },
      }),
      { format: "json" },
    );
    const policy = createScopePolicy(resolved.config)!;
    const budget = new BudgetTracker(resolved.config.scope);

    // Without captureScreenshot -> no screenshot buffer
    const noShot = await openApprovedPage(
      {
        url: `${fixture.origin}/overflow`,
        viewport: { width: 375, height: 812 },
        captureScreenshot: false,
      },
      { policy, budget },
    );
    expect(noShot.outcome).toBe("completed");
    if (noShot.outcome === "completed") {
      expect(noShot.snapshot.title).toBe("Fixture");
      expect(noShot.snapshot.viewport.width).toBe(375);
      expect(noShot.snapshot.viewport.height).toBe(812);
      expect(noShot.snapshot.viewport.scrollWidth).toBeGreaterThan(375);
      expect(noShot.snapshot.screenshot).toBeUndefined();
    }

    // With captureScreenshot -> PNG buffer returned
    const withShot = await openApprovedPage(
      {
        url: `${fixture.origin}/good`,
        viewport: { width: 375, height: 812 },
        captureScreenshot: true,
      },
      { policy, budget },
    );
    expect(withShot.outcome).toBe("completed");
    if (withShot.outcome === "completed") {
      expect(withShot.snapshot.screenshot).toBeInstanceOf(Buffer);
      expect(withShot.snapshot.screenshot!.byteLength).toBeGreaterThan(100);
    }
  }, 15_000);

  it("blocks off-scope redirects and prevents traffic from reaching the sink server", async () => {
    const sink = await startSinkServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(sink.close);
    const fixture = await startFixtureServer({
      host: "127.0.0.1",
      port: 0,
      sinkOrigin: sink.origin,
    });
    cleanups.push(fixture.close);

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "fixture",
        target: { baseUrl: `${fixture.origin}/redirect-sink` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
        },
      }),
      { format: "json" },
    );
    const policy = createScopePolicy(resolved.config)!;
    const budget = new BudgetTracker(resolved.config.scope);

    const result = await openApprovedPage(
      { url: `${fixture.origin}/redirect-sink` },
      { policy, budget },
    );

    expect(result.outcome).toBe("not-tested");
    expect(sink.requests).toHaveLength(0);
  }, 15_000);

  it("runs fixture profile with navigation only against loop fixture, recording ledger and screenshot", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "fixture",
        target: { baseUrl: `${fixture.origin}/loop-a` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
          maxPages: 5,
          maxDepth: 3,
        },
        evidence: { screenshots: "always" },
      }),
      { format: "json" },
    );

    expect(resolved.config.auditors).toEqual(["navigation"]);

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    expect(output.run.state).toBe("completed");
    expect(output.exitCode).toBe(EXIT_CODES.SUCCESS);
    // Fixture profile selects navigation only -> no unimplemented auditors
    expect(
      output.result.coverage.every((c) => c.ruleId === "navigation.page-load"),
    ).toBe(true);
    expect(output.result.results.every((r) => r.outcome === "passed")).toBe(
      true,
    );

    // Screenshot evidence recorded
    const screenshots = output.result.artifacts.filter(
      (a) => a.kind === "screenshot",
    );
    expect(screenshots.length).toBeGreaterThanOrEqual(2);

    // Crawl ledger recorded and deduplicated loop-a <-> loop-b
    const ledgerArtifact = output.result.artifacts.find((a) =>
      a.relativeKey.includes("crawl-ledger"),
    );
    expect(ledgerArtifact).toBeDefined();
    const ledger = JSON.parse(
      await readFile(
        path.join(output.artifactDir, ledgerArtifact!.relativeKey),
        "utf8",
      ),
    );
    expect(ledger.counts.discovered).toBe(2);
    expect(ledger.counts.tested).toBe(2);
  }, 20_000);

  it("prevents further requests when request budget is exhausted", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    cleanups.push(fixture.close);

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "fixture",
        target: { baseUrl: `${fixture.origin}/loop-a` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
          maxPages: 5,
          maxDepth: 2,
          maxRequests: 1,
        },
      }),
      { format: "json" },
    );
    const policy = createScopePolicy(resolved.config)!;
    const budget = new BudgetTracker(resolved.config.scope);

    const first = await openApprovedPage(
      { url: `${fixture.origin}/loop-a` },
      { policy, budget },
    );
    expect(first.outcome).toBe("completed");

    const second = await openApprovedPage(
      { url: `${fixture.origin}/loop-b` },
      { policy, budget },
    );
    expect(second.outcome).toBe("not-tested");
    expect(budget.snapshot().requests).toBe(1);
  }, 15_000);

  it("produces failed/scanner-error rather than pass on simulated browser crash", async () => {
    const artifactsRoot = await makeTempArtifactsDir();
    const crashingLauncher: BrowserLauncher = {
      launch: async () => {
        throw new Error("Simulated Chromium process crash (SIGSEGV)");
      },
    };

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "fixture",
        target: { baseUrl: "http://127.0.0.1:4173/good" },
        scope: {
          mode: "fixture",
          allowedOrigins: ["http://127.0.0.1:4173"],
        },
      }),
      { format: "json" },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
      browserLauncher: crashingLauncher,
    });

    expect(output.exitCode).toBe(EXIT_CODES.INFRA_OR_INCOMPLETE);
    expect(output.result.results[0]?.outcome).toBe("scanner-error");
    expect(output.result.results[0]?.reason).toContain(
      "Simulated Chromium process crash",
    );
  });
});
