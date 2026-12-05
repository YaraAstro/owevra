import { describe, expect, it, vi } from "vitest";
import {
  crawlHostedSite,
  inspectHostedSite,
} from "../packages/core/dist/index.js";

describe("passive hosted inspection", () => {
  it("discovers same-origin sitemap routes after HTML links", async () => {
    const transport = vi.fn(async (request: { url: URL; method: string }) => ({
      status: 200,
      headers: {
        "content-type":
          request.url.pathname === "/sitemap.xml"
            ? "application/xml"
            : "text/html",
      },
      body: Buffer.from(
        request.url.pathname === "/sitemap.xml"
          ? "<urlset><url><loc>https://example.com/from-sitemap</loc></url><url><loc>https://outside.example/</loc></url></urlset>"
          : "<h1>Page</h1>",
      ),
    }));
    const report = await crawlHostedSite("https://example.com/", {
      maxPages: 3,
      includeSitemap: true,
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport,
    });
    expect(
      report.visitedPages.map((page) => new URL(page.url).pathname),
    ).toEqual(["/", "/from-sitemap"]);
    expect(report.ledger.counts.excluded).toBeGreaterThan(0);
    expect(
      transport.mock.calls.map(([request]) => request.url.pathname),
    ).toEqual(["/", "/sitemap.xml", "/from-sitemap"]);
  });

  it("crawls bounded same-origin static links through the pinned transport", async () => {
    const transport = vi.fn(async (request: { url: URL; method: string }) => ({
      status: 200,
      headers: { "content-type": "text/html" },
      body: Buffer.from(
        request.url.pathname === "/"
          ? '<a href="/about">About</a><a href="https://other.example/">Other</a>'
          : "<h1>About</h1>",
      ),
    }));
    const report = await crawlHostedSite("https://example.com/", {
      maxPages: 2,
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport,
    });
    expect(
      report.visitedPages.map((page) => new URL(page.url).pathname),
    ).toEqual(["/", "/about"]);
    expect(report.ledger.counts.excluded).toBeGreaterThan(0);
    expect(transport).toHaveBeenCalledTimes(2);
    expect(
      transport.mock.calls.every(([request]) => request.method === "GET"),
    ).toBe(true);
  });

  it("rejects invalid crawl limits and private DNS before fetching", async () => {
    await expect(
      crawlHostedSite("https://example.com/", { maxPages: 11 }),
    ).rejects.toThrow();
    const transport = vi.fn();
    const report = await crawlHostedSite("https://example.com/", {
      resolver: async () => [{ address: "127.0.0.1", family: 4 }],
      transport,
    });
    expect(report.visitedPages).toHaveLength(0);
    expect(report.ledger.counts.error).toBe(1);
    expect(transport).not.toHaveBeenCalled();
  });

  it("inspects an explicitly named public HTTPS origin with HEAD", async () => {
    const transport = vi.fn(async () => ({
      status: 200,
      headers: {
        "content-type": "text/html",
        "strict-transport-security": "max-age=31536000",
      },
      body: Buffer.alloc(0),
    }));
    const report = await inspectHostedSite("https://example.com/", {
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport,
    });
    expect(report.status).toBe(200);
    expect(report.checks.strictTransportSecurity).toBe("max-age=31536000");
    expect(transport).toHaveBeenCalledWith(
      expect.objectContaining({ method: "HEAD" }),
    );
  });

  it("rejects private DNS answers before transport", async () => {
    const transport = vi.fn();
    await expect(
      inspectHostedSite("https://example.com/", {
        resolver: async () => [{ address: "127.0.0.1", family: 4 }],
        transport,
      }),
    ).rejects.toThrow();
    expect(transport).not.toHaveBeenCalled();
  });

  it("does not follow an off-origin redirect", async () => {
    const transport = vi.fn(async () => ({
      status: 302,
      headers: { location: "https://different.example/" },
      body: Buffer.alloc(0),
    }));
    await expect(
      inspectHostedSite("https://example.com/", {
        resolver: async () => [{ address: "93.184.215.14", family: 4 }],
        transport,
      }),
    ).rejects.toThrow(/outside approved allowedOrigins/);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it("rejects non-HTTPS URLs and custom ports", async () => {
    await expect(inspectHostedSite("http://example.com/")).rejects.toThrow();
    await expect(
      inspectHostedSite("https://example.com:8443/"),
    ).rejects.toThrow();
  });
});
