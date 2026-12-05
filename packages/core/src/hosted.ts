import {
  BudgetTracker,
  constrainedFetch,
  type DnsResolver,
  type PinnedTransport,
  type ScopePolicy,
} from "@owerva/scope";
import { DEFAULT_MAX_SITEMAP_BYTES, discoverSite } from "@owerva/crawler";

/** A single, unauthenticated HEAD request. No browser or active scanner runs. */
export async function inspectHostedSite(
  target: string,
  dependencies: { resolver?: DnsResolver; transport?: PinnedTransport } = {},
) {
  const url = new URL(target);
  if (url.protocol !== "https:" || url.username || url.password || url.port) {
    throw new Error(
      "Hosted inspection requires a public HTTPS URL without credentials or a custom port",
    );
  }
  const policy: ScopePolicy = {
    mode: "production",
    allowedOrigins: [url.origin],
    allowLoopback: false,
    allowNonFixtureModes: true,
  };
  const budget = new BudgetTracker({
    maxPages: 1,
    maxDepth: 0,
    maxRequests: 3,
    maxDurationMs: 15_000,
    maxBytes: 16_384,
  });
  const timeout = setTimeout(
    () => budget.cancel("Hosted inspection timed out"),
    15_000,
  );
  let result;
  try {
    result = await constrainedFetch(url.toString(), {
      policy,
      budget,
      method: "HEAD",
      maxRedirects: 2,
      ...dependencies,
    });
  } finally {
    clearTimeout(timeout);
  }
  if (result.outcome !== "completed") {
    throw new Error(result.reason);
  }
  const header = (name: string) => {
    const value = result.headers[name];
    return Array.isArray(value) ? value.join(", ") : (value ?? null);
  };
  return {
    target: url.toString(),
    finalUrl: result.finalUrl,
    status: result.status,
    redirects: result.redirectsFollowed,
    checks: {
      contentType: header("content-type"),
      strictTransportSecurity: header("strict-transport-security"),
      contentSecurityPolicy: header("content-security-policy"),
      xContentTypeOptions: header("x-content-type-options"),
      referrerPolicy: header("referrer-policy"),
    },
    coverage:
      "Single passive HEAD request; no page rendering, crawling, or active security scan",
  };
}

/** Static, same-origin HTML link discovery through the pinned HTTP transport. */
export async function crawlHostedSite(
  target: string,
  options: {
    maxPages?: number;
    includeSitemap?: boolean;
    resolver?: DnsResolver;
    transport?: PinnedTransport;
  } = {},
) {
  const url = new URL(target);
  if (url.protocol !== "https:" || url.username || url.password || url.port) {
    throw new Error(
      "Hosted crawl requires a public HTTPS URL without credentials or a custom port",
    );
  }
  const maxPages = options.maxPages ?? 5;
  if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > 10) {
    throw new Error("Hosted crawl maxPages must be an integer from 1 to 10");
  }
  const policy: ScopePolicy = {
    mode: "production",
    allowedOrigins: [url.origin],
    allowLoopback: false,
    allowNonFixtureModes: true,
  };
  const budget = new BudgetTracker({
    maxPages,
    maxDepth: 1,
    maxRequests: maxPages + 4,
    maxDurationMs: 60_000,
    maxBytes: 2_000_000,
  });
  const timeout = setTimeout(
    () => budget.cancel("Hosted crawl timed out"),
    60_000,
  );
  try {
    const discovery = await discoverSite({
      seedUrl: url.toString(),
      policy,
      budget,
      maxDepth: 1,
      includeSitemap: options.includeSitemap ?? false,
      fetchSitemap: async (sitemapUrl) => {
        const response = await constrainedFetch(sitemapUrl, {
          policy,
          budget,
          method: "GET",
          maxRedirects: 2,
          headers: { Accept: "application/xml, text/xml" },
          ...(options.resolver ? { resolver: options.resolver } : {}),
          ...(options.transport ? { transport: options.transport } : {}),
        });
        if (response.outcome !== "completed") {
          throw new Error(`Sitemap fetch failed: ${response.reason}`);
        }
        if (response.status === 404) return null;
        if (response.status !== 200) {
          throw new Error(`Sitemap returned HTTP ${response.status}`);
        }
        if (response.body.length > DEFAULT_MAX_SITEMAP_BYTES) {
          throw new Error("Sitemap exceeds maximum size");
        }
        return response.body.toString("utf8");
      },
      fetchPage: async (pageUrl) => {
        const response = await constrainedFetch(pageUrl, {
          policy,
          budget,
          method: "GET",
          maxRedirects: 2,
          headers: { Accept: "text/html" },
          ...(options.resolver ? { resolver: options.resolver } : {}),
          ...(options.transport ? { transport: options.transport } : {}),
        });
        if (response.outcome !== "completed") {
          return {
            kind: "error",
            failureKind: "network",
            reason: response.reason,
          };
        }
        const rawType = response.headers["content-type"];
        const contentType = Array.isArray(rawType) ? rawType[0] : rawType;
        const anchors: string[] = [];
        if (contentType?.toLowerCase().includes("text/html")) {
          const html = response.body.toString("utf8");
          const link = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
          let match: RegExpExecArray | null;
          while (anchors.length < 100 && (match = link.exec(html)) !== null) {
            const href = (match[1] ?? match[2] ?? "").replace(/&amp;/gi, "&");
            if (href) anchors.push(href);
          }
        }
        return {
          kind: "http",
          statusCode: response.status,
          finalUrl: response.finalUrl,
          anchors,
        };
      },
    });
    return {
      target: url.toString(),
      coverage:
        "Bounded same-origin static HTML crawl; no JavaScript rendering or active security scan",
      visitedPages: discovery.visitedPages,
      ledger: discovery.ledger,
      budget: budget.snapshot(),
    };
  } finally {
    clearTimeout(timeout);
  }
}
