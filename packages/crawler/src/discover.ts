import {
  evaluateScopePolicy,
  type BudgetTracker,
  type ScopePolicy,
} from '@owerva/scope';
import {
  BfsFrontier,
  type CrawlFailureKind,
  type CrawlLedgerSnapshot,
} from './frontier.js';

export const DEFAULT_MAX_SITEMAP_BYTES = 512 * 1024;

const UNSAFE_XML_DECL_RE = /<!(?:DOCTYPE|ENTITY)\b/i;
const LOC_TAG_RE = /<loc\b[^>]*>([\s\S]*?)<\/loc>/gi;

function decodeBasicXmlEntities(text: string): string {
  return text
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

/**
 * Parses sitemap XML with strict size limits and external entity rejection.
 * Never evaluates DOCTYPE or ENTITY declarations.
 */
export function parseSitemapXml(
  xml: string,
  options: { maxBytes?: number } = {},
): string[] {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_SITEMAP_BYTES;
  const byteLength = new TextEncoder().encode(xml).byteLength;
  if (byteLength > maxBytes) {
    throw new Error(
      `Sitemap XML exceeds maximum size (${byteLength} > ${maxBytes} bytes)`,
    );
  }

  if (UNSAFE_XML_DECL_RE.test(xml)) {
    throw new Error(
      'Sitemap XML rejected: DOCTYPE and external ENTITY declarations are forbidden',
    );
  }

  const urls: string[] = [];
  LOC_TAG_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = LOC_TAG_RE.exec(xml)) !== null) {
    const raw = decodeBasicXmlEntities(match[1] ?? '').trim();
    if (raw.length > 0) {
      urls.push(raw);
    }
  }
  return urls;
}

export type CrawlPageOutcome =
  | {
      readonly kind: 'http';
      readonly statusCode: number;
      readonly finalUrl: string;
      readonly anchors: readonly string[];
      readonly loadEventObserved?: boolean;
    }
  | {
      readonly kind: 'error';
      readonly failureKind: CrawlFailureKind;
      readonly reason: string;
    }
  | {
      readonly kind: 'budget-skipped';
      readonly reason: string;
    }
  | {
      readonly kind: 'excluded';
      readonly reason: string;
    };

export interface VisitedPageRecord {
  readonly url: string;
  readonly finalUrl: string;
  readonly depth: number;
  readonly statusCode: number;
  readonly routePattern: string;
}

export interface DiscoverSiteOptions {
  readonly seedUrl: string;
  readonly suppliedRoutes?: readonly string[];
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly maxDepth: number;
  readonly maxSamplesPerRouteGroup?: number;
  readonly fetchPage: (
    url: string,
    signal?: AbortSignal,
  ) => Promise<CrawlPageOutcome>;
  readonly includeSitemap?: boolean;
  readonly fetchSitemap?: (
    sitemapUrl: string,
    signal?: AbortSignal,
  ) => Promise<string | null>;
  readonly maxSitemapBytes?: number;
  /** Stop before opening another page when less time remains than this reserve. */
  readonly minRemainingMs?: number;
  readonly signal?: AbortSignal;
}

export interface DiscoverSiteResult {
  readonly ledger: CrawlLedgerSnapshot;
  readonly visitedPages: readonly VisitedPageRecord[];
}

/**
 * Runs deterministic BFS discovery from seedUrl within scope and budget limits.
 * Optional sitemap parsing executes only after anchor crawl completes.
 */
export async function discoverSite(
  options: DiscoverSiteOptions,
): Promise<DiscoverSiteResult> {
  const {
    seedUrl,
    suppliedRoutes = [],
    policy,
    budget,
    maxDepth,
    maxSamplesPerRouteGroup,
    fetchPage,
    includeSitemap = false,
    fetchSitemap,
    maxSitemapBytes = DEFAULT_MAX_SITEMAP_BYTES,
    minRemainingMs = 0,
    signal,
  } = options;

  const frontier = new BfsFrontier({
    policy,
    maxDepth,
    ...(maxSamplesPerRouteGroup !== undefined
      ? { maxSamplesPerRouteGroup }
      : {}),
  });
  const visitedPages: VisitedPageRecord[] = [];

  frontier.enqueue(seedUrl, 0);
  for (const route of suppliedRoutes) {
    frontier.enqueue(route, 0, seedUrl);
  }

  const drainQueue = async () => {
    while (frontier.size > 0) {
      if (signal?.aborted || budget.cancelled) {
        frontier.drainAsBudgetSkipped('Crawl stopped due to cancellation or budget');
        break;
      }
      if (budget.remainingDurationMs < minRemainingMs) {
        frontier.drainAsBudgetSkipped(
          `Crawl stopped with ${budget.remainingDurationMs}ms remaining; ${minRemainingMs}ms is reserved for another page`,
        );
        break;
      }

      const item = frontier.dequeue()!;
      const pageCheck = budget.reservePage(item.depth);
      if (!pageCheck.allowed) {
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: item.url,
          depth: item.depth,
          disposition: 'budget-skipped',
          routePattern: item.routePattern,
          ...(item.discoveredFrom !== undefined
            ? { discoveredFrom: item.discoveredFrom }
            : {}),
          reason: pageCheck.reason,
        });
        frontier.drainAsBudgetSkipped(pageCheck.reason);
        break;
      }

      let outcome: CrawlPageOutcome;
      try {
        outcome = await fetchPage(item.url, signal);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: item.url,
          depth: item.depth,
          disposition: 'error',
          routePattern: item.routePattern,
          failureKind: 'unknown',
          reason: message,
        });
        continue;
      }

      if (outcome.kind === 'http') {
        const isAuth = outcome.statusCode === 401 || outcome.statusCode === 403;
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: outcome.finalUrl,
          depth: item.depth,
          disposition: isAuth ? 'auth-required' : 'tested',
          routePattern: item.routePattern,
          statusCode: outcome.statusCode,
          ...(outcome.loadEventObserved === false
            ? { reason: 'DOMContentLoaded observed; full load event timed out, so link discovery may be incomplete' }
            : {}),
          ...(isAuth
            ? { reason: `HTTP ${outcome.statusCode} authentication/authorization required` }
            : {}),
        });

        visitedPages.push({
          url: item.url,
          finalUrl: outcome.finalUrl,
          depth: item.depth,
          statusCode: outcome.statusCode,
          routePattern: item.routePattern,
        });

        if (outcome.statusCode >= 200 && outcome.statusCode < 400) {
          for (const anchor of outcome.anchors) {
            frontier.enqueue(anchor, item.depth + 1, outcome.finalUrl);
          }
        }
      } else if (outcome.kind === 'error') {
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: item.url,
          depth: item.depth,
          disposition: 'error',
          routePattern: item.routePattern,
          failureKind: outcome.failureKind,
          reason: outcome.reason,
        });
      } else if (outcome.kind === 'budget-skipped') {
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: item.url,
          depth: item.depth,
          disposition: 'budget-skipped',
          routePattern: item.routePattern,
          reason: outcome.reason,
        });
        frontier.drainAsBudgetSkipped(outcome.reason);
        break;
      } else {
        frontier.ledger.record({
          url: item.url,
          normalizedUrl: item.url,
          depth: item.depth,
          disposition: 'excluded',
          routePattern: item.routePattern,
          reason: outcome.reason,
        });
      }
    }
  };

  await drainQueue();

  // Sitemap parsing runs only after anchor crawl completes
  if (
    includeSitemap &&
    fetchSitemap &&
    !signal?.aborted &&
    !budget.cancelled
  ) {
    const seedCheck = evaluateScopePolicy(policy, seedUrl);
    if (seedCheck.allowed) {
      const sitemapUrl = `${seedCheck.url.origin}/sitemap.xml`;
      const sitemapCheck = evaluateScopePolicy(policy, sitemapUrl);
      if (sitemapCheck.allowed) {
        try {
          const xml = await fetchSitemap(sitemapCheck.normalized, signal);
          if (xml !== null) {
            const sitemapUrls = parseSitemapXml(xml, {
              maxBytes: maxSitemapBytes,
            });
            for (const url of sitemapUrls) {
              frontier.enqueue(url, 1, sitemapCheck.normalized);
            }
            await drainQueue();
          }
        } catch (err) {
          frontier.ledger.record({
            url: sitemapCheck.normalized,
            normalizedUrl: sitemapCheck.normalized,
            depth: 1,
            disposition: 'error',
            failureKind: 'unknown',
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
  }

  return {
    ledger: frontier.ledger.snapshot(),
    visitedPages,
  };
}
