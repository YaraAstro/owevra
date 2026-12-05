import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  BfsFrontier,
  classifyRoutePattern,
  discoverSite,
  normalizeCrawlUrl,
  parseSitemapXml,
  type CrawlPageOutcome,
} from '../packages/crawler/dist/index.js';
import { BudgetTracker, createScopePolicy } from '../packages/scope/dist/index.js';

function makePolicyAndBudget(
  origin: string,
  scopeOverrides: Record<string, unknown> = {},
) {
  const resolved = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'fixture',
      target: { baseUrl: `${origin}/` },
      scope: {
        mode: 'fixture',
        allowedOrigins: [origin],
        maxPages: 10,
        maxDepth: 3,
        maxRequests: 50,
        ...scopeOverrides,
      },
    }),
    { format: 'json' },
  );
  const policy = createScopePolicy(resolved.config)!;
  const budget = new BudgetTracker(resolved.config.scope);
  return { policy, budget, config: resolved.config };
}

describe('crawler frontier, ledger, and discovery', () => {
  it('processes supplied routes and a bounded sitemap after HTML discovery', async () => {
    const origin = 'http://127.0.0.1:4173';
    const { policy, budget } = makePolicyAndBudget(origin, { maxPages: 3 });
    const fetched: string[] = [];
    const result = await discoverSite({
      seedUrl: `${origin}/`,
      suppliedRoutes: ['/supplied', 'https://outside.example/blocked'],
      policy,
      budget,
      maxDepth: 1,
      includeSitemap: true,
      fetchSitemap: async (url) => {
        expect(url).toBe(`${origin}/sitemap.xml`);
        return `<urlset><url><loc>${origin}/sitemap-only</loc></url></urlset>`;
      },
      fetchPage: async (url) => {
        fetched.push(url);
        return { kind: 'http', statusCode: 200, finalUrl: url, anchors: [] };
      },
    });
    expect(fetched).toEqual([
      `${origin}/`,
      `${origin}/supplied`,
      `${origin}/sitemap-only`,
    ]);
    expect(result.ledger.entries.some(
      (entry) => entry.disposition === 'excluded' &&
        entry.url === 'https://outside.example/blocked',
    )).toBe(true);
    expect(result.ledger.counts.tested).toBe(3);
  });

  it('records sitemap routes as skipped when the page ceiling was reached', async () => {
    const origin = 'http://127.0.0.1:4173';
    const { policy, budget } = makePolicyAndBudget(origin, { maxPages: 1 });
    let sitemapFetched = false;
    const result = await discoverSite({
      seedUrl: `${origin}/`,
      policy,
      budget,
      maxDepth: 1,
      includeSitemap: true,
      fetchSitemap: async () => {
        sitemapFetched = true;
        return `<urlset><url><loc>${origin}/extra</loc></url></urlset>`;
      },
      fetchPage: async (url) => ({
        kind: 'http',
        statusCode: 200,
        finalUrl: url,
        anchors: [],
      }),
    });
    expect(sitemapFetched).toBe(true);
    expect(result.ledger.entries.some(
      (entry) => entry.normalizedUrl === `${origin}/extra` &&
        entry.disposition === 'budget-skipped',
    )).toBe(true);
    expect(budget.cancelled).toBe(false);
  });

  it('finalizes visited pages before the remaining time is too short for another page', async () => {
    const origin = 'http://127.0.0.1:4173';
    const { policy, config } = makePolicyAndBudget(origin, {
      maxDurationMs: 1000,
    });
    let now = 0;
    const budget = new BudgetTracker(config.scope, () => now);
    const fetched: string[] = [];
    const result = await discoverSite({
      seedUrl: `${origin}/`,
      policy,
      budget,
      maxDepth: 1,
      minRemainingMs: 400,
      fetchPage: async (url) => {
        fetched.push(url);
        now = 700;
        return {
          kind: 'http',
          statusCode: 200,
          finalUrl: url,
          anchors: ['/next'],
        };
      },
    });
    expect(fetched).toEqual([`${origin}/`]);
    expect(result.visitedPages).toHaveLength(1);
    expect(result.ledger.entries.some(
      (entry) => entry.normalizedUrl === `${origin}/next` &&
        entry.disposition === 'budget-skipped' &&
        entry.reason?.includes('reserved for another page'),
    )).toBe(true);
    expect(budget.cancelled).toBe(false);
  });

  it('normalizes URLs, groups parameterized routes deterministically, and deduplicates loops', () => {
    expect(normalizeCrawlUrl('http://127.0.0.1:4173/a/?b=2&a=1#frag')).toBe(
      'http://127.0.0.1:4173/a?a=1&b=2',
    );
    expect(classifyRoutePattern('http://127.0.0.1:4173/products/123?sort=asc')).toBe(
      '/products/:id?sort',
    );
    expect(classifyRoutePattern('http://127.0.0.1:4173/products/456?sort=desc')).toBe(
      '/products/:id?sort',
    );

    const { policy } = makePolicyAndBudget('http://127.0.0.1:4173');
    const frontier = new BfsFrontier({
      policy,
      maxDepth: 2,
      maxSamplesPerRouteGroup: 2,
    });

    expect(frontier.enqueue('http://127.0.0.1:4173/products/1', 0).accepted).toBe(true);
    expect(frontier.enqueue('http://127.0.0.1:4173/products/1#top', 1).accepted).toBe(false);
    expect(frontier.enqueue('http://127.0.0.1:4173/products/2', 1).accepted).toBe(true);
    // 3rd sample in same route group is capped
    const third = frontier.enqueue('http://127.0.0.1:4173/products/3', 1);
    expect(third.accepted).toBe(false);
    expect(third.disposition).toBe('budget-skipped');

    // Off-scope URL is excluded immediately
    const offScope = frontier.enqueue('https://evil.example/steal', 1);
    expect(offScope.accepted).toBe(false);
    expect(offScope.disposition).toBe('excluded');

    const snapshot = frontier.ledger.snapshot();
    expect(snapshot.counts.discovered).toBe(2);
    expect(snapshot.counts.excluded).toBe(1);
    expect(snapshot.counts['budget-skipped']).toBe(1);
    expect(snapshot.routeGroups[0]).toEqual({
      pattern: '/products/:id',
      totalDiscovered: 3,
      sampledUrls: [
        'http://127.0.0.1:4173/products/1',
        'http://127.0.0.1:4173/products/2',
      ],
      skippedDuplicateUrls: ['http://127.0.0.1:4173/products/3'],
    });
  });

  it('handles loops, duplicate links, auth-required, HTTP errors, network failures, and never fetches off-scope URLs', async () => {
    const origin = 'http://127.0.0.1:4173';
    const { policy, budget } = makePolicyAndBudget(origin);
    const fetchedUrls: string[] = [];

    const pages: Record<string, CrawlPageOutcome> = {
      [`${origin}/loop-a`]: {
        kind: 'http',
        statusCode: 200,
        finalUrl: `${origin}/loop-a`,
        anchors: [
          '/loop-b',
          '/loop-b#dup',
          '/admin',
          '/broken',
          '/net-fail',
          'https://offsite.example/do-not-fetch',
        ],
      },
      [`${origin}/loop-b`]: {
        kind: 'http',
        statusCode: 200,
        finalUrl: `${origin}/loop-b`,
        anchors: ['/loop-a'],
      },
      [`${origin}/admin`]: {
        kind: 'http',
        statusCode: 401,
        finalUrl: `${origin}/admin`,
        anchors: [],
      },
      [`${origin}/broken`]: {
        kind: 'http',
        statusCode: 404,
        finalUrl: `${origin}/broken`,
        anchors: [],
      },
      [`${origin}/net-fail`]: {
        kind: 'error',
        failureKind: 'network',
        reason: 'ECONNREFUSED',
      },
    };

    const result = await discoverSite({
      seedUrl: `${origin}/loop-a`,
      policy,
      budget,
      maxDepth: 3,
      fetchPage: async (url) => {
        fetchedUrls.push(url);
        return (
          pages[url] ?? {
            kind: 'error',
            failureKind: 'unknown',
            reason: 'Missing mock page',
          }
        );
      },
    });

    // Off-scope URL was never fetched
    expect(fetchedUrls).not.toContain('https://offsite.example/do-not-fetch');
    // Loops were visited only once
    expect(fetchedUrls.filter((u) => u.endsWith('/loop-a'))).toHaveLength(1);
    expect(fetchedUrls.filter((u) => u.endsWith('/loop-b'))).toHaveLength(1);

    expect(result.ledger.counts.discovered).toBe(5);
    expect(result.ledger.counts.tested).toBe(3); // loop-a (200), loop-b (200), broken (404)
    expect(result.ledger.counts['auth-required']).toBe(1); // admin (401)
    expect(result.ledger.counts.error).toBe(1); // net-fail
    expect(result.ledger.counts.excluded).toBe(1); // offsite.example

    const netFailEntry = result.ledger.entries.find(
      (e) => e.url === `${origin}/net-fail` && e.disposition === 'error',
    );
    expect(netFailEntry?.failureKind).toBe('network');
    expect(netFailEntry?.statusCode).toBeUndefined();

    const brokenEntry = result.ledger.entries.find(
      (e) => e.url === `${origin}/broken` && e.disposition === 'tested',
    );
    expect(brokenEntry?.statusCode).toBe(404);
  });

  it('stops BFS at hard page budget and marks remaining frontier as budget-skipped', async () => {
    const origin = 'http://127.0.0.1:4173';
    const { policy, budget } = makePolicyAndBudget(origin, {
      maxPages: 2,
      maxDepth: 2,
    });
    const fetchedUrls: string[] = [];

    const result = await discoverSite({
      seedUrl: `${origin}/start`,
      policy,
      budget,
      maxDepth: 2,
      fetchPage: async (url) => {
        fetchedUrls.push(url);
        return {
          kind: 'http',
          statusCode: 200,
          finalUrl: url,
          anchors: ['/p1', '/p2', '/p3'],
        };
      },
    });

    expect(fetchedUrls).toHaveLength(2);
    expect(result.ledger.counts.tested).toBe(2);
    expect(result.ledger.counts['budget-skipped']).toBeGreaterThanOrEqual(2);
  });

  it('parses sitemap XML securely after anchor crawl and rejects XXE/oversized XML', async () => {
    expect(() =>
      parseSitemapXml(
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><urlset><url><loc>http://127.0.0.1:4173/a</loc></url></urlset>',
      ),
    ).toThrow(/ENTITY/i);

    expect(() =>
      parseSitemapXml('<urlset><url><loc>http://127.0.0.1:4173/a</loc></url></urlset>', {
        maxBytes: 10,
      }),
    ).toThrow(/exceeds maximum size/i);

    const origin = 'http://127.0.0.1:4173';
    const { policy, budget } = makePolicyAndBudget(origin, {
      maxPages: 5,
      maxDepth: 2,
    });
    const order: string[] = [];

    const result = await discoverSite({
      seedUrl: `${origin}/home`,
      policy,
      budget,
      maxDepth: 2,
      includeSitemap: true,
      fetchPage: async (url) => {
        order.push(`page:${url}`);
        return {
          kind: 'http',
          statusCode: 200,
          finalUrl: url,
          anchors: [],
        };
      },
      fetchSitemap: async (sitemapUrl) => {
        order.push(`sitemap:${sitemapUrl}`);
        return `<?xml version="1.0" encoding="UTF-8"?>
          <urlset>
            <url><loc>${origin}/from-sitemap</loc></url>
            <url><loc>https://offsite.example/skip</loc></url>
          </urlset>`;
      },
    });

    expect(order[0]).toBe(`page:${origin}/home`);
    expect(order[1]).toBe(`sitemap:${origin}/sitemap.xml`);
    expect(order[2]).toBe(`page:${origin}/from-sitemap`);
    expect(result.ledger.counts.tested).toBe(2);
    expect(result.ledger.counts.excluded).toBe(1);
  });
});
