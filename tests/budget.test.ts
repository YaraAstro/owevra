import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  BudgetTracker,
  constrainedFetch,
  createScopePolicy,
  type DnsResolver,
  type PinnedTransport,
} from '../packages/scope/dist/index.js';

function makeBudgetConfig(overrides: Record<string, number> = {}) {
  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'quick',
      target: { baseUrl: 'http://127.0.0.1:4173/good' },
      scope: {
        mode: 'fixture',
        allowedOrigins: ['http://127.0.0.1:4173'],
        maxPages: 2,
        maxDepth: 1,
        maxRequests: 3,
        maxDurationMs: 5000,
        maxBytes: 100,
        ...overrides,
      },
    }),
    { format: 'json' },
  ).config;
}

describe('budget enforcement and cancellation', () => {
  it('enforces page and depth budgets without cancelling later evidence analysis', () => {
    const config = makeBudgetConfig({ maxPages: 2, maxDepth: 1 });
    const budget = new BudgetTracker(config.scope);

    expect(budget.reservePage(0).allowed).toBe(true);
    // Depth > maxDepth rejected without exhausting pages
    const tooDeep = budget.reservePage(2);
    expect(tooDeep.allowed).toBe(false);

    expect(budget.reservePage(1).allowed).toBe(true);
    // 3rd page exceeds maxPages: 2, but only page discovery stops.
    const overPages = budget.reservePage(0);
    expect(overPages.allowed).toBe(false);
    expect(budget.cancelled).toBe(false);
  });

  it('counts redirect, retry, and subresource requests against maxRequests', async () => {
    const config = makeBudgetConfig({ maxRequests: 2, maxBytes: 1024 });
    const policy = createScopePolicy(config);
    const budget = new BudgetTracker(config.scope);

    const dnsDouble: DnsResolver = async () => [{ address: '127.0.0.1', family: 4 }];
    const transportDouble: PinnedTransport = async (req) => {
      if (req.url.pathname === '/redirect') {
        return {
          status: 302,
          headers: { location: '/subresource' },
          body: Buffer.from('redirect'),
        };
      }
      return {
        status: 200,
        headers: {},
        body: Buffer.from('ok'),
      };
    };

    // 1st request (/redirect) + 2nd request (redirect hop to /subresource) = 2 requests
    const first = await constrainedFetch('http://127.0.0.1:4173/redirect', {
      policy,
      budget,
      resolver: dnsDouble,
      transport: transportDouble,
    });
    expect(first.outcome).toBe('completed');
    expect(budget.snapshot().requests).toBe(2);

    // 3rd request (subresource) exceeds maxRequests: 2 and cancels
    const subresource = await constrainedFetch('http://127.0.0.1:4173/style.css', {
      policy,
      budget,
      category: 'subresource',
      resolver: dnsDouble,
      transport: transportDouble,
    });
    expect(subresource.outcome).toBe('not-tested');
    expect(budget.cancelled).toBe(true);
  });

  it('cancels when byte budget or deadline is exceeded', async () => {
    const config = makeBudgetConfig({ maxBytes: 10, maxRequests: 10 });
    const policy = createScopePolicy(config);
    const budget = new BudgetTracker(config.scope);

    const dnsDouble: DnsResolver = async () => [{ address: '127.0.0.1', family: 4 }];
    const transportDouble: PinnedTransport = async () => ({
      status: 200,
      headers: {},
      body: Buffer.from('0123456789ABCDEF'),
    });

    const overBytes = await constrainedFetch('http://127.0.0.1:4173/good', {
      policy,
      budget,
      resolver: dnsDouble,
      transport: transportDouble,
    });
    expect(overBytes.outcome).toBe('not-tested');
    expect(budget.cancelled).toBe(true);

    // Deadline test with deterministic clock
    let now = 1000;
    const timedBudget = new BudgetTracker(
      makeBudgetConfig({ maxDurationMs: 500 }).scope,
      () => now,
    );
    expect(timedBudget.reserveRequest('navigation').allowed).toBe(true);
    now = 1600;
    const expired = timedBudget.reserveRequest('retry');
    expect(expired.allowed).toBe(false);
    expect(timedBudget.cancelled).toBe(true);
  });
});
