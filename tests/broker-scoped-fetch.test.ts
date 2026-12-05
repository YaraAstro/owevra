import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { brokerScopedFetch } from '../packages/core/dist/broker-fetch.js';
import { BudgetTracker, createScopePolicy } from '../packages/scope/dist/index.js';

function makeScope(maxRequests = 10) {
  const config = loadConfigFromString(JSON.stringify({
    version: 1,
    profile: 'quick',
    target: { baseUrl: 'https://staging.example.com/' },
    scope: {
      mode: 'staging',
      allowedOrigins: ['https://staging.example.com'],
      maxRequests,
      maxBytes: 1000,
    },
  }), { format: 'json' }).config;
  return {
    policy: createScopePolicy(config, { allowNonFixtureModes: true })!,
    budget: new BudgetTracker(config.scope),
  };
}

describe('broker-scoped auditor fetch', () => {
  it('follows a same-origin redirect and counts both broker requests', async () => {
    const { policy, budget } = makeScope();
    const visited: string[] = [];
    const result = await brokerScopedFetch({
      targetUrl: 'https://staging.example.com/sitemap.xml',
      policy,
      budget,
      brokerFetch: async (request) => {
        visited.push(request.url.toString());
        return request.url.pathname === '/sitemap.xml'
          ? { status: 302, headers: { location: '/sitemap-main.xml' }, body: Buffer.alloc(0) }
          : { status: 200, headers: {}, body: Buffer.from('<urlset/>') };
      },
    });
    expect(result.outcome).toBe('completed');
    if (result.outcome === 'completed') {
      expect(result.finalUrl).toBe('https://staging.example.com/sitemap-main.xml');
      expect(result.redirectsFollowed).toBe(1);
      expect(result.body.toString()).toBe('<urlset/>');
    }
    expect(visited).toHaveLength(2);
    expect(budget.snapshot().requests).toBe(2);
  });

  it('rejects an off-origin redirect before sending it to the broker', async () => {
    const { policy, budget } = makeScope();
    const visited: string[] = [];
    const result = await brokerScopedFetch({
      targetUrl: 'https://staging.example.com/sitemap.xml',
      policy,
      budget,
      brokerFetch: async (request) => {
        visited.push(request.url.toString());
        return { status: 302, headers: { location: 'https://other.example.com/' }, body: Buffer.alloc(0) };
      },
    });
    expect(result.outcome).toBe('not-tested');
    expect(visited).toEqual(['https://staging.example.com/sitemap.xml']);
  });

  it('rejects mutating methods and oversized broker responses', async () => {
    const { policy, budget } = makeScope();
    let calls = 0;
    const brokerFetch = async () => {
      calls += 1;
      return { status: 200, headers: {}, body: Buffer.from('too-large') };
    };
    const denied = await brokerScopedFetch({
      targetUrl: 'https://staging.example.com/',
      policy,
      budget,
      brokerFetch,
      method: 'POST',
    });
    expect(denied.outcome).toBe('not-tested');
    expect(calls).toBe(0);
    const oversized = await brokerScopedFetch({
      targetUrl: 'https://staging.example.com/',
      policy,
      budget,
      brokerFetch,
      maxResponseBytes: 5,
    });
    expect(oversized.outcome).toBe('scanner-error');
    expect(calls).toBe(1);
  });
});
