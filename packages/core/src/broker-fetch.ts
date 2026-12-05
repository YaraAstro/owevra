import type { BrokerFetch } from '@owerva/browser';
import {
  evaluateScopePolicy,
  type BudgetTracker,
  type RequestCategory,
  type ScopePolicy,
} from '@owerva/scope';
import type { AuditorFetchResult } from './auditor.js';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Bounded worker fetch whose DNS validation and socket pinning belong to the broker. */
export async function brokerScopedFetch(input: {
  targetUrl: string;
  policy: ScopePolicy;
  budget: BudgetTracker;
  brokerFetch: BrokerFetch;
  category?: RequestCategory;
  method?: string;
  headers?: Record<string, string>;
  maxResponseBytes?: number;
}): Promise<AuditorFetchResult> {
  const {
    policy,
    budget,
    brokerFetch,
    category = 'navigation',
    method = 'GET',
    headers = {},
    maxResponseBytes = budget.remainingBytes,
  } = input;
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    return { outcome: 'not-tested', reason: `Passive broker fetch rejects method '${method}'` };
  }
  if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1) {
    return { outcome: 'scanner-error', reason: 'Invalid response byte ceiling' };
  }

  let current = input.targetUrl;
  for (let hop = 0; hop <= 5; hop += 1) {
    const decision = evaluateScopePolicy(policy, current);
    if (!decision.allowed) {
      return { outcome: 'not-tested', reason: decision.reason };
    }
    const reservation = budget.reserveRequest(hop === 0 ? category : 'redirect');
    if (!reservation.allowed) {
      return { outcome: reservation.outcome, reason: reservation.reason };
    }
    const limit = Math.min(maxResponseBytes, budget.remainingBytes);
    let response;
    try {
      response = await brokerFetch({
        url: decision.url,
        method,
        headers,
        signal: budget.signal,
        maxResponseBytes: limit,
      });
    } catch (error) {
      return {
        outcome: budget.cancelled ? 'not-tested' : 'scanner-error',
        reason: `Broker fetch failed: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    if (response.body.byteLength > limit) {
      return { outcome: 'scanner-error', reason: 'Broker response exceeded byte ceiling' };
    }
    const bytes = budget.recordBytes(response.body.byteLength);
    if (!bytes.allowed) {
      return { outcome: bytes.outcome, reason: bytes.reason };
    }
    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.location;
      const rawLocation = Array.isArray(location) ? location[0] : location;
      if (!rawLocation) {
        return { outcome: 'not-tested', reason: `Redirect ${response.status} omitted Location` };
      }
      try {
        current = new URL(rawLocation, decision.url).toString();
      } catch {
        return { outcome: 'not-tested', reason: 'Malformed redirect Location' };
      }
      continue;
    }
    return {
      outcome: 'completed',
      status: response.status,
      headers: response.headers,
      body: response.body,
      finalUrl: decision.normalized,
      redirectsFollowed: hop,
      egressValidation: 'broker',
    };
  }
  return { outcome: 'not-tested', reason: 'Maximum broker redirects (5) exceeded' };
}
