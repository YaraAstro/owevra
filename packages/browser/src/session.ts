import type { Buffer } from "node:buffer";
import { randomBytes } from "node:crypto";
import { readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { BrowserName, Viewport } from "@owerva/schema";
import {
  defaultDnsResolver,
  constrainedFetch,
  evaluateScopePolicy,
  validateResolvedAddress,
  type BudgetTracker,
  type DnsResolver,
  type PinnedTransport,
  type TransportResponse,
  type ScopePolicy as ScopedPolicy,
  type ScopePolicy,
} from "@owerva/scope";
import {
  chromium,
  firefox,
  webkit,
  type Browser,
  type BrowserContext,
  type Page,
  type Route,
} from "playwright";
import {
  DEFAULT_CLOCK_SETTINGS,
  DEFAULT_MATRIX_LOCALE,
  DEFAULT_MATRIX_SCALE,
  DEFAULT_MATRIX_TIMEZONE,
  DEFAULT_NETWORK_CONDITIONS,
  LIVE_CLOCK_SETTINGS,
  HEADLESS_EMULATION_NOTE,
  getBrowserEngineName,
  getEngineCoverageNote,
  getRuntimeOsInfo,
  type BrowserEngineRuntimeInfo,
  type ClockSettings,
  type NetworkConditions,
} from "./matrix.js";

export interface ApprovedPageTarget {
  readonly url: string;
  readonly browser?: BrowserName;
  readonly viewport?: Viewport;
  readonly deviceScaleFactor?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly networkConditions?: NetworkConditions;
  readonly clockSettings?: ClockSettings;
  readonly fixtureData?: Readonly<Record<string, unknown>>;
  readonly timeoutMs?: number;
  readonly captureScreenshot?: boolean;
  readonly fullPageScreenshot?: boolean;
  readonly onPageReady?: (page: Page) => Promise<void>;
}

export type { Page as PlaywrightPage };

// A frozen clock is useful for repeatable fixture and visual runs, but a live
// server renders with its own current time. Freezing only the client can make
// server and client markup disagree during hydration.
function clockSettingsForScope(
  policy: ScopePolicy | null | undefined,
  requested?: ClockSettings,
): ClockSettings {
  return (
    requested ??
    (policy?.mode === "fixture" ? DEFAULT_CLOCK_SETTINGS : LIVE_CLOCK_SETTINGS)
  );
}

export function getBrowserExecutablePath(
  browser: BrowserName = "chromium",
): string {
  switch (browser) {
    case "chromium":
      return chromium.executablePath();
    case "firefox":
      return firefox.executablePath();
    case "webkit":
      return webkit.executablePath();
  }
}

export function getChromiumExecutablePath(): string {
  return chromium.executablePath();
}

/** Attach a route-capable Playwright client to a controlled Lighthouse Chrome. */
export function connectChromiumOverCDP(endpoint: string): Promise<Browser> {
  return chromium.connectOverCDP(endpoint);
}

export interface BrowserLauncher {
  launch(options: {
    browser?: BrowserName;
    headless: boolean;
    chromiumSandbox: boolean;
    args: string[];
  }): Promise<Browser>;
}

export interface BrowserSessionScope {
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
  readonly brokerFetch?: BrokerFetch;
  /** Only for a separately approved authenticated-read browser job. */
  readonly allowAuthLogin?: boolean;
  readonly chromiumSandbox?: boolean;
  readonly browserLauncher?: BrowserLauncher;
}

export type BrokerFetch = (request: {
  readonly url: URL;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: Buffer;
  readonly signal: AbortSignal;
  readonly maxResponseBytes: number;
}) => Promise<TransportResponse>;

export interface SanitizedConsoleEntry {
  readonly type: string;
  readonly text: string;
  /** Browser message caused by this scan's own blocked request, not page code. */
  readonly source?: "scan-policy";
}

export interface SanitizedRequestEntry {
  readonly url: string;
  readonly method: string;
  readonly resourceType: string;
  readonly isNavigation: boolean;
  readonly blockedReason?: string;
}

export interface SanitizedResponseEntry {
  readonly url: string;
  readonly status: number;
  readonly ok: boolean;
  readonly bytes: number;
}

export interface MeasuredViewport {
  readonly width: number;
  readonly height: number;
  readonly clientWidth: number;
  readonly scrollWidth: number;
  readonly scrollHeight: number;
}

export interface OverflowCandidate {
  readonly selector: string;
  readonly tagName: string;
  readonly left: number;
  readonly right: number;
  readonly width: number;
  readonly height: number;
  readonly classification: "confirmed" | "ambiguous-intentional";
  readonly reason: string;
}

export interface PageSnapshot {
  readonly requestedUrl: string;
  readonly finalUrl: string;
  readonly status: number | null;
  readonly title: string;
  readonly viewport: MeasuredViewport;
  readonly overflowCandidates: readonly OverflowCandidate[];
  readonly documentHeaders: Readonly<Record<string, string>>;
  readonly anchors: readonly string[];
  readonly discoverabilitySignals?: {
    readonly htmlLang: string;
    readonly canonicalHrefs: readonly string[];
    readonly metaRobots: readonly string[];
    readonly metaDescription: string;
    readonly ogTitle: string;
    readonly ogDescription: string;
    readonly headings: readonly { readonly level: number; readonly text: string }[];
    readonly jsonLdScripts: readonly string[];
    readonly truncated: boolean;
  };
  readonly pageErrors: readonly string[];
  readonly consoleMessages: readonly SanitizedConsoleEntry[];
  readonly requests: readonly SanitizedRequestEntry[];
  readonly responses: readonly SanitizedResponseEntry[];
  /** False when DOMContentLoaded succeeded but the full load event did not arrive in time. */
  readonly loadEventObserved?: boolean;
  readonly environmentMetadata?: BrowserEngineRuntimeInfo;
  readonly screenshot?: Buffer;
}

export type OpenApprovedPageResult =
  | {
      readonly outcome: "completed";
      readonly snapshot: PageSnapshot;
    }
  | {
      readonly outcome: "not-tested" | "scanner-error";
      readonly reason: string;
      readonly status?: number | null;
      readonly pageErrors?: readonly string[];
      readonly consoleErrors?: readonly SanitizedConsoleEntry[];
      readonly responseCount?: number;
      readonly blockedRequestReasons?: readonly string[];
    };

const DEFAULT_VIEWPORT: Viewport = { width: 375, height: 812 };
const DEFAULT_LOCALE = DEFAULT_MATRIX_LOCALE;
const DEFAULT_TIMEZONE_ID = DEFAULT_MATRIX_TIMEZONE;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_LOG_TEXT_LENGTH = 512;
const BROKER_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export async function resolveBrokerNavigation(
  startUrl: string,
  policy: ScopePolicy,
  budget: BudgetTracker,
  brokerFetch: BrokerFetch,
): Promise<
  | { outcome: "completed"; url: string }
  | { outcome: "not-tested" | "scanner-error"; reason: string }
> {
  let current = startUrl;
  for (let hop = 0; hop <= 5; hop += 1) {
    const decision = evaluateScopePolicy(policy, current);
    if (!decision.allowed)
      return { outcome: "not-tested", reason: decision.reason };
    const reservation = budget.reserveRequest(
      hop === 0 ? "navigation" : "redirect",
    );
    if (!reservation.allowed)
      return { outcome: reservation.outcome, reason: reservation.reason };
    let response: TransportResponse;
    try {
      response = await brokerFetch({
        url: decision.url,
        method: "GET",
        headers: {},
        signal: budget.signal,
        maxResponseBytes: budget.remainingBytes,
      });
    } catch (error) {
      return {
        outcome: "not-tested",
        reason: error instanceof Error ? error.message : String(error),
      };
    }
    const bytes = budget.recordBytes(response.body.length);
    if (!bytes.allowed) return { outcome: bytes.outcome, reason: bytes.reason };
    if (!BROKER_REDIRECT_STATUSES.has(response.status))
      return { outcome: "completed", url: decision.normalized };
    const rawLocation = response.headers.location;
    const location = Array.isArray(rawLocation) ? rawLocation[0] : rawLocation;
    if (!location)
      return {
        outcome: "not-tested",
        reason: `Redirect ${response.status} omitted Location`,
      };
    try {
      current = new URL(location, decision.url).toString();
    } catch {
      return {
        outcome: "not-tested",
        reason: `Malformed redirect Location '${location}'`,
      };
    }
  }
  return {
    outcome: "not-tested",
    reason: "Maximum broker navigation redirects (5) exceeded",
  };
}

/** Fulfil non-fixture browser HTTP requests through the DNS-pinned transport. */
export async function fulfillPinnedBrowserRoute(
  route: Route,
  policy: ScopedPolicy,
  budget: BudgetTracker,
  resolver: DnsResolver,
  onBlock: (reason: string) => void,
  transport?: PinnedTransport,
  brokerFetch?: BrokerFetch,
  allowAuthLogin = false,
): Promise<void> {
  const request = route.request();
  const method = request.method();
  const url = new URL(request.url());
  const isAuthLogin = method === "POST" && allowAuthLogin && Boolean(brokerFetch) &&
    url.protocol === "https:" && url.hostname.endsWith(".supabase.co") &&
    url.pathname === "/auth/v1/token" && url.searchParams.size === 1 &&
    url.searchParams.get("grant_type") === "password";
  const requestBody = isAuthLogin ? request.postDataBuffer() : null;
  if ((method !== "GET" && method !== "HEAD" && method !== "OPTIONS" && !isAuthLogin) ||
      (isAuthLogin && (!requestBody || requestBody.length > 4_096))) {
    onBlock(
      `Browser request method '${method}' is unavailable for this live scan`,
    );
    await route.abort("blockedbyclient").catch(() => {});
    return;
  }
  const headers = { ...request.headers() };
  for (const key of Object.keys(headers)) {
    if (
      /^(host|connection|proxy-|transfer-encoding|content-length)$/i.test(key)
    ) {
      delete headers[key];
    }
  }
  let response: TransportResponse;
  if (brokerFetch) {
    const decision = evaluateScopePolicy(policy, request.url());
    if (!decision.allowed) {
      onBlock(decision.reason);
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    const reservation = budget.reserveRequest(
      request.isNavigationRequest() ? "navigation" : "subresource",
    );
    if (!reservation.allowed) {
      onBlock(reservation.reason);
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    try {
      response = await brokerFetch({
        url: decision.url,
        method,
        headers,
        ...(requestBody ? { body: requestBody } : {}),
        signal: budget.signal,
        maxResponseBytes: budget.remainingBytes,
      });
    } catch (error) {
      onBlock(error instanceof Error ? error.message : String(error));
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    const bytes = budget.recordBytes(response.body.byteLength);
    if (!bytes.allowed) {
      onBlock(bytes.reason);
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
  } else {
    const result = await constrainedFetch(request.url(), {
      policy,
      budget,
      resolver,
      ...(transport ? { transport } : {}),
      method,
      category: request.isNavigationRequest() ? "navigation" : "subresource",
      followRedirects: false,
      headers,
    });
    if (result.outcome !== "completed") {
      onBlock(result.reason);
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    response = result;
  }
  const responseHeaders: Record<string, string> = {};
  for (const [key, value] of Object.entries(response.headers)) {
    if (
      value !== undefined &&
      !/^(connection|transfer-encoding|content-length)$/i.test(key)
    ) {
      responseHeaders[key] = Array.isArray(value) ? value.join(", ") : value;
    }
  }
  await route.fulfill({
    status: response.status,
    headers: responseHeaders,
    body: response.body,
  });
}

const ANSI_AND_CONTROL_RE =
  // eslint-disable-next-line no-control-regex
  /[\u001b\u009b][[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><~]|[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

export function sanitizeTelemetryText(input: string): string {
  const cleaned = input.replace(ANSI_AND_CONTROL_RE, "").trim();
  if (cleaned.length <= MAX_LOG_TEXT_LENGTH) {
    return cleaned;
  }
  return `${cleaned.slice(0, MAX_LOG_TEXT_LENGTH)}...`;
}

function maskCookieAttributes(rawSetCookie: string): string {
  return rawSetCookie
    .split(/,(?=[^;,=\s]+=)/)
    .map((cookie) => {
      const parts = cookie.split(";").map((p) => p.trim());
      const [nameVal, ...attrs] = parts;
      const eqIdx = nameVal ? nameVal.indexOf("=") : -1;
      const name = eqIdx > 0 ? nameVal!.slice(0, eqIdx).trim() : "cookie";
      return [`${name}=[MASKED]`, ...attrs].join("; ");
    })
    .join(", ");
}

function sanitizeDocumentHeaders(
  rawHeaders: Record<string, string>,
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    const lower = key.toLowerCase();
    if (
      lower === "authorization" ||
      lower === "proxy-authorization" ||
      lower === "cookie"
    ) {
      continue;
    }
    if (lower === "set-cookie") {
      sanitized[lower] = maskCookieAttributes(value);
      continue;
    }
    sanitized[lower] = sanitizeTelemetryText(value);
  }
  return sanitized;
}
function sanitizeUrlForTelemetry(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.username = "";
    parsed.password = "";
    return sanitizeTelemetryText(parsed.toString());
  } catch {
    return sanitizeTelemetryText(rawUrl);
  }
}

export const defaultBrowserLauncher: BrowserLauncher = {
  launch: (options) => {
    const browserName = options.browser ?? "chromium";
    if (browserName === "firefox") {
      return firefox.launch({ headless: options.headless });
    }
    if (browserName === "webkit") {
      return webkit.launch({ headless: options.headless });
    }
    return chromium.launch({
      headless: options.headless,
      chromiumSandbox: options.chromiumSandbox,
      args: options.args,
    });
  },
};

/**
 * Opens an approved URL inside a fresh, constrained Playwright browser context
 * for Chromium, Firefox, or WebKit.
 * Enforces scope policy, DNS/IP validation, request/byte/duration budgets,
 * and guaranteed context/browser disposal.
 */
export async function openApprovedPage(
  target: string | ApprovedPageTarget,
  scope: BrowserSessionScope,
  signal?: AbortSignal,
): Promise<OpenApprovedPageResult> {
  const normalizedTarget: ApprovedPageTarget =
    typeof target === "string" ? { url: target } : target;

  const browserName: BrowserName = normalizedTarget.browser ?? "chromium";
  const viewport = normalizedTarget.viewport ?? DEFAULT_VIEWPORT;
  const deviceScaleFactor =
    normalizedTarget.deviceScaleFactor ?? DEFAULT_MATRIX_SCALE;
  const locale = normalizedTarget.locale ?? DEFAULT_LOCALE;
  const timezoneId = normalizedTarget.timezoneId ?? DEFAULT_TIMEZONE_ID;
  const networkConditions =
    normalizedTarget.networkConditions ?? DEFAULT_NETWORK_CONDITIONS;
  const clockSettings = clockSettingsForScope(
    scope.policy,
    normalizedTarget.clockSettings,
  );
  const captureScreenshot = normalizedTarget.captureScreenshot ?? false;
  const fullPageScreenshot = normalizedTarget.fullPageScreenshot ?? false;
  const resolver = scope.resolver ?? defaultDnsResolver;
  const launcher = scope.browserLauncher ?? defaultBrowserLauncher;
  const chromiumSandbox = scope.chromiumSandbox ?? true;

  if (!scope.policy) {
    return {
      outcome: "not-tested",
      reason: "Scope policy unavailable (fail closed)",
    };
  }

  if (!chromiumSandbox) {
    return {
      outcome: "not-tested",
      reason: "Chromium sandbox cannot be disabled for target auditing",
    };
  }

  if (signal?.aborted || scope.budget.cancelled) {
    return {
      outcome: "not-tested",
      reason: "Aborted or budget exhausted before browser launch",
    };
  }

  const initialDecision = evaluateScopePolicy(
    scope.policy,
    normalizedTarget.url,
  );
  if (!initialDecision.allowed) {
    return {
      outcome: "not-tested",
      reason: initialDecision.reason,
    };
  }

  if (!scope.brokerFetch) {
    try {
      const resolved = await resolver(initialDecision.url.hostname);
      if (resolved.length === 0) {
        return {
          outcome: "scanner-error",
          reason: `DNS resolution returned no addresses for '${initialDecision.url.hostname}'`,
        };
      }
      for (const entry of resolved) {
        const addrCheck = validateResolvedAddress(entry.address, scope.policy);
        if (!addrCheck.allowed) {
          return {
            outcome: "not-tested",
            reason: addrCheck.reason,
          };
        }
      }
    } catch (err) {
      return {
        outcome: "scanner-error",
        reason: `DNS resolution failed for '${initialDecision.url.hostname}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  let navigationUrl = initialDecision.normalized;
  if (scope.brokerFetch) {
    const resolved = await resolveBrokerNavigation(
      navigationUrl,
      scope.policy,
      scope.budget,
      scope.brokerFetch,
    );
    if (resolved.outcome !== "completed") return resolved;
    navigationUrl = resolved.url;
  }

  const remainingForPage = scope.budget.remainingDurationMs;
  if (remainingForPage <= 5_000) {
    return {
      outcome: "not-tested",
      reason: `Only ${remainingForPage}ms remains in the scan duration budget`,
    };
  }
  const timeoutMs = Math.min(
    Math.max(1, normalizedTarget.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    DEFAULT_TIMEOUT_MS,
    remainingForPage - 5_000,
  );

  const pageErrors: string[] = [];
  const consoleMessages: SanitizedConsoleEntry[] = [];
  const requests: SanitizedRequestEntry[] = [];
  const responses: SanitizedResponseEntry[] = [];
  const failureTelemetry = () => ({
    status:
      [...responses].reverse().find(
        (response) => response.url === sanitizeUrlForTelemetry(navigationUrl),
      )?.status ?? null,
    pageErrors: pageErrors.slice(0, 50),
    consoleErrors: consoleMessages
      .filter((message) => message.type === "error")
      .slice(0, 50),
    responseCount: responses.length,
    blockedRequestReasons: requests
      .flatMap((request) =>
        request.blockedReason ? [request.blockedReason] : [],
      )
      .slice(0, 20),
  });

  let browser: Browser | undefined;
  let context: BrowserContext | undefined;
  let page: Page | undefined;
  let pageCrashed = false;
  let budgetBlockedReason: string | undefined;
  let scopeBlockedReason: string | undefined;
  let scanBlockedRequestCount = 0;

  const onAbort = () => {
    void context?.close().catch(() => {});
    void browser?.close().catch(() => {});
  };

  if (signal) {
    signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    browser = await launcher.launch({
      browser: browserName,
      headless: true,
      chromiumSandbox: true,
      args: [
        "--disable-background-networking",
        "--disable-features=WebRtcHideLocalIpsWithMdns",
      ],
    });

    browser.on("disconnected", () => {
      if (!signal?.aborted && !scope.budget.cancelled) {
        pageCrashed = true;
      }
    });

    context = await browser.newContext({
      viewport,
      deviceScaleFactor,
      locale,
      timezoneId,
      offline: networkConditions.offline,
      javaScriptEnabled: true,
      serviceWorkers: "block",
    });

    if (scope.policy.mode !== "fixture") {
      await context.routeWebSocket("**/*", async (socket) => {
        await socket.close({
          code: 1008,
          reason: "WebSockets disabled in passive live scans",
        });
      });
    }

    if (
      clockSettings.deterministic &&
      clockSettings.fixedTime !== undefined &&
      typeof context.clock?.install === "function"
    ) {
      await context.clock.install({ time: new Date(clockSettings.fixedTime) });
    }

    await context.route("**/*", async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      const isNav = req.isNavigationRequest();

      if (signal?.aborted || scope.budget.cancelled) {
        scanBlockedRequestCount += 1;
        requests.push({
          url: sanitizeUrlForTelemetry(reqUrl),
          method: req.method(),
          resourceType: req.resourceType(),
          isNavigation: isNav,
          blockedReason: "Aborted or budget cancelled",
        });
        await route.abort("aborted").catch(() => {});
        return;
      }

      const policyDecision = evaluateScopePolicy(scope.policy, reqUrl);
      if (!policyDecision.allowed) {
        scanBlockedRequestCount += 1;
        scopeBlockedReason ??= policyDecision.reason;
        requests.push({
          url: sanitizeUrlForTelemetry(reqUrl),
          method: req.method(),
          resourceType: req.resourceType(),
          isNavigation: isNav,
          blockedReason: policyDecision.reason,
        });
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }

      if (scope.policy!.mode !== "fixture") {
        await fulfillPinnedBrowserRoute(
          route,
          scope.policy!,
          scope.budget,
          resolver,
          (reason) => {
            scopeBlockedReason ??= reason;
            scanBlockedRequestCount += 1;
            requests.push({
              url: sanitizeUrlForTelemetry(reqUrl),
              method: req.method(),
              resourceType: req.resourceType(),
              isNavigation: isNav,
              blockedReason: sanitizeTelemetryText(reason),
            });
          },
          scope.transport,
          scope.brokerFetch,
        );
        return;
      }

      try {
        const resolved = await resolver(policyDecision.url.hostname);
        if (resolved.length === 0) {
          scopeBlockedReason ??= `No DNS records for '${policyDecision.url.hostname}'`;
          await route.abort("blockedbyclient").catch(() => {});
          return;
        }
        for (const entry of resolved) {
          const addrCheck = validateResolvedAddress(
            entry.address,
            scope.policy!,
          );
          if (!addrCheck.allowed) {
            scopeBlockedReason ??= addrCheck.reason;
            requests.push({
              url: sanitizeUrlForTelemetry(reqUrl),
              method: req.method(),
              resourceType: req.resourceType(),
              isNavigation: isNav,
              blockedReason: addrCheck.reason,
            });
            await route.abort("blockedbyclient").catch(() => {});
            return;
          }
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        scopeBlockedReason ??= reason;
        await route.abort("failed").catch(() => {});
        return;
      }

      const budgetCheck = scope.budget.reserveRequest(
        isNav ? "navigation" : "subresource",
      );
      if (!budgetCheck.allowed) {
        budgetBlockedReason ??= budgetCheck.reason;
        requests.push({
          url: sanitizeUrlForTelemetry(reqUrl),
          method: req.method(),
          resourceType: req.resourceType(),
          isNavigation: isNav,
          blockedReason: budgetCheck.reason,
        });
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }

      requests.push({
        url: sanitizeUrlForTelemetry(reqUrl),
        method: req.method(),
        resourceType: req.resourceType(),
        isNavigation: isNav,
      });

      try {
        const fetched = await route.fetch({ maxRedirects: 0 });
        const status = fetched.status();
        if (status >= 300 && status < 400) {
          const headers = fetched.headers();
          const location = headers["location"];
          if (location) {
            let redirectTarget: string;
            try {
              redirectTarget = new URL(location, reqUrl).toString();
            } catch {
              scopeBlockedReason ??= `Malformed redirect Location '${location}'`;
              await fetched.dispose().catch(() => {});
              await route.abort("blockedbyclient").catch(() => {});
              return;
            }
            const redirectDecision = evaluateScopePolicy(
              scope.policy,
              redirectTarget,
            );
            if (!redirectDecision.allowed) {
              scopeBlockedReason ??= redirectDecision.reason;
              requests.push({
                url: sanitizeUrlForTelemetry(redirectTarget),
                method: "GET",
                resourceType: req.resourceType(),
                isNavigation: isNav,
                blockedReason: redirectDecision.reason,
              });
              await fetched.dispose().catch(() => {});
              await route.abort("blockedbyclient").catch(() => {});
              return;
            }
          }
        }
        await route.fulfill({ response: fetched }).catch(() => {});
      } catch {
        await route.abort("failed").catch(() => {});
      }
    });

    page = await context.newPage();

    page.on("crash", () => {
      pageCrashed = true;
    });

    page.on("pageerror", (err) => {
      pageErrors.push(sanitizeTelemetryText(err.message));
    });

    page.on("console", (msg) => {
      const text = sanitizeTelemetryText(msg.text());
      const scanPolicyError = scope.policy?.mode !== "fixture" &&
        msg.type() === "error" && scanBlockedRequestCount > 0 &&
        /^Failed to load resource: net::ERR_BLOCKED_BY_CLIENT(?:\.Inspector)?$/.test(text);
      consoleMessages.push({
        type: msg.type(),
        text,
        ...(scanPolicyError ? { source: "scan-policy" as const } : {}),
      });
    });

    page.on("response", (res) => {
      const headers = res.headers();
      const rawLength = headers["content-length"];
      const parsedBytes = rawLength ? Number.parseInt(rawLength, 10) : 0;
      const bytes =
        Number.isFinite(parsedBytes) && parsedBytes > 0 ? parsedBytes : 0;
      if (bytes > 0 && scope.policy?.mode === "fixture") {
        scope.budget.recordBytes(bytes);
      }
      responses.push({
        url: sanitizeUrlForTelemetry(res.url()),
        status: res.status(),
        ok: res.ok(),
        bytes,
      });
    });

    const navResponse = await page.goto(navigationUrl, {
      waitUntil: "domcontentloaded",
      timeout: timeoutMs,
    });

    let loadEventObserved = true;
    if (scope.policy.mode !== "fixture") {
      try {
        await page.waitForLoadState("load", {
          timeout: Math.min(timeoutMs, 10_000),
        });
      } catch (error) {
        if (!/timeout/i.test(error instanceof Error ? error.message : String(error))) {
          return {
            outcome: "not-tested",
            reason: `Page did not settle for console coverage: ${error instanceof Error ? error.message : String(error)}`,
            ...failureTelemetry(),
          };
        }
        loadEventObserved = false;
      }
      // Observe hydration errors after DOMContentLoaded even if a resource
      // prevents the page's full load event from firing.
      await page.waitForTimeout(1500);
    }

    if (pageCrashed) {
      return {
        outcome: "scanner-error",
        reason: "Browser page crashed during navigation",
        pageErrors,
      };
    }

    if (budgetBlockedReason !== undefined) {
      return {
        outcome: "not-tested",
        reason: budgetBlockedReason,
        status: navResponse?.status() ?? null,
        pageErrors,
      };
    }

    const finalUrl = page.url();
    const finalPolicyCheck = evaluateScopePolicy(scope.policy, finalUrl);
    if (!finalPolicyCheck.allowed) {
      return {
        outcome: "not-tested",
        reason: `Navigation landed outside approved scope: ${finalPolicyCheck.reason}`,
        status: navResponse?.status() ?? null,
        pageErrors,
      };
    }

    if (navResponse !== null) {
      try {
        const bodyBuf = await navResponse.body();
        if (
          scope.policy.mode === "fixture" &&
          bodyBuf.byteLength > 0 &&
          responses.every((r) => r.bytes === 0)
        ) {
          const byteCheck = scope.budget.recordBytes(bodyBuf.byteLength);
          if (!byteCheck.allowed) {
            return {
              outcome: byteCheck.outcome,
              reason: byteCheck.reason,
              status: navResponse.status(),
              pageErrors,
            };
          }
        }
      } catch {
        // Response body may not be available for redirects or aborted subframes
      }
    }

    const title = await page.title();
    const documentHeaders = navResponse
      ? sanitizeDocumentHeaders(
          await navResponse.allHeaders().catch(() => ({})),
        )
      : {};

    const layout = await page.evaluate(
      (): {
        viewport: MeasuredViewport;
        overflowCandidates: OverflowCandidate[];
      } => {
        const docEl = document.documentElement;
        const clientWidth = docEl?.clientWidth ?? window.innerWidth;
        const scrollWidth = docEl?.scrollWidth ?? window.innerWidth;
        const scrollHeight = docEl?.scrollHeight ?? window.innerHeight;
        const measured: MeasuredViewport = {
          width: window.innerWidth,
          height: window.innerHeight,
          clientWidth,
          scrollWidth,
          scrollHeight,
        };

        const candidates: OverflowCandidate[] = [];
        if (scrollWidth <= clientWidth + 2) {
          return { viewport: measured, overflowCandidates: candidates };
        }

        const buildSelector = (el: Element): string => {
          if (el.id) return `#${el.id}`;
          const tag = el.tagName.toLowerCase();
          const classes = Array.from(el.classList).slice(0, 2);
          if (classes.length > 0) {
            return `${tag}.${classes.join(".")}`;
          }
          const parent = el.parentElement;
          if (!parent) return tag;
          const siblings = Array.from(parent.children).filter(
            (c) => c.tagName === el.tagName,
          );
          if (siblings.length <= 1) return `${buildSelector(parent)} > ${tag}`;
          const index = siblings.indexOf(el) + 1;
          return `${buildSelector(parent)} > ${tag}:nth-of-type(${index})`;
        };

        const isIntentionalContainer = (el: Element): string | null => {
          let curr: Element | null = el;
          while (curr && curr !== document.documentElement) {
            const style = window.getComputedStyle(curr);
            const overflowX = style.overflowX;
            if (
              (overflowX === "auto" || overflowX === "scroll") &&
              curr.scrollWidth > curr.clientWidth
            ) {
              return "Inside intentional horizontal scroll container";
            }
            const roleDesc = curr.getAttribute("aria-roledescription") ?? "";
            const cls =
              typeof curr.className === "string" ? curr.className : "";
            if (
              roleDesc.toLowerCase() === "carousel" ||
              /\b(carousel|slider|swiper)\b/i.test(cls)
            ) {
              return "Inside carousel/slider container";
            }
            if (
              curr.getAttribute("aria-hidden") === "true" ||
              curr.hasAttribute("inert") ||
              (style.position === "fixed" &&
                /\b(drawer|sidebar|offcanvas)\b/i.test(cls))
            ) {
              return "Inside offscreen drawer or hidden/inert region";
            }
            curr = curr.parentElement;
          }
          return null;
        };

        const all = Array.from(document.querySelectorAll("body *"));
        for (const el of all) {
          const style = window.getComputedStyle(el);
          if (style.display === "none" || style.visibility === "hidden") {
            continue;
          }
          const rect = el.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0) {
            continue;
          }
          if (rect.right > clientWidth + 2 || rect.left < -2) {
            const exclusionReason = isIntentionalContainer(el);
            candidates.push({
              selector: buildSelector(el),
              tagName: el.tagName.toLowerCase(),
              left: Math.round(rect.left * 100) / 100,
              right: Math.round(rect.right * 100) / 100,
              width: Math.round(rect.width * 100) / 100,
              height: Math.round(rect.height * 100) / 100,
              classification: exclusionReason
                ? "ambiguous-intentional"
                : "confirmed",
              reason:
                exclusionReason ??
                `Element extends beyond clientWidth (${Math.round(rect.right)}px > ${clientWidth}px)`,
            });
            if (candidates.length >= 25) break;
          }
        }

        return { viewport: measured, overflowCandidates: candidates };
      },
    );

    const anchors = await page.evaluate((): string[] => {
      const elements = Array.from(document.querySelectorAll("a[href]"));
      return elements
        .map((el) => el.getAttribute("href"))
        .filter(
          (href): href is string =>
            typeof href === "string" && href.trim().length > 0,
        );
    });

    const runtimeMeasurements = await page.evaluate(
      (): { scale: number; fonts: string[] } => {
        const dpr =
          typeof window.devicePixelRatio === "number" &&
          Number.isFinite(window.devicePixelRatio)
            ? window.devicePixelRatio
            : 1;
        const fontSet = new Set<string>();
        try {
          if (document.fonts) {
            for (const f of document.fonts) {
              if (f.family) {
                fontSet.add(f.family.replace(/['"]/g, "").trim());
              }
            }
          }
          const bodyFont = document.body
            ? window.getComputedStyle(document.body).fontFamily
            : "";
          for (const part of bodyFont.split(",")) {
            const trimmed = part.replace(/['"]/g, "").trim();
            if (trimmed) fontSet.add(trimmed);
          }
        } catch {
          // Ignore font inspection errors
        }
        return {
          scale: dpr,
          fonts: Array.from(fontSet).slice(0, 16),
        };
      },
    );

    if (normalizedTarget.onPageReady) {
      await normalizedTarget.onPageReady(page);
    }

    const discoverabilitySignals = await page.evaluate(() => {
      const canonical = Array.from(document.querySelectorAll('link[rel="canonical"]'));
      const robots = Array.from(document.querySelectorAll('meta[name="robots" i]'));
      const headings = Array.from(document.querySelectorAll('h1, h2, h3, h4, h5, h6'));
      const jsonLd = Array.from(document.querySelectorAll('script[type="application/ld+json"]'));
      const meta = (selector: string) => document.querySelector(selector)?.getAttribute('content') ?? '';
      const description = meta('meta[name="description" i]');
      const ogTitle = meta('meta[property="og:title"]');
      const ogDescription = meta('meta[property="og:description"]');
      const truncated = canonical.length > 10 || robots.length > 10 || headings.length > 100 || jsonLd.length > 20 ||
        (document.documentElement.getAttribute('lang') ?? '').length > 100 ||
        canonical.some((el) => (el.getAttribute('href') ?? '').length > 2048) ||
        robots.some((el) => (el.getAttribute('content') ?? '').length > 1000) ||
        description.length > 1000 || ogTitle.length > 1000 || ogDescription.length > 1000 ||
        headings.some((el) => (el.textContent ?? '').length > 500) ||
        jsonLd.some((el) => (el.textContent ?? '').length > 65_536);
      return {
        htmlLang: (document.documentElement.getAttribute('lang') ?? '').slice(0, 100),
        canonicalHrefs: canonical.slice(0, 10).map((el) => (el.getAttribute('href') ?? '').slice(0, 2048)),
        metaRobots: robots.slice(0, 10).map((el) => (el.getAttribute('content') ?? '').slice(0, 1000)),
        metaDescription: description.slice(0, 1000),
        ogTitle: ogTitle.slice(0, 1000),
        ogDescription: ogDescription.slice(0, 1000),
        headings: headings.slice(0, 100).map((el) => ({ level: Number(el.tagName.slice(1)), text: (el.textContent ?? '').trim().slice(0, 500) })),
        jsonLdScripts: jsonLd.slice(0, 20).map((el) => (el.textContent ?? '').slice(0, 65_536)),
        truncated,
      };
    });

    let screenshot: Buffer | undefined;
    if (captureScreenshot) {
      screenshot = await page.screenshot({ fullPage: fullPageScreenshot });
    }

    const environmentMetadata: BrowserEngineRuntimeInfo = {
      browser: browserName,
      engine: getBrowserEngineName(browserName),
      engineVersion: browser.version(),
      os: getRuntimeOsInfo(),
      requestedViewport: { width: viewport.width, height: viewport.height },
      actualViewport: layout.viewport,
      scale: runtimeMeasurements.scale || deviceScaleFactor,
      locale,
      timezone: timezoneId,
      fonts: runtimeMeasurements.fonts.map((f) => sanitizeTelemetryText(f)),
      networkConditions,
      clockSettings,
      ...(normalizedTarget.fixtureData !== undefined
        ? { fixtureData: normalizedTarget.fixtureData }
        : {}),
      engineCoverageNote: getEngineCoverageNote(browserName),
      deviceCoverageNote: HEADLESS_EMULATION_NOTE,
    };

    return {
      outcome: "completed",
      snapshot: {
        requestedUrl: initialDecision.normalized,
        finalUrl: finalPolicyCheck.normalized,
        status: navResponse?.status() ?? null,
        title: sanitizeTelemetryText(title),
        viewport: layout.viewport,
        overflowCandidates: layout.overflowCandidates,
        documentHeaders,
        anchors,
        discoverabilitySignals,
        pageErrors,
        consoleMessages,
        requests,
        responses,
        loadEventObserved,
        environmentMetadata,
        ...(screenshot !== undefined ? { screenshot } : {}),
      },
    };
  } catch (err) {
    if (signal?.aborted) {
      return {
        outcome: "not-tested",
        reason: "Browser navigation aborted by cancellation signal",
        ...failureTelemetry(),
      };
    }
    if (budgetBlockedReason !== undefined) {
      return {
        outcome: "not-tested",
        reason: budgetBlockedReason,
        ...failureTelemetry(),
      };
    }
    if (scopeBlockedReason !== undefined && !pageCrashed) {
      return {
        outcome: "not-tested",
        reason: scopeBlockedReason,
        ...failureTelemetry(),
      };
    }
    const message = err instanceof Error ? err.message : String(err);
    return {
      outcome: "scanner-error",
      reason: pageCrashed
        ? `Browser crashed: ${sanitizeTelemetryText(message)}`
        : `Browser navigation error: ${sanitizeTelemetryText(message)}`,
      ...failureTelemetry(),
    };
  } finally {
    if (signal) {
      signal.removeEventListener("abort", onAbort);
    }
    if (context) {
      await context.close().catch(() => {});
    }
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}

export interface ApprovedBrowserSessionOptions<T> {
  readonly browser?: BrowserName;
  readonly viewport?: Viewport;
  readonly deviceScaleFactor?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly networkConditions?: NetworkConditions;
  readonly clockSettings?: ClockSettings;
  readonly recordTrace?: boolean;
  readonly run: (page: Page, context: BrowserContext) => Promise<T>;
}

export type ApprovedBrowserSessionResult<T> =
  | {
      readonly outcome: "completed";
      readonly value: T;
      readonly traceBuffer?: Buffer;
      readonly pageErrors: readonly string[];
      readonly consoleMessages: readonly SanitizedConsoleEntry[];
    }
  | {
      readonly outcome: "not-tested" | "scanner-error";
      readonly reason: string;
      readonly pageErrors?: readonly string[];
      readonly interceptedRequests?: number;
    };

async function attachScopeRouteHandler(
  context: BrowserContext,
  policy: ScopePolicy,
  budget: BudgetTracker,
  resolver: DnsResolver,
  requests: SanitizedRequestEntry[],
  signal: AbortSignal | undefined,
  onScopeBlock: (reason: string) => void,
  onBudgetBlock: (reason: string) => void,
  transport?: PinnedTransport,
  brokerFetch?: BrokerFetch,
  allowAuthLogin = false,
  onIntercept?: () => void,
): Promise<void> {
  await context.route("**/*", async (route) => {
    onIntercept?.();
    const req = route.request();
    const reqUrl = req.url();
    const isNav = req.isNavigationRequest();

    if (signal?.aborted || budget.cancelled) {
      requests.push({
        url: sanitizeUrlForTelemetry(reqUrl),
        method: req.method(),
        resourceType: req.resourceType(),
        isNavigation: isNav,
        blockedReason: "Aborted or budget cancelled",
      });
      await route.abort("aborted").catch(() => {});
      return;
    }

    const policyDecision = evaluateScopePolicy(policy, reqUrl);
    if (!policyDecision.allowed) {
      onScopeBlock(policyDecision.reason);
      requests.push({
        url: sanitizeUrlForTelemetry(reqUrl),
        method: req.method(),
        resourceType: req.resourceType(),
        isNavigation: isNav,
        blockedReason: policyDecision.reason,
      });
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }

    if (policy.mode !== "fixture") {
      await fulfillPinnedBrowserRoute(
        route,
        policy,
        budget,
        resolver,
        onScopeBlock,
        transport,
        brokerFetch,
        allowAuthLogin,
      );
      return;
    }

    try {
      const resolved = await resolver(policyDecision.url.hostname);
      if (resolved.length === 0) {
        onScopeBlock(`No DNS records for '${policyDecision.url.hostname}'`);
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }
      for (const entry of resolved) {
        const addrCheck = validateResolvedAddress(entry.address, policy);
        if (!addrCheck.allowed) {
          onScopeBlock(addrCheck.reason);
          requests.push({
            url: sanitizeUrlForTelemetry(reqUrl),
            method: req.method(),
            resourceType: req.resourceType(),
            isNavigation: isNav,
            blockedReason: addrCheck.reason,
          });
          await route.abort("blockedbyclient").catch(() => {});
          return;
        }
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      onScopeBlock(reason);
      await route.abort("failed").catch(() => {});
      return;
    }

    const budgetCheck = budget.reserveRequest(
      isNav ? "navigation" : "subresource",
    );
    if (!budgetCheck.allowed) {
      onBudgetBlock(budgetCheck.reason);
      requests.push({
        url: sanitizeUrlForTelemetry(reqUrl),
        method: req.method(),
        resourceType: req.resourceType(),
        isNavigation: isNav,
        blockedReason: budgetCheck.reason,
      });
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }

    requests.push({
      url: sanitizeUrlForTelemetry(reqUrl),
      method: req.method(),
      resourceType: req.resourceType(),
      isNavigation: isNav,
    });

    try {
      const fetched = await route.fetch({ maxRedirects: 0 });
      const status = fetched.status();
      if (status >= 300 && status < 400) {
        const headers = fetched.headers();
        const location = headers["location"];
        if (location) {
          let redirectTarget: string;
          try {
            redirectTarget = new URL(location, reqUrl).toString();
          } catch {
            onScopeBlock(`Malformed redirect Location '${location}'`);
            await fetched.dispose().catch(() => {});
            await route.abort("blockedbyclient").catch(() => {});
            return;
          }
          const redirectDecision = evaluateScopePolicy(policy, redirectTarget);
          if (!redirectDecision.allowed) {
            onScopeBlock(redirectDecision.reason);
            requests.push({
              url: sanitizeUrlForTelemetry(redirectTarget),
              method: "GET",
              resourceType: req.resourceType(),
              isNavigation: isNav,
              blockedReason: redirectDecision.reason,
            });
            await fetched.dispose().catch(() => {});
            await route.abort("blockedbyclient").catch(() => {});
            return;
          }
        }
      }
      await route.fulfill({ response: fetched }).catch(() => {});
    } catch {
      await route.abort("failed").catch(() => {});
    }
  });
}

/**
 * Executes a multi-step interactive session inside a fresh, constrained Playwright
 * context with optional tracing (restricted to non-production synthetic/authorized modes).
 */
export async function runApprovedBrowserSession<T>(
  options: ApprovedBrowserSessionOptions<T>,
  scope: BrowserSessionScope,
  signal?: AbortSignal,
): Promise<ApprovedBrowserSessionResult<T>> {
  const browserName: BrowserName = options.browser ?? "chromium";
  const viewport = options.viewport ?? DEFAULT_VIEWPORT;
  const deviceScaleFactor = options.deviceScaleFactor ?? DEFAULT_MATRIX_SCALE;
  const locale = options.locale ?? DEFAULT_LOCALE;
  const timezoneId = options.timezoneId ?? DEFAULT_TIMEZONE_ID;
  const networkConditions =
    options.networkConditions ?? DEFAULT_NETWORK_CONDITIONS;
  const clockSettings = clockSettingsForScope(
    scope.policy,
    options.clockSettings,
  );
  const resolver = scope.resolver ?? defaultDnsResolver;
  const launcher = scope.browserLauncher ?? defaultBrowserLauncher;
  const chromiumSandbox = scope.chromiumSandbox ?? true;

  if (!scope.policy) {
    return {
      outcome: "not-tested",
      reason: "Scope policy unavailable (fail closed)",
    };
  }
  if (!chromiumSandbox) {
    return {
      outcome: "not-tested",
      reason: "Chromium sandbox cannot be disabled for target auditing",
    };
  }
  if (signal?.aborted || scope.budget.cancelled) {
    return {
      outcome: "not-tested",
      reason: "Aborted or budget exhausted before browser launch",
    };
  }

  const shouldTrace =
    options.recordTrace === true && scope.policy.mode === "fixture";
  const pageErrors: string[] = [];
  const consoleMessages: SanitizedConsoleEntry[] = [];
  const requests: SanitizedRequestEntry[] = [];

  let browser: Browser | undefined;
  let context: BrowserContext | undefined;
  let pageCrashed = false;
  let budgetBlockedReason: string | undefined;
  let scopeBlockedReason: string | undefined;
  let traceBuffer: Buffer | undefined;
  let interceptedRequests = 0;

  const onAbort = () => {
    void context?.close().catch(() => {});
    void browser?.close().catch(() => {});
  };
  if (signal) {
    signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    browser = await launcher.launch({
      browser: browserName,
      headless: true,
      chromiumSandbox: true,
      args: [
        "--disable-background-networking",
        "--disable-features=WebRtcHideLocalIpsWithMdns",
      ],
    });

    browser.on("disconnected", () => {
      if (!signal?.aborted && !scope.budget.cancelled) {
        pageCrashed = true;
      }
    });

    context = await browser.newContext({
      viewport,
      deviceScaleFactor,
      locale,
      timezoneId,
      offline: networkConditions.offline,
      javaScriptEnabled: true,
      serviceWorkers: "block",
    });

    if (scope.policy.mode !== "fixture") {
      await context.routeWebSocket("**/*", async (socket) => {
        await socket.close({
          code: 1008,
          reason: "WebSockets disabled in passive live scans",
        });
      });
    }

    if (
      clockSettings.deterministic &&
      clockSettings.fixedTime !== undefined &&
      typeof context.clock?.install === "function"
    ) {
      await context.clock.install({ time: new Date(clockSettings.fixedTime) });
    }

    if (shouldTrace && typeof context.tracing?.start === "function") {
      await context.tracing.start({
        screenshots: true,
        snapshots: true,
      });
    }

    await attachScopeRouteHandler(
      context,
      scope.policy,
      scope.budget,
      resolver,
      requests,
      signal,
      (reason) => {
        scopeBlockedReason ??= reason;
      },
      (reason) => {
        budgetBlockedReason ??= reason;
      },
      scope.transport,
      scope.brokerFetch,
      scope.allowAuthLogin,
      () => { interceptedRequests += 1; },
    );

    const page = await context.newPage();
    page.on("crash", () => {
      pageCrashed = true;
    });
    page.on("pageerror", (err) => {
      pageErrors.push(sanitizeTelemetryText(err.message));
    });
    page.on("console", (msg) => {
      consoleMessages.push({
        type: msg.type(),
        text: sanitizeTelemetryText(msg.text()),
      });
    });

    const value = await options.run(page, context);

    if (shouldTrace && typeof context.tracing?.stop === "function") {
      const tempTracePath = path.join(
        os.tmpdir(),
        `owerva-trace-${process.pid}-${randomBytes(4).toString("hex")}.zip`,
      );
      try {
        await context.tracing.stop({ path: tempTracePath });
        traceBuffer = await readFile(tempTracePath);
      } finally {
        await rm(tempTracePath, { force: true }).catch(() => {});
      }
    }

    return {
      outcome: "completed",
      value,
      ...(traceBuffer !== undefined ? { traceBuffer } : {}),
      pageErrors,
      consoleMessages,
    };
  } catch (err) {
    if (signal?.aborted) {
      return {
        outcome: "not-tested",
        reason: "Browser session aborted by cancellation signal",
        pageErrors,
        interceptedRequests,
      };
    }
    if (budgetBlockedReason !== undefined) {
      return {
        outcome: "not-tested",
        reason: budgetBlockedReason,
        pageErrors,
        interceptedRequests,
      };
    }
    if (scopeBlockedReason !== undefined && !pageCrashed) {
      return {
        outcome: "not-tested",
        reason: scopeBlockedReason,
        pageErrors,
        interceptedRequests,
      };
    }
    const message = err instanceof Error ? err.message : String(err);
    return {
      outcome: "scanner-error",
      reason: pageCrashed
        ? `Browser crashed: ${sanitizeTelemetryText(message)}`
        : `Browser session error: ${sanitizeTelemetryText(message)}`,
      pageErrors,
      interceptedRequests,
    };
  } finally {
    if (signal) {
      signal.removeEventListener("abort", onAbort);
    }
    if (context) {
      await context.close().catch(() => {});
    }
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}
