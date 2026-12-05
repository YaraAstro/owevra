import { describe, expect, it, vi } from "vitest";
import { fulfillPinnedBrowserRoute } from "../packages/browser/dist/session.js";
import { BudgetTracker } from "../packages/scope/dist/index.js";

const policy = {
  mode: "staging" as const,
  allowedOrigins: ["https://example.com"],
  allowLoopback: false,
  allowNonFixtureModes: true,
};

function routeFor(url: string, method = "GET", body?: Buffer) {
  const fulfill = vi.fn(async () => {});
  const abort = vi.fn(async () => {});
  return {
    request: () => ({
      url: () => url,
      method: () => method,
      headers: () => ({ host: "spoofed.example", accept: "text/html",
        ...(body ? { "content-type": "application/json" } : {}) }),
      postDataBuffer: () => body ?? null,
      isNavigationRequest: () => true,
    }),
    fulfill,
    abort,
  };
}

function budget() {
  return new BudgetTracker({
    maxPages: 2,
    maxDepth: 1,
    maxRequests: 4,
    maxDurationMs: 10_000,
    maxBytes: 4096,
  });
}

describe("non-fixture browser route containment", () => {
  it("relays only an opted-in Supabase password login through the broker", async () => {
    const authPolicy = { ...policy,
      allowedOrigins: ["https://project.supabase.co"] };
    const body = Buffer.from(JSON.stringify({
      email: "admin@example.test", password: "fixture-only-secret",
    }));
    const target = "https://project.supabase.co/auth/v1/token?grant_type=password";
    const brokerFetch = vi.fn(async () => ({ status: 200,
      headers: { "content-type": "application/json" }, body: Buffer.from("{}") }));
    const blocked = routeFor(target, "POST", body);
    await fulfillPinnedBrowserRoute(blocked as never, authPolicy, budget(),
      async () => [], vi.fn(), undefined, brokerFetch);
    expect(blocked.abort).toHaveBeenCalled();
    expect(brokerFetch).not.toHaveBeenCalled();

    const allowed = routeFor(target, "POST", body);
    await fulfillPinnedBrowserRoute(allowed as never, authPolicy, budget(),
      async () => [], vi.fn(), undefined, brokerFetch, true);
    expect(brokerFetch).toHaveBeenCalledWith(expect.objectContaining({
      method: "POST", body,
    }));
    expect(allowed.fulfill).toHaveBeenCalled();

    const otherPost = routeFor("https://project.supabase.co/rest/v1/store_admins", "POST", body);
    await fulfillPinnedBrowserRoute(otherPost as never, authPolicy, budget(),
      async () => [], vi.fn(), undefined, brokerFetch, true);
    expect(otherPost.abort).toHaveBeenCalled();
    expect(brokerFetch).toHaveBeenCalledTimes(1);
  });
  it("uses the validated pinned address and passes the response to the browser", async () => {
    const route = routeFor("https://example.com/");
    const transport = vi.fn(async () => ({
      status: 200,
      headers: { "content-type": "text/html" },
      body: Buffer.from("<title>Ok</title>"),
    }));
    await fulfillPinnedBrowserRoute(
      route as never,
      policy,
      budget(),
      async () => [{ address: "93.184.215.14", family: 4 }],
      vi.fn(),
      transport,
    );
    expect(transport).toHaveBeenCalledWith(
      expect.objectContaining({
        pinnedAddress: "93.184.215.14",
        method: "GET",
        headers: { accept: "text/html" },
      }),
    );
    expect(route.fulfill).toHaveBeenCalledWith(
      expect.objectContaining({ status: 200 }),
    );
    expect(route.abort).not.toHaveBeenCalled();
  });

  it("blocks a private DNS answer before transport", async () => {
    const route = routeFor("https://example.com/");
    const transport = vi.fn();
    const blocked = vi.fn();
    await fulfillPinnedBrowserRoute(
      route as never,
      policy,
      budget(),
      async () => [{ address: "127.0.0.1", family: 4 }],
      blocked,
      transport,
    );
    expect(transport).not.toHaveBeenCalled();
    expect(route.abort).toHaveBeenCalled();
    expect(blocked).toHaveBeenCalled();
  });

  it("blocks a mutating request before network access", async () => {
    const route = routeFor("https://example.com/save", "POST");
    const transport = vi.fn();
    await fulfillPinnedBrowserRoute(
      route as never,
      policy,
      budget(),
      async () => [{ address: "93.184.215.14", family: 4 }],
      vi.fn(),
      transport,
    );
    expect(transport).not.toHaveBeenCalled();
    expect(route.abort).toHaveBeenCalled();
  });

  it("delegates live DNS to the broker while still enforcing worker scope and bytes", async () => {
    const route = routeFor("https://example.com/");
    const resolver = vi.fn(async () => {
      throw new Error("Worker DNS unavailable");
    });
    const brokerFetch = vi.fn(async () => ({
      status: 200,
      headers: {},
      body: Buffer.from("ok"),
    }));
    const tracker = budget();
    await fulfillPinnedBrowserRoute(
      route as never,
      policy,
      tracker,
      resolver,
      vi.fn(),
      undefined,
      brokerFetch,
    );
    expect(resolver).not.toHaveBeenCalled();
    expect(brokerFetch).toHaveBeenCalledWith(
      expect.objectContaining({
        url: new URL("https://example.com/"),
        method: "GET",
      }),
    );
    expect(tracker.snapshot()).toMatchObject({ requests: 1, bytes: 2 });
    expect(route.fulfill).toHaveBeenCalled();
    const offScope = routeFor("https://evil.example/");
    await fulfillPinnedBrowserRoute(
      offScope as never,
      policy,
      tracker,
      resolver,
      vi.fn(),
      undefined,
      brokerFetch,
    );
    expect(brokerFetch).toHaveBeenCalledTimes(1);
    expect(offScope.abort).toHaveBeenCalled();
  });
});
