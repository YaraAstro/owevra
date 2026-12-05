import { describe, expect, it } from "vitest";
import { resolveBrokerNavigation } from "../packages/browser/dist/index.js";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import {
  BudgetTracker,
  createScopePolicy,
} from "../packages/scope/dist/index.js";

function setup() {
  const config = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: "quick",
      target: { baseUrl: "https://staging.example.com/shop/" },
      scope: {
        mode: "staging",
        allowedOrigins: ["https://staging.example.com"],
        maxRequests: 4,
        maxBytes: 1000,
      },
    }),
    { format: "json" },
  ).config;
  const policy = createScopePolicy(config, { allowNonFixtureModes: true });
  if (!policy) throw new Error("Missing policy");
  return { policy, budget: new BudgetTracker(config.scope) };
}

describe("broker navigation redirects", () => {
  it("resolves an approved redirect before browser navigation and counts both requests", async () => {
    const { policy, budget } = setup();
    const visited: string[] = [];
    const result = await resolveBrokerNavigation(
      "https://staging.example.com/shop/",
      policy,
      budget,
      async ({ url }) => {
        visited.push(url.toString());
        return url.pathname.endsWith("/")
          ? {
              status: 308,
              headers: { location: "/shop" },
              body: Buffer.alloc(0),
            }
          : { status: 200, headers: {}, body: Buffer.from("page") };
      },
    );
    expect(result).toEqual({
      outcome: "completed",
      url: "https://staging.example.com/shop",
    });
    expect(visited).toEqual([
      "https://staging.example.com/shop/",
      "https://staging.example.com/shop",
    ]);
    expect(budget.snapshot().requests).toBe(2);
  });

  it("does not ask the broker to fetch an off-scope redirect", async () => {
    const { policy, budget } = setup();
    let calls = 0;
    const result = await resolveBrokerNavigation(
      "https://staging.example.com/shop/",
      policy,
      budget,
      async () => {
        calls += 1;
        return {
          status: 302,
          headers: { location: "https://other.example/private" },
          body: Buffer.alloc(0),
        };
      },
    );
    expect(result.outcome).toBe("not-tested");
    expect(calls).toBe(1);
  });
});
