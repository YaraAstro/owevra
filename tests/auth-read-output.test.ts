import { describe, expect, it } from "vitest";
import { projectAuthReadResult } from "../apps/cli/dist/auth-read.js";

describe("T32 authenticated read output boundary", () => {
  it("projects only verified access decisions and drops unexpected worker fields", () => {
    const output = projectAuthReadResult({
      outcome: "completed", accountRef: "forged", accessToken: "fixture-secret",
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true, cookie: "fixture-secret" }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true, body: "fixture-secret" }],
    }, "admin-test", ["/admin"]);
    expect(output).toEqual({ outcome: "completed", accountRef: "admin-test",
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true }] });
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
  });

  it("rejects a mismatched path or a non-redirect anonymous result", () => {
    const valid = { outcome: "completed",
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true }] };
    expect(() => projectAuthReadResult({ ...valid,
      authenticated: [{ path: "/admin/orders", status: 200, remainedProtected: true }] },
    "admin-test", ["/admin"])).toThrow();
    expect(() => projectAuthReadResult({ ...valid,
      anonymous: [{ path: "/admin", status: 200, redirectedToLogin: true }] },
    "admin-test", ["/admin"])).toThrow();
  });

  it("does not copy raw worker failure reasons or tokens", () => {
    const output = projectAuthReadResult({ outcome: "not-tested", phase: "authenticated",
      step: "await-post-login", failureCategory: "transport", interceptedRequests: 24,
      reason: "fixture-secret", token: "fixture-secret" }, "admin-test", ["/admin"]);
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
    expect(output).toMatchObject({ outcome: "not-tested", phase: "authenticated",
      failureCategory: "transport", interceptedRequests: 24 });
  });
});
