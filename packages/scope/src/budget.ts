import type { ScopeConfig } from "@owerva/schema";

export type RequestCategory =
  "navigation" | "redirect" | "retry" | "subresource";

export type BudgetCheckResult =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly reason: string;
      readonly outcome: "not-tested" | "scanner-error";
    };

export interface BudgetSnapshot {
  readonly requests: number;
  readonly bytes: number;
  readonly pages: number;
  readonly maxDepthObserved: number;
  readonly elapsedMs: number;
  readonly cancelled: boolean;
  readonly cancelReason?: string;
}

export class BudgetTracker {
  private readonly limits: Pick<
    ScopeConfig,
    "maxPages" | "maxDepth" | "maxRequests" | "maxDurationMs" | "maxBytes"
  >;
  private readonly startedAtMs: number;
  private readonly nowFn: () => number;
  private readonly controller = new AbortController();

  private requestsUsed = 0;
  private bytesUsed = 0;
  private pagesUsed = 0;
  private maxDepthObserved = 0;
  private cancelReason: string | undefined;

  constructor(
    limits: Pick<
      ScopeConfig,
      "maxPages" | "maxDepth" | "maxRequests" | "maxDurationMs" | "maxBytes"
    >,
    nowFn: () => number = () => Date.now(),
  ) {
    this.limits = limits;
    this.nowFn = nowFn;
    this.startedAtMs = nowFn();
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  get cancelled(): boolean {
    return this.controller.signal.aborted;
  }

  get remainingBytes(): number {
    return Math.max(0, this.limits.maxBytes - this.bytesUsed);
  }

  get remainingDurationMs(): number {
    return Math.max(0, this.limits.maxDurationMs - (this.nowFn() - this.startedAtMs));
  }

  cancel(reason: string): void {
    if (!this.controller.signal.aborted) {
      this.cancelReason = reason;
      this.controller.abort(new Error(reason));
    }
  }

  private checkDeadline(): BudgetCheckResult {
    if (this.cancelled) {
      return {
        allowed: false,
        reason: this.cancelReason ?? "Budget cancelled",
        outcome: "not-tested",
      };
    }
    const elapsed = this.nowFn() - this.startedAtMs;
    if (elapsed >= this.limits.maxDurationMs) {
      const reason = `Duration budget exceeded (${elapsed}ms >= ${this.limits.maxDurationMs}ms)`;
      this.cancel(reason);
      return { allowed: false, reason, outcome: "not-tested" };
    }
    return { allowed: true };
  }

  reservePage(depth: number): BudgetCheckResult {
    const deadlineCheck = this.checkDeadline();
    if (!deadlineCheck.allowed) {
      return deadlineCheck;
    }
    if (!Number.isInteger(depth) || depth < 0) {
      return {
        allowed: false,
        reason: `Invalid crawl depth: ${depth}`,
        outcome: "scanner-error",
      };
    }
    if (depth > this.limits.maxDepth) {
      return {
        allowed: false,
        reason: `Crawl depth ${depth} exceeds maxDepth ${this.limits.maxDepth}`,
        outcome: "not-tested",
      };
    }
    if (this.pagesUsed + 1 > this.limits.maxPages) {
      const reason = `Page budget exhausted (${this.pagesUsed}/${this.limits.maxPages})`;
      return { allowed: false, reason, outcome: "not-tested" };
    }

    this.pagesUsed += 1;
    if (depth > this.maxDepthObserved) {
      this.maxDepthObserved = depth;
    }
    return { allowed: true };
  }

  reserveRequest(category: RequestCategory = "navigation"): BudgetCheckResult {
    const deadlineCheck = this.checkDeadline();
    if (!deadlineCheck.allowed) {
      return deadlineCheck;
    }
    if (this.requestsUsed + 1 > this.limits.maxRequests) {
      const reason = `Request budget exhausted for ${category} (${this.requestsUsed}/${this.limits.maxRequests})`;
      this.cancel(reason);
      return { allowed: false, reason, outcome: "not-tested" };
    }

    this.requestsUsed += 1;
    return { allowed: true };
  }

  checkBytesAvailable(incomingBytes = 0): BudgetCheckResult {
    const deadlineCheck = this.checkDeadline();
    if (!deadlineCheck.allowed) {
      return deadlineCheck;
    }
    if (incomingBytes < 0 || !Number.isFinite(incomingBytes)) {
      return {
        allowed: false,
        reason: `Invalid byte count: ${incomingBytes}`,
        outcome: "scanner-error",
      };
    }
    if (this.bytesUsed + incomingBytes > this.limits.maxBytes) {
      const reason = `Byte budget exceeded (${this.bytesUsed + incomingBytes} > ${this.limits.maxBytes})`;
      this.cancel(reason);
      return { allowed: false, reason, outcome: "not-tested" };
    }
    return { allowed: true };
  }

  recordBytes(bytes: number): BudgetCheckResult {
    const check = this.checkBytesAvailable(bytes);
    if (!check.allowed) {
      return check;
    }
    this.bytesUsed += bytes;
    return { allowed: true };
  }

  snapshot(): BudgetSnapshot {
    return {
      requests: this.requestsUsed,
      bytes: this.bytesUsed,
      pages: this.pagesUsed,
      maxDepthObserved: this.maxDepthObserved,
      elapsedMs: Math.max(0, this.nowFn() - this.startedAtMs),
      cancelled: this.cancelled,
      ...(this.cancelReason !== undefined
        ? { cancelReason: this.cancelReason }
        : {}),
    };
  }
}
