export const ZAP_ADAPTER_VERSION = "1.0.0";
export const ZAP_REPORT_PARSER_VERSION = "1.0.0";
export const TESTSSL_PARSER_VERSION = "1.0.0";

export interface PinnedExternalTool {
  readonly id: "zap" | "testssl";
  readonly name: string;
  readonly version: string;
  readonly containerImage: string;
  readonly license: string;
  readonly attributionRequired: boolean;
  readonly upstreamUrl: string;
  readonly docsUrl: string;
}

export const PINNED_ZAP_TOOL: PinnedExternalTool = Object.freeze({
  id: "zap",
  name: "OWASP ZAP (Automation Framework)",
  version: "2.17.1",
  containerImage: "ghcr.io/zaproxy/zaproxy:2.17.1",
  license: "Apache-2.0",
  attributionRequired: false,
  upstreamUrl: "https://github.com/zaproxy/zaproxy",
  docsUrl: "https://www.zaproxy.org/docs/automate/automation-framework/",
});

export const PINNED_TESTSSL_TOOL: PinnedExternalTool = Object.freeze({
  id: "testssl",
  name: "testssl.sh",
  version: "3.2.0",
  containerImage: "docker.io/drwetter/testssl.sh:3.2.0",
  license: "GPL-2.0-only",
  attributionRequired: true,
  upstreamUrl: "https://github.com/testssl/testssl.sh",
  docsUrl: "https://github.com/testssl/testssl.sh",
});

export const EXTERNAL_SCANNER_LICENSES: Readonly<
  Record<"zap" | "testssl", PinnedExternalTool>
> = Object.freeze({
  zap: PINNED_ZAP_TOOL,
  testssl: PINNED_TESTSSL_TOOL,
});

export const ZAP_METHODOLOGY_LIMITS: readonly string[] = Object.freeze([
  "Passive observation analyzes only observed HTTP responses without active payload injection or state mutation.",
  "Automated ZAP alerts indicate potential weaknesses and never establish exploitability certainty on their own.",
  "Bounded crawl depth and disabled aggressive exploration mean authenticated flows and client-side SPA routes may not be covered.",
  "Low-confidence or false-positive-flagged alerts require human triage before remediation prioritization.",
]);

export const TESTSSL_METHODOLOGY_LIMITS: readonly string[] = Object.freeze([
  "TLS diagnostics inspect transport handshake, cipher suites, and certificate posture only; application-layer controls are out of scope.",
  "Automated TLS warnings require manual confirmation against deployment termination and proxy architecture.",
  "Plain HTTP targets (including local/fixture HTTP servers) are inapplicable and recorded as not-tested.",
]);

export interface UnavailableScanRecord {
  readonly scanner: "zap" | "testssl";
  readonly mode: string;
  readonly status: "not-tested" | "scanner-error";
  readonly reason: string;
}

export interface FalsePositiveReviewItem {
  readonly ruleId: string;
  readonly alertName: string;
  readonly scannerConfidence: string;
  readonly reason: string;
}
