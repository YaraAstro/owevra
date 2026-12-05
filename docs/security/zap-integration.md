# T31: OWASP ZAP & Optional `testssl.sh` Integration

This document records the pinned scanner versions, licenses, profile translation rules, containment controls, and reviewer gate for `@owerva/adapter-zap` (`packages/adapters/zap`) and `@owerva/worker-security` (`workers/security`).

## 1. Pinned Tools & Licenses

| Component                               | Pinned Version | Pinned OCI Image                      | License        | Attribution                                                                           |
| --------------------------------------- | -------------- | ------------------------------------- | -------------- | ------------------------------------------------------------------------------------- |
| OWASP ZAP (Automation Framework)        | `2.17.1`       | `ghcr.io/zaproxy/zaproxy:2.17.1`      | `Apache-2.0`   | Upstream: <https://www.zaproxy.org/docs/automate/automation-framework/>               |
| `testssl.sh` (optional TLS diagnostics) | `3.2.0`        | `docker.io/drwetter/testssl.sh:3.2.0` | `GPL-2.0-only` | Required for public-facing diagnostic output: <https://github.com/testssl/testssl.sh> |

Full third-party notices are maintained in [`packages/adapters/zap/NOTICE.md`](../../packages/adapters/zap/NOTICE.md).

## 2. Profile Translation & Non-Intrusive Defaults

- **Passive-only default:** `translateZapPlan` generates a deterministic ZAP Automation Framework YAML plan containing `passiveScan-config`, a strictly bounded `spider` (`maxDepth <= 2`, `maxChildren <= 50`, `threadCount: 1`, `acceptCookies: false`), `passiveScan-wait`, and `report` (`traditional-json-plus`).
- **No automatic aggressive exploration:** `spiderAjax` and active fuzzing/attack modes are never generated and are rejected by `ZapAutomationPlanSchema`.
- **Active mode disabled in public profiles:** `activeScan` is omitted unless `requestedMode === 'active-scan'`, `deeperScanningEnabled === true`, and a valid, unrevoked `ApprovalRecord` / `ApprovalSnapshot` approves the mode and external egress where needed. V1 staging may use the temporary owner approval described in the [review status](./p3-review-status.md#temporary-v1-owner-approval).
- **No user templates or arbitrary CLI flags:** Input is validated via strict Zod schemas (`TranslateZapPlanInputSchema`). Child execution uses argument arrays only (`shell: false`) with fixed allowlisted executables (`podman`, `docker`, `zap.sh`/`zap.bat`, `testssl.sh`).

## 3. Report Parsing, Verification & Sanitization

- **Versioned parsers:** `parseZapReport` (`ZAP_REPORT_PARSER_VERSION = 1.0.0`) and `parseTestsslReport` (`TESTSSL_PARSER_VERSION = 1.0.0`) validate report shapes strictly; malformed or missing reports fail as `scanner-error`.
- **No exploitability certainty from alerts alone:** Automated alerts are mapped with `verification: 'unverified'` or `'manual-review'` (never `'verified'`), explicit `falsePositiveReview` metadata, and `methodologyLimits`.
- **Export sanitization:** `sanitizeZapReportForEvidence` and `sanitizeTextForExport` strip raw HTTP request/response bodies, redact `Authorization`/`Cookie`/`Set-Cookie`/`X-Api-Key` headers, redact URL query tokens and userinfo, scrub private keys and active secret leases, and bound snippet lengths before persisting to `EvidenceStore`.

## 4. Reviewer Gate

Per [`docs/security/p3-review-status.md`](./p3-review-status.md), active and external modes remain disabled by default (`deeperScanningEnabled: false`, `allowNonFixtureModes: false`). A short-lived owner approval can defer independent review for v1 staging only; it does not enable the full CLI scan or waive containment requirements.
