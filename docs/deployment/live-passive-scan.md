# Contained passive staging scan

`scan-live` runs `runAudit` inside the rootless Podman browser worker. The CLI creates a temporary internal worker network and a separate outward broker network. Only the broker joins both. Browser HTTP requests go through the job-token broker, which checks the approval, origin, method, DNS/IP, and budgets. The worker writes the run manifest, result, crawl ledger, and evidence to `artifacts/` on the host. Temporary registration and token files are removed when the command finishes.

## Prerequisites

- Rootless Podman works (`podman info --format '{{.Host.Security.Rootless}}'` prints `true`).
- `localhost/owerva-egress-broker:local` and `localhost/owerva-browser-worker:local` are built from the current source and production bundles. Rebuild the browser image after changing the worker or core packages, and rebuild both images after changing shared schema contracts. A stale broker schema rejects new auditor names before the browser job starts. On this Podman runtime, use its default seccomp profile as the CLI does; the Docker-oriented custom profile prevents Node startup.
- A staging config file and a current `ApprovalRecord` JSON file are available. The approval must identify the owner, document written permission, allow passive external egress for the exact HTTPS origin, and remain unexpired. The [v1 owner decision rules](../security/p3-review-status.md) apply while independent review is pending.

Example config (`staging.json`):

```json
{
  "version": 1,
  "profile": "quick",
  "target": { "baseUrl": "https://your-staging.example/" },
  "scope": {
    "mode": "staging",
    "allowedOrigins": ["https://your-staging.example"],
    "maxPages": 1,
    "maxDepth": 0,
    "maxRequests": 40,
    "maxDurationMs": 90000,
    "maxBytes": 5000000
  },
  "browsers": ["chromium"],
  "viewports": [{ "width": 375, "height": 812 }],
  "auditors": [
    "navigation",
    "responsive",
    "security",
    "discoverability",
    "compatibility"
  ],
  "evidence": { "screenshots": "always" }
}
```

Run:

```powershell
node apps/cli/dist/index.js scan-live --config staging.json --approval approval.json --format json
```

The command accepts HTTPS staging only: at most 3 pages, depth 2, 180 seconds, Chromium, and 2 viewports. Ordinary passive scans are limited to 100 requests and 10 MB. When `"performance"` is requested, the limits are 300 requests and 20 MB for the separate Lighthouse Chrome process. The approval must explicitly allow the selected limits. It selects passive native checks, axe accessibility, and Lighthouse performance when requested. Axe and Lighthouse share the brokered origin, request, byte, and time limits; Lighthouse also paces its requests below the approved broker rate. Any configured auditor outside the supported set receives explicit `not-tested` coverage. A `failed` check can produce a nonzero exit code even when the scan itself completes; inspect the report and its `artifactDir`. A page or request budget can stop later checks, which are also reported as `not-tested`. The ordinary `scan-hosted` command remains a static HTTP crawl.

To include owner-supplied routes and a bounded same-origin sitemap, add `"routes": ["/contact"]` and `"includeSitemap": true` inside `target`. The live command accepts at most three supplied routes. Each route is checked against the same scope before it is queued. `/sitemap.xml` is fetched through the broker after HTML links, capped at 512 KB, and its entries still obey page, depth, origin, request, byte, and duration limits. A reached page ceiling skips further pages without cancelling analysis of evidence already saved.

## Optional read-only interaction journeys

Add `"experience"` to `auditors` and a top-level `journeys` array to the same config. The live command accepts at most two journeys of 12 steps each. Navigation, bounded `wait-for-load`, `wait` (up to 3 seconds), click, key press, assertions, screenshots, and a read-only `axe-check` after a transition can inspect JavaScript UI states. Fill/select actions require a separate write approval and are rejected in this passive path. Every interaction runs through the same contained browser, approval, origin, GET/HEAD/OPTIONS, byte, request, and time limits. A click can trigger approved same-origin GET requests, such as lazy JavaScript chunks; mutating HTTP methods remain blocked. Raw Playwright ZIP traces are retained only for synthetic fixture runs; live journeys save bounded step, screenshot, and redacted error evidence instead.

For example, a mobile menu journey can be expressed as:

```json
{
  "auditors": ["navigation", "compatibility", "experience"],
  "journeys": [{
    "version": 1,
    "id": "mobile-menu",
    "steps": [
      { "action": "navigate", "path": "/contact", "timeoutMs": 20000 },
      { "action": "wait-for-load", "timeoutMs": 15000 },
      { "action": "wait", "durationMs": 1500 },
      { "action": "click", "locator": { "role": "button", "name": "Open navigation" } },
      { "action": "assert-visible", "locator": { "role": "dialog" } },
      { "action": "press", "key": "Escape" },
      { "action": "assert-hidden", "locator": { "role": "dialog" } }
    ]
  }]
}
```

Use those fields within a complete staging config, with a current passive approval for the exact origin. Journey step evidence and redacted browser error events are stored in the run's artifact directory. If the shared budget is exhausted before an interaction, that journey is reported `not-tested`.

The Quick path does not enable active security scanning or authenticated writes. Lighthouse values are single-run broker-routed lab indications; network timing differs from a direct browser load. Remote TTFB is `not-tested` because brokered route fulfillment obscures first-byte timing. If Chrome requests are blocked, the performance checks are `not-tested` instead of presenting an incomplete measurement as a pass. Evidence is persisted under the reported `artifactDir`; the temporary approval registration is separate and removed after the run.

## Bounded browser matrix

For T20, `scan-live` also accepts a `standard` profile with up to three distinct engines (Chromium, Firefox, WebKit) and three viewports. This matrix path is limited to one seed page, depth zero, 600 requests, 50 MB, 600 seconds, and the `navigation`, `responsive`, and `compatibility` auditors. It excludes journeys, supplied routes, and sitemap discovery so each engine/viewport cell can be evaluated within the same approval. The approval must explicitly cover the larger limits. The report records engine version, OS, viewport, scale, locale, timezone, fonts, network conditions, and per-cell evidence. Playwright WebKit is not a claim of Safari device coverage. The [staging validation record](staging-validation-2026-12-02.md) includes a completed nine-cell owner-site run.

The [staging validation record](staging-validation-2026-12-02.md) contains the integrated menu journey result and the site's still-open React error. The [earlier validation](staging-validation-2026-12-01.md) records redirect, scope, and budget behavior.

## Optional technical SEO and consent checks

Add `"technical-seo"` to `auditors` for bounded metadata, canonical, structured-data, robots, and sitemap checks. These are technical observations, not a search-ranking verdict. Robots and sitemap requests use the contained broker and the same scan budget. A missing or interrupted observation is reported as `not-tested` or `scanner-error`.

Add `"responsive-extended"` to `auditors` for clipping, text overflow, overlap, hit-test obstruction, and layout-shift observations. This auditor opens a second contained browser session for each observed page and viewport, so allow enough passive request and time budget for that extra navigation. It is opt-in and unavailable in the nine-cell browser-matrix profile. Live text snippets in its geometry evidence are redacted. If the full page-load event does not arrive, DOM findings are `manual-review`; if the browser lacks a layout-shift observer, that check is `not-tested`. A controlled carousel passes these expanded checks, and a deliberately obstructed button produces a finding in fixture runs. A contained owner-site run completed with all five expanded responsive rules at `manual-review` because the second visit did not reach full load. Its geometry evidence is hash verified; no provisional result is presented as a clean pass. See the staging validation record.

Add `"privacy"` only when the staging site has known accept and reject controls and you can supply its destination policy. The consent auditor starts separate fresh browser sessions for pre-consent, reject, and accept states. It records cookie names and attributes plus destination origin, path, and query *keys*; it omits query values and cookie values. The result is a technical observation, not a legal compliance verdict. Without `privacyConsent`, all three checks report `not-tested`. Without `requiredCookieAttributes`, the cookie-attribute check reports `not-tested` even if no weak cookie was observed.

```json
{
  "auditors": ["privacy"],
  "privacyConsent": {
    "policy": {
      "allowedPreConsentOrigins": ["https://staging.example"],
      "allowedPostAcceptOrigins": ["https://staging.example"],
      "deniedAfterRejectOrigins": ["https://analytics.example"],
      "requiredCookieAttributes": { "secure": true, "sameSite": "Lax" }
    },
    "journey": {
      "acceptSelector": "#accept-consent",
      "rejectSelector": "#reject-consent",
      "settleMs": 500
    }
  }
}
```

Use these fields inside the complete staging config. Consent selectors currently require a single element ID. The live passive path rejects a secondary trigger click. Consent scans permit up to 300 requests and 20 MB when the approval explicitly covers those limits. If a site has no consent banner or known control IDs, leave this configuration absent and retain the explicit `not-tested` coverage.

For a versioned browser feature advisory, include `"compatibility"` and an explicit `webFeaturesPolicy` in the same config:

```json
{
  "auditors": ["navigation", "compatibility"],
  "webFeaturesPolicy": {
    "targetBrowsers": ["chromium", "firefox", "webkit"],
    "requireBaseline": true,
    "declaredFeatureIds": ["anchor-positioning"]
  }
}
```

List only feature IDs whose use you verified from source or CSS. The scanner does not infer feature use from minified scripts. It saves the pinned `web-features` dataset version and reports unsupported declared features as `manual-review`; a generic page error does not corroborate a specific feature failure. Missing declarations or unknown feature IDs produce `not-tested`. A passing advisory covers the declared IDs only, not every feature used by the site. The browser matrix still records actual engine results separately.

## Visual baseline candidate and review

For a one-engine, one-viewport staging config, include `"visual"` in `auditors`. With no baseline options, `scan-live` attempts a screenshot and stores a pending baseline JSON and PNG in the reported artifact directory. Its comparison remains `not-tested`; capture never approves its own image. Inspect the screenshot and the navigation result before deciding whether it is a suitable baseline. A failed capture produces `scanner-error` or `not-tested` coverage and no candidate to review.

Review is a separate local command. Use the exact pending JSON and PNG from the same run:

```powershell
node apps/cli/dist/index.js visual-baseline-review artifacts/run-ID/evidence/metrics/CANDIDATE.json --image artifacts/run-ID/evidence/screenshot/CANDIDATE.png --decision approve --actor site-owner --reason "Reviewed staging design" --output artifacts/approved-visual-baseline.json
```

Use `--decision reject` to record a rejected candidate instead. The command verifies the PNG hash, requires pending status, records actor, time, reason, and a history event, and refuses to overwrite an existing output file. Approval of a site scan does not approve a visual baseline.

To review a later capture as a revision of an approved baseline, provide both the prior baseline JSON and its matching PNG:

```powershell
node apps/cli/dist/index.js visual-baseline-review artifacts/run-NEW/evidence/metrics/CANDIDATE.json --image artifacts/run-NEW/evidence/screenshot/CANDIDATE.png --decision approve --actor site-owner --reason "Reviewed design revision" --previous artifacts/approved-visual-baseline.json --previous-image artifacts/run-OLD/evidence/screenshot/BASELINE.png --output artifacts/approved-visual-baseline-v2.json
```

The command verifies both image hashes and the prior approval history, requires matching target, scenario, state, engine, viewport, scale, locale, timezone, and rule version, and carries forward the decision history with the previous capture hash. Browser version and mask settings may change in a separately reviewed revision and remain recorded in its metadata. It writes a new file; the prior approved baseline remains available for comparison. A rejected revision records the rejection in its own output and is never promoted. This does not approve the currently pending owner-site candidate.

Only after review, compare a later contained run with `scan-live --visual-baseline artifacts/approved-visual-baseline.json --visual-image artifacts/run-ID/evidence/screenshot/CANDIDATE.png` alongside its required `--config` and `--approval`. The CLI and runner reject unapproved metadata, a changed image hash, or a different target, engine, viewport, or rule version. A browser version or other capture-setting mismatch yields `not-tested`/incomparable coverage. Pixel differences are `manual-review`, not confirmed defects.
