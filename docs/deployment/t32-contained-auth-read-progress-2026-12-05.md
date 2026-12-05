# T32 contained authenticated read progress, 2026-12-05

## Implemented path

`scan-auth-read` accepts a bounded staging config, a current `authenticated-read` ApprovalRecord, an approved account reference, login and protected paths, and a local credential file. The credential file is mounted into the browser worker only; it is absent from the broker registration, CLI arguments, report, and saved evidence. The browser worker uses a fresh context without screenshots, tracing, or storage-state export. The broker permits one approved Supabase password-login POST per job and rejects other POST paths and replays. The body is limited to email, password, and the installed Supabase client's empty `gotrue_meta_security` object. The CLI projects only validated path/status/decision fields from worker output.

Before creating containers, the CLI now requires exactly one scoped HTTPS Supabase auth origin and checks the approval for both its CORS OPTIONS preflight and password POST, including the account reference. A missing auth origin or method fails before a live request.

The anonymous path check fetches each protected URL through the broker and verifies a redirect to the specified login path. This avoids Chromium's failure to follow a broker-fulfilled 307 in the first attempt. The authenticated path enters the credential in the form and attempts read-only GETs of the protected routes. GET transport resets receive at most one additional DNS/IP-checked attempt, which consumes another request from the job budget. POST is never retried.

Focused broker, browser route, and output-boundary tests passed: 16 tests in three files. The CLI, broker, and browser worker TypeScript builds passed. The local Podman broker and browser images were rebuilt after the initial implementation; the latest Supabase-body and output changes still require fresh images before a final live run.

A later full workspace build passed (26 projects). The full local suite had 115 passing and 49 failing tests across browser-dependent fixture suites. The default sandbox Playwright cache has no browsers; pointing Playwright at the installed local cache resolves binary discovery, but Chromium with this project's required `chromiumSandbox: true` exits during launch on this Windows runner. A direct launch without that flag works, while a direct launch with it exits before page creation. The browser fixture failures therefore do not verify the new code either way. The 16 focused tests still pass; the browser-heavy suite needs a Linux or contained runner with the sandbox enabled.

## Contained staging observations

The owner authorized use of the supplied admin credential in chat. A short-lived owner staging approval allowed the Elandro origin, its observed Supabase origin, GET/OPTIONS/one password POST, 100 total requests, 10 MB, and 180 seconds. The local credential file was deleted after each attempted run and did not enter Git or the scan artifacts. Each job removed its temporary broker/browser containers and networks.

The anonymous broker checks reached the expected `/admin/login` redirects. The browser login page loaded, but the form did not navigate after submit. Diagnostics found no auth POST attempt. At 10 requests/second the broker denied a burst of login-page assets. Raising only the per-second ceiling to 100 exposed intermittent socket hangups while fetching first-party Next.js JavaScript chunks; several script requests were blocked, leaving the login page without its submit behavior. The broker now has a tested, budget-counted single GET retry, but the next live run was **not executed**: automatic approval review returned a usage-limit failure. This was a review-service failure, not a security finding or a rejected authorization decision.

Read-only source inspection of the installed Supabase Auth client found that `signInWithPassword` sends `gotrue_meta_security: {}` with email and password. The broker's earlier two-field JSON check would have rejected that real request. The narrow validator and fixture test now accept the empty object and reject a nonempty metadata object. This correction has not yet been exercised against the live site.

## Completion status

T32 is **incomplete**. A contained authenticated sign-in and protected-route access matrix have not passed. When automatic approval review is available, rebuild the local broker and browser images from the updated bundles, create a fresh short-lived approval, and rerun the bounded command. Record only validated decisions and confirm the temporary credential file and job resources are removed. The site's single admin role does not prove cross-role denial, ownership rules, or session expiry. Synthetic write checks still require disposable data and separate authorization with cleanup.

For an owner-operated retry while agent-side Podman approval is unavailable, run `.\scripts\run-t32-auth-read.ps1` in PowerShell from the repository root. The script builds the current workspace and images, creates a fresh one-hour approval, prompts for the admin password with hidden input, runs the bounded read check, and deletes the credential file in `finally`. Share only its final JSON or error output, never the password. A successful exit still needs its reported anonymous redirects and authenticated 200 results inspected before T32 can be checked off.

This T32 work does not close the other T13–T32 gaps: optional contained TLS validation, broader T20–T21 scenarios and manual screen-reader review, and T23 consent/policy coverage remain on the [gap list](../prior-ticket-gap-report.md). The owner-requested ZAP **2.17.1** passive image was verified separately in the [T31 record](./t31-contained-passive-validation-2026-12-04.md).
