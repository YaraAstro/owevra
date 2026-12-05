# T32 anonymous admin validation, 2026-12-05

## Scope

The site owner authorized passive checks of `https://elandrofurntiture.netlify.app/` in chat, under `CHAT-2026-12-02-ELANDRO-PASSIVE`. A short-lived local approval limited this run to GET, one page, 100 requests, 10 MB, and 120 seconds. The selected route was `/admin`; the run used the rootless Podman browser worker and egress broker. No login or write was attempted.

## Result

The contained run saved `artifacts/run-2026-12-05T09-02-26-516Z-d609d1b5` and a CLI report at `artifacts/t32-anon-admin-repeat-report.json`. Its manifest is completed; all three evidence files exist and match their recorded SHA-256 hashes. The requested `/admin` route ended at `/admin/login` with HTTP 200 and an observed load event. Navigation and compatibility navigation parity passed. There were no page exceptions and no findings.

Eight page resources were blocked by scan scope or transport policy. Chromium reported eight corresponding `ERR_BLOCKED_BY_CLIENT.Inspector` console messages. The browser now records the blocked requests and labels scanner-origin console errors; the compatibility rule excludes those messages from site failures and reports console coverage as `not-tested`. The CLI returned exit 3 for incomplete coverage. This does not establish that the site has no console errors when all resources are available. The web-features rule was also `not-tested` because no feature IDs and target-browser policy were supplied.

Earlier anonymous direct GET checks of `/admin`, `/admin/dashboard`, `/admin/products`, and `/admin/orders` returned HTTP 307 to `/admin/login`. Those responses and this rendered page establish only anonymous routing behavior.

## Browser sign-in observation

The owner explicitly authorized use of the existing admin credential supplied in chat. In an ordinary browser session, the login form accepted it and opened `/admin`. The site displayed the protected studio overview and a Products navigation link. Selecting Products opened `/admin/products` and displayed its Products heading. Sign out returned to `/admin/login`. No form content or site data was changed. The password was not copied into this repository, an approval record, or a saved scan artifact. This browser observation was outside the contained worker and is not a completed T32 authorization matrix run.

## Remaining T32 validation

The owner reported one admin role. An adjacent Elandro source checkout shows that the login component calls Supabase `signInWithPassword`, checks `store_admins` membership, and then navigates to `/admin`; the server proxy redirects unauthenticated `/admin/*` traffic to `/admin/login`, and the admin page also calls `requireAdmin`. The contained T32 implementation therefore needs a narrowly approved auth POST to the actual Supabase origin, a way to inject credentials without placing them in the job payload, command line, HAR, or evidence, and a read-only post-login journey to `/admin` and `/admin/products`. The current passive live route and broker allow GET, HEAD, and OPTIONS only, so the browser observation cannot be reproduced through them yet. Verify the deployed auth endpoint and origin before granting a scoped POST. The browser observation establishes the routes, but not server-side authorization across roles, session expiry, or owner-specific data access. Any synthetic write needs separate scope and cleanup approval. Because the credential appeared in chat, the owner should rotate it after testing.
