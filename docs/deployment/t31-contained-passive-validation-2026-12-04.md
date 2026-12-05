# T31 contained passive ZAP validation, 2026-12-04

**Historical run:** the initial result used the former 2.16.1 pin. The owner requested ZAP 2.17.1 on 2026-12-05; its completed follow-up validation appears below.

## Scope and authorization

The site owner requested passive validation of `https://elandrofurntiture.netlify.app/` in this chat. The one-hour local record `artifacts/t31-passive-zap-approval.json` cites `CHAT-2026-12-02-ELANDRO-PASSIVE`, permits GET only, one page, five requests, 2 MB, 120 seconds, and uses the temporary owner staging decision while independent review is pending. The config is `artifacts/t31-passive-zap-config.json`. No authenticated action or active scan was authorized for this run.

## Implemented path

`scan-zap-passive` launches a rootless internal-network browser worker and a broker with the only external network attachment. The worker records approved GET responses into a bounded HAR, and the CLI verifies its SHA-256 and entry/byte counts. The broker and temporary networks are removed before ZAP starts. ZAP then imports the recording with `--network=none`, no host socket, a read-only root, non-root UID, limited memory, CPU, PIDs, scratch space, and time. Active scanning is omitted from this command and remains outside its coverage. The command checks that all three local images are cached before starting the capture.

## Evidence and outcome

- `pnpm build` passed. Focused HAR capture and ZAP adapter tests passed: 2 files, 9 tests. Focused ESLint and typechecks passed.
- A later full suite run initially failed browser launch in the restricted sandbox. With the host Playwright cache and normal browser process permissions, 153/156 tests passed; the three remaining CLI/Lighthouse failures traced to an incomplete local `jpeg-js` install. Reinstalling the locked pnpm tree restored its missing `index.js`. The complete post-repair suite passed **34 files, 156 tests**. These were local dependency/runtime issues.
- A rootless Podman `--network none` UID 1000 mount probe read and wrote the scanner scratch directory successfully.
- The first one-page attempt produced `artifacts/zap-passive-bde8a5ceb3.json`: one HAR entry, 103,013 bytes, SHA-256 `8083e7962418fdc3e2f62ccfa75979cb9168dc4710f5a29210e216d1fda0e4ae`. The CLI verified the recorded file against these values before deleting scratch.
- The scanner result was **not-tested / TIMEOUT** after 120 seconds because the pinned `ghcr.io/zaproxy/zaproxy:2.16.1` image was not cached and Podman was still pulling it. The artifact has zero ZAP report evidence. No scanner finding or clean scan can be inferred.
- After timeout, Podman had no remaining scan containers or `ow_zap_` networks. The raw HAR was removed with the temporary scratch directory.
- A repeat with the updated CLI stopped at image preflight with exit 2 and `Required contained worker image is not cached`, before another target request.

## Work remaining after the initial run

Pull the pinned ZAP image, rerun the same bounded command with a fresh approval record, inspect the generated report and evidence, and verify import/passive-scan behavior in the actual pinned image. Then decide separately how the optional TLS scanner can run through a contained network path; the existing testssl adapter remains fixture-tested only. Active scanning still requires its own authorization and containment validation.

## Follow-up with owner-requested ZAP 2.17.1, 2026-12-05

The owner requested the 2.17.1 image. Its official GHCR tag was verified and pulled into rootless Podman; the local amd64 image digest was `sha256:5ca82326d46caeb263d64ace43af453219ba1c86375017d079b315680e24e2d7`. The adapter metadata, notice, and pin test now use 2.17.1. The focused adapter build and eight tests passed.

The first 2.17.1 attempt captured one GET but ZAP exited before analysis because its home path was not writable under the read-only container. A network-none probe showed that ZAP needed writable ephemeral home space. A 512 MB tmpfs at `/home/zap/.ZAP`, with the image still read-only and UID 1000, allowed ZAP to initialize under the 1 GB container memory cap. The invocation now supplies that bounded mount.

The repeat `scan-zap-passive` run completed and saved `artifacts/zap-passive-46ef53f938.json`. It recorded one brokered GET (103,013 bytes, HAR SHA-256 `1a6434637b4a59c6f3aaf1da0f153c7e27a78618e3f957c44fdc5eda20c038b7`), removed the broker and temporary networks, then imported the HAR with ZAP under `--network=none`. The report identifies ZAP 2.17.1 and contains two normalized automated alerts: `OWERVA-ZAP-10038` (missing CSP header, medium) and `OWERVA-ZAP-10050` (retrieved from cache, informational). Both are **unverified scanner observations**; no exploitability claim follows. The one saved sanitized network-log evidence item has a matching SHA-256 (`c3999d24b7b908a9f01ef2e6953aef055f9948569bf15f1106fe72f22425799a`). The report did not contain the credential previously shared in chat. `cleanupCompleted` was true; no `ow_zap_` networks or `owerva-zap` containers remained.

This closes the bounded live passive ZAP validation. It does not validate active scanning, authenticated ZAP coverage, or optional testssl.sh TLS diagnostics. Those paths remain separate gates.

The remaining TLS gate is structural: `buildTestsslInvocationSpec` starts testssl in a container attached to a named network and passes a hostname to the scanner. `runTestsslAudit` checks the hostname's resolved addresses before launch, but the scanner later performs its own DNS lookup and opens raw TLS sockets. The existing HTTP egress broker cannot mediate those probes, so the preflight check alone does not establish pinned, approved egress for testssl. A live TLS run needs a separately contained raw TLS path that enforces destination and byte/time limits at the actual connection boundary, followed by a rootless Podman validation. Do not interpret the fixture-tested adapter as that proof.

The pinned testssl 3.2.0 command supports an experimental `--proxy host:port` HTTP proxy path ([testssl documentation](https://testssl.sh/)). A possible implementation is a separate, TLS-only job-bound CONNECT broker instance, with an exact approved host:port, broker-owned DNS/IP pinning for each connection, connection and byte/time ceilings, and no external route in the testssl container. The existing browser egress broker explicitly destroys CONNECT sockets and should keep doing so; its HTTP-only contract must not be widened by the TLS integration. Proxy mode must be tested against the pinned image and report checks it cannot perform as `not-tested`; testssl documents that some diagnostics, including OCSP phone-out, do not work through its proxy path. Merely adding `--proxy` to the invocation without the contained CONNECT endpoint is insufficient.

The invocation builder now accepts an optional proxy only when its address follows the job-local `owerva-tls-broker-…:8444` form, and its focused ZAP/testssl adapter suite passes (8 tests). This prepares the scanner command but does not create that broker, prove the container network is internal, or validate any live TLS result. Until those gates pass, do not use proxy mode as evidence of contained TLS coverage.

A separate TLS-only CONNECT broker module and entrypoint now exist. They check the current job approval and exact HTTPS authority, reject mixed private DNS answers, dial a validated numeric address, and cap concurrent/total connections, bytes, idle time, and job duration. Two synthetic socket tests pass for allowed tunneling and rejected authority/private DNS. The scanner dispatcher still does not create a private network or start this service, and no pinned-image or live target probe has passed. This is implementation progress, not completed TLS containment.

## T32 context

The owner supplied an admin login URL. Anonymous GET requests to `/admin`, `/admin/dashboard`, `/admin/products`, and `/admin/orders` each returned HTTP 307 to `/admin/login`; the login page returned HTTP 200. These are anonymous observations only. Authenticated role behavior and disposable writes remain unverified. A password posted in chat was not used or saved; the owner was asked to rotate it and prepare a disposable test credential outside chat.
