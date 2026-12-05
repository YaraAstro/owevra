# Owerva Worker Containers & Isolation Infrastructure

This directory contains pinned OCI Containerfiles and reference network-separation topology for Owerva workers:

- `worker-base.Containerfile` — Pinned `node:22.20.0-bookworm-slim` non-root baseline (`65532:65532`).
- `browser-worker.Containerfile` — Pinned Playwright runtime (`v1.65.1-noble`) with non-root `pwuser` and Chromium sandbox enabled.
- `security-worker.Containerfile` — Pinned non-root security worker (`OWERA_DEEPER_SCANNING_ENABLED=0` by default).
- `source-worker.Containerfile` — Pinned non-root source inspection worker designed for `--network=none` and read-only snapshot mounts.
- `compose.isolation.yaml` — Internal worker network plus broker-only external egress network.
- `compose.podman.yaml` — Rootless Podman browser override that uses Podman's default seccomp policy.

## Containment Rules

1. **No host socket or host network:** Workers never mount `/var/run/docker.sock` or `podman.sock`, and never run with `--network=host`.
2. **Network separation:** Management DB/queue services belong strictly on `mgmt_net`; workers run on `untrusted_exec_net` (or `--network=none` for `source-worker`) and communicate only via a narrow reviewed broker.
3. **Egress enforcement:** Browser workers have only an internal network. The broker alone joins `egress_net`; it validates a broker-owned registration and live approval on each request, then uses DNS/IP revalidation and a pinned socket.
4. **Read-only rootfs & bounded scratch:** Workers run with `--read-only`, dropped Linux capabilities (`--cap-drop=ALL`), `no-new-privileges`, and bounded per-job scratch storage. The browser worker adds only `SYS_CHROOT` and uses the [Playwright v1.65.1 seccomp profile](https://github.com/microsoft/playwright/blob/v1.65.1/utils/docker/seccomp_profile.json) so Chromium's namespace sandbox can start. This was verified on Docker Desktop; [Playwright's Docker guidance](https://playwright.dev/docs/docker) explains the profile.
5. **Stronger isolation notice:** Standard Linux containers share the host/VM kernel and are **not** a sufficient hostile-code sandbox on their own. If the threat model includes executing untrusted code or hostile repositories, use gVisor (`runsc`), Kata Containers, or microVM isolation (e.g., Firecracker).

## Broker job files

The broker handles one job per Compose deployment. Prepare a browser `WorkerJobPayload` using the trusted `WorkerBroker.prepareJob` path and a current `ApprovalRecord` JSON. Run `node scripts/prepare-egress-registration.mjs JOB.json LIVE_APPROVAL.json OUTPUT_DIR`. This creates `registration.json` and a random token file. Treat both as job secrets; the job directory is read-only in both broker and browser containers. Replace or remove the registration to revoke access; the broker reloads it on every request. Do not edit an existing registration in place while it is being read: write a new file and replace it atomically.

Set `OWERA_BROKER_JOB_DIR` to the absolute output directory before running Compose. The directory is mounted read-only so atomic registration replacement and revocation are visible to the broker. The broker port is not published to the host. A missing registration, mismatched token, expired or revoked approval, off-scope URL, private IP, disallowed method, or exhausted budget denies the request. The browser worker requires the broker for non-fixture jobs.

Build first with `pnpm build`, then prepare production bundles with `pnpm --filter @owerva/worker-egress-broker deploy --prod infrastructure/docker/bundles/egress-broker` and `pnpm --filter @owerva/worker-browser deploy --prod infrastructure/docker/bundles/browser-worker`. Remove the old bundle directories before repeating these commands. Rebuild both images when shared schemas change; a stale broker rejects new auditor names at job registration. Build images with `podman compose -f infrastructure/docker/compose.isolation.yaml build broker browser-worker`. Run broker and browser only with a real authorized staging job; the browser container is a one-job process and exits after writing its result envelope. Verify a container attached only to the internal network cannot reach a public IP, while the broker can.

On the verified rootless Windows/WSL2 Podman runtime, add `-f infrastructure/docker/compose.podman.yaml` to Podman Compose commands. The base file's Docker-oriented custom seccomp profile prevents Node startup in that runtime; the override retains `no-new-privileges` and uses Podman's default seccomp profile. The Podman browser and broker path was tested with equivalent explicit `podman run` flags; the combined Compose deployment has passed configuration validation but has not been run end to end.

The current one-job Compose reference returns the result envelope on stdout. Its evidence store defaults to temporary scratch and is cleaned up when the worker exits, so artifact metadata in the envelope is not a durable artifact. A production dispatcher must provide a dedicated persisted artifacts root and collect the files before considering evidence complete.
