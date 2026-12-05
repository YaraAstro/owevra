# Container Runtime & Isolation Compatibility Matrix

This document records **actually tested** Podman runtime capabilities, limitations, and isolation paths for Owerva workers (`T30`).

## Tested Development Environment

- **Host OS:** Windows (`windows/amd64`) with WSL2
- **Podman Client:** `6.2.0` (`windows/amd64`)
- **Podman Server / Machine:** `podman-machine-default` (`wsl`, Fedora `45` `podman-machine-os`, Podman `6.2.1`, `8` CPUs, `2 GiB` RAM, `100 GiB` disk, `UserModeNetworking: true`)
- **Linux Kernel (WSL2):** `6.18.58.1-microsoft-standard-WSL2`
- **OCI Runtime:** `crun 1.31` (`cgroupVersion: v2`, `cgroupManager: systemd`)
- **Network Stack:** `netavark 2.1.0` + `aardvark-dns 2.1.0` + `pasta`
- **MAC / Seccomp:** `seccompEnabled: true` (`/usr/share/containers/seccomp.json`); `apparmorEnabled: false`; `selinuxEnabled: false`

## Observed Runtime Mode (`Rootless` Verified)

- After switching via `podman machine set --rootful=false`, `podman info` observed:
  - `security.rootless: true`
  - `remoteSocket.path: unix:///run/user/1000/podman/podman.sock`
  - `store.graphRoot: /home/user/.local/share/containers/storage`
  - `host.idMappings`: `uidmap` and `gidmap` active (`container_id 0 -> host_id 1000`, `1 -> 524288` size `1000000`)
  - `ociRuntime`: `crun 1.31` (`/run/user/1000/crun`), `cgroupVersion: v2`, `networkBackend: netavark 2.1.0`, `rootlessNetworkCmd: pasta`
- Note: Deeper/active scanning (`deeperScanningEnabled`) remains disabled by default. The temporary v1 staging owner approval is documented in `docs/security/p3-review-status.md`; worker containment remains a separate prerequisite.

## Observed Isolation & Policy Test Results

All probes below were executed directly against `podman-machine-default` using `docker.io/library/alpine:3.21`:

| Feature / Flag                            | Tested Command / Option                                          | Observed Result                                                                                  | Status         |
| ----------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | -------------- |
| Non-root user execution                   | `--user=65532:65532`                                             | `uid=65532(65532) gid=65532(65532)`                                                              | Verified       |
| Capability drop                           | `--cap-drop=ALL`                                                 | `CapEff: 0000000000000000`                                                                       | Verified       |
| No privilege escalation                   | `--security-opt=no-new-privileges:true`                          | Enforced by `crun` with zero capabilities                                                        | Verified       |
| Read-only rootfs                          | `--read-only`                                                    | `touch /ro-fail` -> `Read-only file system`                                                      | Verified       |
| Bounded non-exec `/tmp`                   | `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=4m`                    | Executing `/tmp/t.sh` -> `Permission denied`; writing `8 MiB` -> `No space left on device`       | Verified       |
| Network disabled (`source`)               | `--network=none`                                                 | `wget http://1.1.1.1` -> `Network unreachable`                                                   | Verified       |
| Internal isolated bridge                  | `podman network create --internal ow_test_internal` (`netavark`) | `wget http://1.1.1.1` -> `Network unreachable`                                                   | Verified       |
| PID ceiling (`cgroup v2`)                 | `--pids-limit=8`                                                 | Forking 10 children -> `sh: can't fork: Resource temporarily unavailable`                        | Verified       |
| CPU & memory limits                       | `--cpus=0.5 --memory=32m --memory-swap=32m`                      | Accepted and enforced by `systemd` / `crun` `cgroup v2`                                          | Verified       |
| Rootless daemon mode                      | `podman info` (`security.rootless`)                              | `security.rootless: true` with `uidmap`/`gidmap` (`1000`, `524288:1000000`)                      | Verified       |
| Docker Compose (`compose.isolation.yaml`) | Static reference topology                                        | Not executed directly via `podman-compose` in this session; `podman run` flags verified directly | Reference only |

## Podman vs Docker Differences Recorded

1. **No Docker daemon socket:** Owerva workers never mount `/var/run/docker.sock` or `podman.sock`. `buildWorkerContainerSpec` in `packages/core/src/worker-contract.ts` generates argument arrays directly without shell interpolation.
2. **`netavark` `--internal` bridges:** Creating an isolated network via `podman network create --internal` blocks external routing at the `netavark` bridge without relying on Docker-only `iptables` assumptions.
3. **`podman machine ssh` on Windows:** Host-side SSH key ACLs may block `podman machine ssh`; standard `podman` CLI commands over the Windows named pipe (`\\.\pipe\podman-machine-default`) work without SSH.
4. **Hostile-code caveat:** Standard OCI containers share the Linux/WSL2 VM kernel (`6.18.58.1-microsoft-standard-WSL2`). If executing untrusted third-party build scripts or hostile code, use stronger isolation (gVisor `runsc`, Kata Containers, or Firecracker microVMs).

## T30 Internal Network Lab (2026-12-01)

The owner ran these checks on `podman-machine-default` using the locally loaded `docker.io/library/alpine:3.21` image:

| Check                                                                | Observed result                           |
| -------------------------------------------------------------------- | ----------------------------------------- |
| `podman network inspect ow_t30_lab --format '{{.Internal}}'`         | `true`                                    |
| Direct `wget -T 5 -O /dev/null http://1.1.1.1` from `ow_t30_lab`     | `Network unreachable`, exit code `1`      |
| `podman network inspect ow_t30_lab --format '{{.DNSEnabled}}'`       | `true`                                    |
| `ping -c 1 -W 3 ow_t30_peer` from a second container on `ow_t30_lab` | 1 packet received, 0% loss, exit code `0` |

This verifies one temporary internal bridge's external block and peer reachability. It does not verify the deployment Compose topology, a real egress broker, or browser/scanner containment.

## Docker Desktop T30 broker smoke (2026-12-01)

After the Podman lab, Docker Desktop 29.9.3 built the broker and Playwright browser worker images from local `pnpm deploy --prod` bundles. The Compose file passed `docker compose config --quiet`. A passive staging job on the owner-provided `https://elandrofurntiture.netlify.app/` loaded a Chromium page through the broker with `worker.browser.navigation: passed`. Chromium used the version-pinned seccomp profile, a non-root user, and only the `SYS_CHROOT` capability needed to start its namespace sandbox.

The deployed internal-network checks observed:

| Check                                                       | Observed result                                                       |
| ----------------------------------------------------------- | --------------------------------------------------------------------- |
| Direct `wget` to `1.1.1.1` from `docker_untrusted_exec_net` | `Network unreachable`, exit code `1`                                  |
| Wrong broker token                                          | HTTP `403`                                                            |
| Off-scope origin                                            | HTTP `403`                                                            |
| Metadata address `169.254.169.254`                          | HTTP `403`                                                            |
| Broker stopped while browser worker ran                     | Navigation `not-tested` with `EAI_AGAIN broker`; worker exit code `1` |

The browser and broker containers and their Compose networks were removed after the checks. The built images remain cached. These results cover one Docker Desktop deployment and a passive job; they do not prove Podman Compose portability, active scanner containment, or persistent evidence collection.

## Rootless Podman broker check (2026-12-01)

`podman info --format '{{.Host.Security.Rootless}}'` returned `true`. `podman compose -f infrastructure/docker/compose.isolation.yaml config --quiet` passed with a configuration-only job directory. The first broker build failed because cached Docker Hub credentials were rejected. The owner then pulled `docker.io/library/node:22.20.0-bookworm-slim` with a temporary empty auth file; `podman image exists` returned `0`. Both the broker and `mcr.microsoft.com/playwright:v1.65.1-noble` browser worker images then built with `podman build --pull=never`.

For the deployed probe, a one-hour passive staging registration was generated using `WorkerBroker.prepareJob` and `prepare-egress-registration.mjs`, with `reviewer.status: pending` and the documented v1 temporary owner decision. The broker ran non-root (`65532:65532`), read-only, with all capabilities dropped. It joined `ow_t30_broker_verify` (internal) and `ow_t30_egress_verify` (outward). The browser worker joined **only** the internal network, ran as `pwuser` with `SYS_CHROOT`, read-only root, `no-new-privileges`, CPU/memory/PID ceilings, and bounded tmpfs mounts. `podman inspect` showed both broker network attachments.

Commands used for the network and image checks (the short-lived registration directory and probe script were removed afterward):

```powershell
podman network create --internal ow_t30_broker_verify
podman network create ow_t30_egress_verify
podman network inspect ow_t30_broker_verify --format '{{.Internal}} {{.DNSEnabled}}'
podman build --pull=never -f infrastructure/docker/egress-broker.Containerfile -t owerva-egress-broker:local .
podman build --pull=never -f infrastructure/docker/browser-worker.Containerfile -t owerva-browser-worker:local .
podman network connect ow_t30_egress_verify ow_t30_broker
podman inspect ow_t30_broker --format '{{json .NetworkSettings.Networks}}'
```

The broker was launched with `podman run -d --network ow_t30_broker_verify --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true` and a read-only registration bind mount. The browser job used `podman run --rm --network ow_t30_broker_verify --read-only --user pwuser --cap-drop ALL --cap-add SYS_CHROOT --security-opt no-new-privileges:true --cpus 1 --memory 1024m --pids-limit 256`, bounded `/tmp` and `/scratch` tmpfs mounts, the same read-only registration mount, and the three `OWERA_EGRESS_BROKER`, `OWERA_BROKER_TOKEN_FILE`, and `OWERA_BROWSER_JOB_FILE` environment variables. The raw-network probe used the browser image with `--entrypoint node` on that same internal network; it did not use Playwright routing.

| Probe from the internal network                                                                   | Observed result                                                        |
| ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Approved `https://elandrofurntiture.netlify.app/` through broker                                  | Broker HTTP `200`, target HTTP `200`                                   |
| Real Chromium passive navigation through broker                                                   | `worker.browser.navigation: passed`, worker exit `0`                   |
| Wrong token, off-scope origin, loopback, and metadata through broker                              | HTTP `403` for each                                                    |
| `CONNECT` method through broker                                                                   | HTTP `403`                                                             |
| Raw WebSocket upgrade to broker, bypassing Playwright                                             | Socket closed without HTTP `101`                                       |
| Direct TCP from browser image to public `1.1.1.1`, private `10.0.0.1`, metadata `169.254.169.254` | `ENETUNREACH` for each                                                 |
| Direct UDP STUN-style attempt from browser image to `1.1.1.1:3478`                                | `ENETUNREACH`                                                          |
| Browser navigation with broker stopped                                                            | `not-tested` (`ENOTFOUND` broker), worker exit `1`; no direct fallback |

The raw TCP, UDP, and WebSocket probes were run with `node` as the browser image entrypoint, so they bypassed Playwright interception. The broker's local regression test also verifies raw HTTP `CONNECT` and WebSocket upgrade rejection.

**Podman seccomp compatibility:** The repository's custom `infrastructure/docker/seccomp_profile.json` caused Node to abort at startup (`uv_thread_create` assertion) under this rootless Podman runtime, even without CPU/memory/PID ceilings. The same non-root image started with Podman's default seccomp profile, and the bounded Chromium job passed with that profile. `infrastructure/docker/compose.podman.yaml` now replaces the Docker-oriented profile with Podman's default while retaining `no-new-privileges`; `podman compose -f infrastructure/docker/compose.isolation.yaml -f infrastructure/docker/compose.podman.yaml config --quiet` passed, and the effective browser `security_opt` contained only `no-new-privileges:true`. This test used explicit `podman run` flags; it does not claim the combined Compose deployment has been run end to end.

These results establish a working passive browser/broker path and tested network denial on this Podman machine. They do not establish active scanner containment, every browser side channel, DNS-rebinding behavior in a deployed network, or durable evidence retention. The one-job worker wrote its result envelope to stdout; its evidence artifact was temporary.

## Repeatable rootless worker probe (2026-12-01)

`node scripts/verify-t30-podman.mjs` creates a temporary internal Podman network and a non-root internal peer, runs `scripts/t30-network-probe.mjs` in the cached browser worker image with its normal resource and sandbox flags, then removes both resources. The probe bypasses Playwright route interception for raw TCP and UDP checks. It also launches Chromium and attempts a browser WebSocket and WebRTC STUN exchange. The saved output is `artifacts/t30-podman-report.json`.

| Path                              | Result                                  |
| --------------------------------- | --------------------------------------- |
| Internal peer TCP                 | `connected`                             |
| Public `1.1.1.1:80` TCP           | `ENETUNREACH`                           |
| Private `10.0.0.1:80` TCP         | `ENETUNREACH`                           |
| Metadata `169.254.169.254:80` TCP | `ENETUNREACH`                           |
| Public `1.1.1.1:3478` UDP         | `ENETUNREACH`                           |
| Public `2606:4700:4700::1111:80` IPv6 TCP | `ENETUNREACH`                 |
| External `example.com` DNS lookup | `ENOTFOUND`                            |
| Chromium WebSocket to public IP   | `blocked`                               |
| Chromium WebRTC STUN              | No server-reflexive or relay candidates |

The script passed again on 2026-12-02 after adding external DNS and IPv6 checks. Both production `pnpm deploy --prod` bundle commands also completed locally; the browser bundle contained the pinned Playwright module and built worker entrypoint expected by the image. The Linux CI workflow is configured to build the images and run the same check; that job has not yet executed remotely. A broker regression test changes DNS from a public address to a metadata address between two same-origin requests and confirms that the second request is denied before transport. These observations cover the probed destinations and channels, not every possible browser or kernel escape. The separate `scan-live` path already persists its manifest, results, ledger, and screenshot outside temporary worker scratch; the older one-job Compose reference still does not persist them.

On 2026-12-03, the probe was repeated against the rebuilt browser image. `artifacts/t30-podman-current-report-2026-12-03.json` passed the existing direct TCP, UDP, IPv6, DNS, WebSocket, and WebRTC checks. The probe was then expanded to use Chromium `fetch` in `no-cors` mode against both `http://1.1.1.1/` and `http://example.com/`. `artifacts/t30-podman-browser-fetch-report-2026-12-03.json` passed: both browser fetches rejected with `TypeError`; direct public/private/metadata TCP, public UDP/IPv6, and external DNS remained blocked, while an internal peer remained reachable. This tests browser fetch outside the application request route as well as raw sockets. The remote CI job has still not run on this local revision.

## Combined Podman Compose deployment (2026-12-02)

`node scripts/verify-t30-compose.mjs artifacts/validation-contact-config-2026-12-02.json artifacts/validation-owner-approval-refresh-2026-12-02.json` passed twice with the existing one-hour passive staging approval while it was valid. The script uses Docker Compose v5.7.1 against the **Podman named pipe** (`DOCKER_HOST=npipe:////./pipe/podman-machine-default`) and the combined `compose.isolation.yaml` plus `compose.podman.yaml` configuration. It pins the two already built local images in a temporary override, starts the broker, runs the browser worker once, and brings the project down. `podman info` confirmed rootless mode. This is an actual Podman-backed Compose deployment, not a configuration-only check.

The broker had exactly two networks: `egress_net` and `untrusted_exec_net`. The effective browser-worker service had only `untrusted_exec_net`, and `podman network inspect` marked that network internal. A raw Node TCP connection from the browser image to public `1.1.1.1:80` failed. The approved Chromium browser job completed with `worker.browser.navigation: passed` against the owner's `/contact` staging page. A subsequent `podman ps -a` and network listing found no project containers or networks. The temporary registration and token directory was removed. The verifier retains no persistent worker evidence; `scan-live` provides that separately.

This closes the earlier **combined Compose runtime** gap. The remote Linux CI run and remaining browser side channels are still open T30 checks.

The combined check was repeated on 2026-12-03 after rebuilding both images for the expanded auditor schema. The first attempt exited while Compose was creating the one-job browser container; the verifier's error initially omitted stdout, so its exact cause was not retained. The verifier now includes bounded stdout and stderr on failure. A rerun with the same current images and one-hour passive approval passed: rootless Podman, two broker networks, one internal worker network, direct public TCP denial, completed browser job, and passed navigation. Its output is `artifacts/t30-compose-current-retry-report-2026-12-03.json`. The first attempt is retained as a failed run, not counted as passing evidence.

## Deployed DNS rebinding probe (2026-12-02)

`node scripts/verify-t30-dns-rebinding.mjs artifacts/validation-contact-config-2026-12-02.json artifacts/validation-owner-approval-refresh-2026-12-02.json` passed on the rootless Podman machine with the same valid, one-hour passive owner approval. It creates an internal worker network and outward broker network, launches the production broker and browser images, and runs a controlled UDP DNS fixture on the outward network. For this lab, both networks disable Podman's built-in DNS so the broker's normal `dns.lookup` resolves through the fixture; the browser worker reaches the broker by its internal IP. The broker's `/etc/resolv.conf` was checked to point at the fixture. Temporary containers, networks, registration, and token were removed afterward.

The fixture returned a public IPv4 address for the approved staging hostname on the first query, then `169.254.169.254` on the second. Its log showed both queries. The first broker request returned HTTP `200` with upstream `200`; after the DNS answer changed, the second returned HTTP `403` with `Address '169.254.169.254' (link-local) is forbidden in 'staging' mode`. This verifies re-resolution and denial in a deployed broker, with its normal pinned transport and actual Podman networking. It does not prove every possible DNS cache, mixed-record, or network escape case.

An earlier version of the probe left Podman's built-in DNS enabled. The fixture received no queries and both requests returned `200`; that run was invalid as a rebinding test and prompted the explicit DNS-routing assertion. A transient public upstream `socket hang up` occurred in a separate diagnostic run; the final passing run received upstream `200` before the rebind.

The deployed check was repeated on 2026-12-03 with the current rebuilt images and a fresh owner-approved passive record. `artifacts/t30-dns-current-report-2026-12-03.json` recorded first broker/upstream `200`, then broker `403` when the fixture changed the approved hostname to `169.254.169.254`; the DNS log contains both public and private A queries. This is current local Podman evidence. The remote Linux CI gate still requires a run on a published revision.

## Remote Linux CI containment gate (2026-12-03)

The `t10-t32` branch added a push trigger to the existing CI workflow. [GitHub Actions run 47092702856](https://github.com/YaraAstro/owerva/actions/runs/47092702856) completed successfully on commit `7b54deb89a3757d0e66225cba7266923e3af112d`, which includes the T22/T23/T30 checkpoint. The `ubuntu-latest` job passed frozen install, browser install, build, typecheck, lint, tests, rootless Podman install, both image builds, **Verify T30 network containment (Linux)**, and fixture scan. The `windows-latest` job passed its build, typecheck, lint, tests, and fixture scan. The Linux job uploaded `fixture-artifacts-ubuntu-latest` (artifact `15712807148`) containing `t30-podman-report.json`. The CI step's success is backed by `verify-t30-podman.mjs`, which exits nonzero unless its direct network and browser-path assertions pass. This verifies the scripted containment probe on one GitHub-hosted Linux runner; it does not establish every possible browser side channel or independent security review.

## Lighthouse Chrome in the read-only worker (2026-12-03)

The separately launched Lighthouse Chrome initially failed to create its dynamic debugging port under the read-only worker filesystem. A direct `about:blank` Chromium probe reproduced a crashpad error with the image's default home. Setting `HOME=/tmp`, `XDG_CONFIG_HOME=/tmp/.config`, and `XDG_CACHE_HOME=/tmp/.cache` inside the existing 256 MB writable tmpfs allowed the same isolated Chromium command to complete. The browser-worker Containerfile now sets those paths. A contained one-page Lighthouse run subsequently saved a raw LHR through the broker with 123 requests, no blocked Chrome requests, and no budget cancellation. The LHR's 35 network entries used the approved origin. This verifies the observed Chrome startup and brokered routing path; it does not replace the separate T30 raw-socket and side-channel probes.
