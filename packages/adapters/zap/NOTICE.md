# Third-Party Scanner Notices for `@owerva/adapter-zap`

`@owerva/adapter-zap` invokes external, reviewed scanner binaries/containers as separate processes and never rewrites scanner engines inside Owerva.

## 1. OWASP Zed Attack Proxy (ZAP)

- **Tool:** OWASP ZAP (Zed Attack Proxy) — Automation Framework
- **Pinned Version:** `2.17.1`
- **Pinned OCI Image:** `ghcr.io/zaproxy/zaproxy:2.17.1`
- **License:** `Apache-2.0` (Apache License, Version 2.0)
- **Upstream Source:** <https://www.zaproxy.org/> / <https://github.com/zaproxy/zaproxy>
- **Automation Framework Docs:** <https://www.zaproxy.org/docs/automate/automation-framework/>

## 2. testssl.sh (Optional TLS Diagnostics)

- **Tool:** `testssl.sh`
- **Pinned Version:** `3.2.0`
- **Pinned OCI Image:** `docker.io/drwetter/testssl.sh:3.2.0`
- **License:** `GPL-2.0-only` (GNU General Public License v2.0)
- **Upstream Source:** <https://github.com/testssl/testssl.sh>
- **Attribution Notice:** Per GPLv2 and the `testssl.sh` project terms, any public-facing or hosted diagnostic output incorporating `testssl.sh` retains attribution to `testssl.sh` (<https://github.com/testssl/testssl.sh>).
