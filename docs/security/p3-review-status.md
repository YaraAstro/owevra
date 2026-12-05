# P3 Security Review & Enablement Gate (T30–T33)

**Current Posture:** Independent review remains pending. A time-limited owner approval can authorize v1 staging verification through the approval API, subject to the existing scope, containment, credential, and budget checks. The CLI's separate `scan-hosted` command permits a bounded, unauthenticated HTTPS `HEAD` check or optional same-origin static HTML crawl; it does not invoke the browser or external scanners.

## Mandatory Independent Review Gate

Per the P3 security specification, high-impact features remain **disabled by default** until an independent senior security reviewer provides written approval covering:

1. `ApprovalRecord` enforcement, immutable per-job `ApprovalSnapshot`, and live expiry/revocation checks (`packages/schema/src/approval.ts`, `packages/scope/src/approval.ts`).
2. Secret boundary controls, short-lived credential leases, absence of payload/CLI/log secrets, and accidental-leak quarantine + automatic credential revocation (`packages/core/src/secrets.ts`, `packages/evidence/src/store.ts`).
3. Worker containment boundaries (`workers/browser`, `workers/security`, `workers/source`, `packages/core/src/worker-contract.ts`, `infrastructure/docker/*`), including browser and external scanner egress enforcement.
4. Podman runtime verification (`docs/deployment/compatibility.md`), including switching `podman-machine-default` or production Linux hosts to verified rootless mode (`security.rootless: true`).

## Temporary v1 Owner Approval

For owner-controlled **staging only**, an `ApprovalRecord` may carry `temporaryOwnerApproval` while `reviewer.status` remains `pending`. It must name the owner, link to a written authorization, give a reason, list approved modes, explicitly approve external egress, and expire within 60 days and before the parent approval. The parent record must use `written-authorization`, `change-ticket`, or `signed-sow` as its permission basis. A rejected reviewer decision cannot be overridden.

Example fields within the record (use real owner and authorization references, never credentials):

```json
{
  "reviewer": {
    "reviewerId": "pending-independent-review",
    "status": "pending",
    "approvedModes": [],
    "approvedEgress": false
  },
  "temporaryOwnerApproval": {
    "ownerId": "project-owner",
    "writtenApprovalRef": "V1-STAGING-DECISION-001",
    "approvedAt": "2026-11-30T00:00:00.000Z",
    "expiresAt": "2027-01-29T00:00:00.000Z",
    "approvedModes": ["passive", "authenticated-read"],
    "approvedEgress": true,
    "reason": "Verify v1 against owner-controlled staging"
  }
}
```

This defers independent review; it does not mark it complete. Existing origin/path allowlists, request limits, expiry/revocation checks, credential leases, synthetic write cleanup, `deeperScanningEnabled` for high-impact modes, and `allowNonFixtureModes` for staging still apply. The full CLI `scan` remains fixture-only until browser egress containment is implemented and verified. Remove the `temporaryOwnerApproval` schema and evaluation path before v2 release, then complete independent review before enabling v2 production or external scanning.

## Sign-off Status

| Gate Item                            | Automated Lab Tests                                                                                                                       | Independent Reviewer Sign-off |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| T30 ApprovalRecord & Snapshot        | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Secret Boundaries & Quarantine   | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Worker Contract & Containment    | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Rootless Podman Verification     | Rootless `podman-machine-default` (`rootless: true`) verified                                                                             | `PENDING_INDEPENDENT_REVIEW`  |
| T31 ZAP & `testssl.sh` Integration   | Passive fixture-only adapter & worker verified (`docs/security/zap-integration.md`)                                                       | `PENDING_INDEPENDENT_REVIEW`  |
| T32 Role, Tenant & Workflow Rules    | Synthetic `fixtures/auth-app` & `authorization.ts` verified; ELANDRO/POBEMA staging gated (`docs/security/asvs-access-control-review.md`) | `PENDING_INDEPENDENT_REVIEW`  |
| T31–T33 Active / Full External Modes | Disabled by default (`deeperScanningEnabled: false`, `allowNonFixtureModes: false`); bounded `scan-hosted` HTTP checks are separate       | `PENDING_INDEPENDENT_REVIEW`  |
