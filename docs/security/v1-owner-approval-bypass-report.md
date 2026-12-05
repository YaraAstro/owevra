# V1 staging owner approval: reviewer gate deferral report

**Status:** Implemented in code; no owner approval record has been registered and no real staging target has been tested as part of this change. Independent senior security review remains pending.

**Purpose:** Permit the project owner to verify v1 behavior against an owner-controlled staging environment while scheduling independent security review for v2. This is an explicit, limited exception to the reviewer decision gate, not a reviewer sign-off or a claim that deployment containment is complete.

## What changed

| Area            | Behavior                                                                                                                                                                                                                                                                    |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Approval schema | `ApprovalRecord` accepts an optional `temporaryOwnerApproval` with owner identity, written approval reference, decision time, expiry, approved modes, external egress decision, and reason. See [`packages/schema/src/approval.ts`](../../packages/schema/src/approval.ts). |
| Duration        | The owner decision may last **at most 60 × 24 hours** from `approvedAt`. Its expiry must also be no later than the parent `ApprovalRecord.expiresAt`. Exactly 60 days is accepted; 60 days plus one millisecond is rejected.                                                |
| Scope           | The exception is valid only for `environment: "staging"` and a parent permission basis of `written-authorization`, `change-ticket`, or `signed-sow`. The requested mode must be listed in both the parent record and the owner decision.                                    |
| Evaluation      | [`evaluateApproval`](../../packages/scope/src/approval.ts) accepts a valid independent reviewer decision **or** an unexpired staging owner decision for high-impact modes or external egress. A rejected reviewer decision still denies the request.                        |
| Call sites      | The authorization matrix and ZAP plan use the central approval decision, rather than imposing an additional reviewer-only check. See [`authorization.ts`](../../packages/auditors/security/src/authorization.ts) and [`plan.ts`](../../packages/adapters/zap/src/plan.ts).  |
| Policy record   | [`p3-review-status.md`](./p3-review-status.md) records the temporary exception while all independent reviewer sign-off entries remain `PENDING_INDEPENDENT_REVIEW`.                                                                                                         |

## Conditions that still apply

- An explicit `ApprovalRecord` or immutable `ApprovalSnapshot` must exist. Domain ownership alone is insufficient. Approval expiry, revocation, origin and path allowlists, HTTP method and mode allowlists, and request ceilings still apply.
- The temporary owner decision must be current at evaluation time, approve the requested mode, and approve external egress when the run needs it. A missing, expired, malformed, or rejected decision does not open the gate.
- High-impact requests still require `deeperScanningEnabled: true`. Staging execution still requires a scope policy with `allowNonFixtureModes: true`; neither flag is turned on by the owner decision.
- Authenticated checks still need approved test-account references and the credential broker. The ELANDRO and POBEMA matrices still require owner-supplied staging fixtures and test credentials. Synthetic writes still require their existing marking and cleanup checks.
- The full CLI `scan` command remains fixture-only. Its separate `scan-hosted` command performs a bounded, unauthenticated HTTPS `HEAD` check or optional static HTML link crawl. Browser and scanner containment remain separate work; this change does not verify that containment or make a full live-site scan available through the CLI.

## How to use the exception

1. Create a staging `ApprovalRecord` with a real written permission reference, narrowly scoped origins, paths, methods, modes, limits, and expiry. Keep `reviewer.status` as `pending`; do not fabricate reviewer sign-off.
2. Add `temporaryOwnerApproval` with the actual owner's ID, a retrievable written decision reference, `approvedAt`, an `expiresAt` within 60 days and within the parent record's validity, approved modes, `approvedEgress`, and a reason. The field example in [`p3-review-status.md`](./p3-review-status.md#temporary-v1-owner-approval) shows the shape.
3. Use the existing approval snapshot and runtime checks for each authorized staging run. Set `deeperScanningEnabled` and `allowNonFixtureModes` only where the corresponding containment and scope requirements have been met.
4. Record the exact target, account references, modes, request limits, outcome, and any cleanup evidence for the run. Do not put real credentials or tokens in the approval record or repository.

## Verification performed

- `pnpm build` — passed.
- `pnpm typecheck` — passed.
- `pnpm exec vitest run tests/containment-approval.test.ts tests/authorization.test.ts tests/zap-adapter.test.ts` — 20 tests passed across 3 files.
- The boundary test accepts an exactly 60-day owner decision and rejects one exceeding 60 days by one millisecond. Existing tests also cover expiry during evaluation, missing external egress approval, a rejected reviewer decision, and the separate high-impact flag.

These are code and fixture checks. They do not establish that a real staging application, browser egress containment, or external scanner operation has been tested.

## Remaining work and v2 restoration

The project still needs an owner-controlled staging target, approved test-account references, and a run plan before actual application behavior can be verified. Live verification should record coverage and failed or untested checks rather than treating successful unit tests as release evidence.

Before v2 release, remove `temporaryOwnerApproval` from the approval schema and evaluation path, remove the owner-only branch tests and policy exception, restore reviewer-only documentation, and obtain the independent written review. This restoration is **not automatic at release time**; the 60-day limit applies to each decision record, not to the feature's lifetime. Until that work is done, the v1 exception remains available for new qualifying staging records.
