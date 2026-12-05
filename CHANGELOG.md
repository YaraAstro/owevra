# Changelog

All notable changes to OWERVA are documented in this file.

## Unreleased

- Added an optional bounded static HTML crawl to `scan-hosted` (`--crawl`, `--max-pages 1..10`) using the pinned HTTP transport. It does not render JavaScript or run active security tests.
- Stop buffering HTTP responses once the remaining byte budget is exceeded, and return an incomplete-run exit code when hosted crawling records network errors.

## [0.2.0-pre] - 2026-11-29

Phase 2 pre-release introducing cross-browser matrix auditing, scripted journeys, visual baselines, fixture-only network fault simulation, extended responsive/discoverability rules, privacy consent telemetry, and `web-features` compatibility advisories.

### Added

- **Cross-Browser Matrix & Compatibility (T20)**: Multi-engine matrix execution (`chromium`, `firefox`, `webkit`) with deterministic locale/timezone/scale/clock settings, `@owerva/auditor-compatibility`, and explicit headless emulation disclaimers (`HEADLESS_EMULATION_NOTE`).
- **Scripted Journeys & Stateful Accessibility (T21)**: `@owerva/auditor-experience` for validated declarative YAML/JSON journeys (`assert-visible`, `assert-hidden`, `assert-focus`, `click`, `press`, etc.) and stateful `axe-core` checks.
- **Visual Baselines & Network Fault Simulation (T22)**:
  - `VisualBaseline` schema (`packages/schema/src/baseline.ts`) with explicit approval/rejection audit history and `autoPromoted: false` enforcement.
  - `@owerva/auditor-visual` using pinned `pixelmatch@8.0.0` + `pngjs@7.0.0` with dimension/setting validation, pre-diff masking, unmasked evidence retention, and `manual-review` flagging.
  - `@owerva/auditor-reliability` for fixture-only Playwright route fault simulation (`delayed-response`, `controlled-500`, `offline-abort`, `retry-recovery`, and permission-reviewed `duplicate-prevention`).
  - Extended `compareRuns` (`@owerva/findings`) with `visualComparisons` (`before`/`after`/`diff`, `scenario`, `state`, `coverage`, `comparableSettings`).
- **Extended Rules, Privacy & Web Features (T23)**:
  - Extended `@owerva/auditor-responsive` rules: clipping, text overflow, overlap, hit-test obstruction, and layout shift (`CLS`).
  - Extended `@owerva/auditor-discoverability` rules: canonical links, robots directives, sitemap consistency, rendered headings, metadata, and local JSON-LD syntax validation.
  - `@owerva/auditor-privacy` for consent-state journeys (`pre-consent`, `post-reject`, `post-accept`), sanitized destination/cookie telemetry, and explicit non-legal-compliance disclaimers.
  - Pinned `web-features@3.48.0` advisory evaluation in `@owerva/auditor-compatibility`.

### Changed

- Bumped `TOOL_VERSION` in `@owerva/core` from `0.1.0` to `0.2.0-pre`.

### Known Limitations

- Browser matrix checks use headless Playwright emulation rather than physical device hardware.
- Network fault simulation (`@owerva/auditor-reliability`) is restricted to `fixture` mode.
- Privacy observations are technical telemetry only and do not constitute legal compliance determinations.

## [0.1.0-pre] - 2026-11-29

- Initial Phase 1 foundation, scope/budget enforcement, evidence store, CLI, and native fixture auditors.
