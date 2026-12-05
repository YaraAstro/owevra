import { createHash } from 'node:crypto';
import os from 'node:os';
import type {
  BrowserName,
  Environment,
  PlannedMatrix,
  PlannedMatrixEntry,
  Viewport,
} from '@owerva/schema';

export const DEFAULT_MATRIX_BROWSERS: readonly BrowserName[] = [
  'chromium',
  'firefox',
  'webkit',
];

export const DEFAULT_MATRIX_VIEWPORTS: readonly Viewport[] = [
  { width: 375, height: 812 },
  { width: 768, height: 1024 },
  { width: 1440, height: 900 },
];

export const DEFAULT_MATRIX_LOCALE = 'en-US';
export const DEFAULT_MATRIX_TIMEZONE = 'UTC';
export const DEFAULT_MATRIX_SCALE = 1;
export const DEFAULT_MATRIX_FONTS: readonly string[] = [
  'system-ui',
  'sans-serif',
];

export interface NetworkConditions {
  readonly offline: boolean;
  readonly mode: 'unthrottled' | 'throttled' | 'offline';
}

export const DEFAULT_NETWORK_CONDITIONS: NetworkConditions = {
  offline: false,
  mode: 'unthrottled',
};

export interface ClockSettings {
  readonly deterministic: boolean;
  readonly fixedTime?: string;
}

export const DEFAULT_CLOCK_SETTINGS: ClockSettings = {
  deterministic: true,
  fixedTime: '2026-01-01T00:00:00.000Z',
};

export const LIVE_CLOCK_SETTINGS: ClockSettings = { deterministic: false };

export interface MatrixEnvironmentSettings {
  readonly locale: string;
  readonly timezoneId: string;
  readonly scale: number;
  readonly fonts: readonly string[];
  readonly networkConditions: NetworkConditions;
  readonly fixtureData?: Readonly<Record<string, unknown>>;
  readonly clockSettings: ClockSettings;
}

export interface OsRuntimeInfo {
  readonly platform: string;
  readonly release: string;
  readonly arch: string;
}

export interface BrowserEngineRuntimeInfo {
  readonly browser: BrowserName;
  readonly engine: 'blink' | 'gecko' | 'webkit';
  readonly engineVersion: string;
  readonly os: OsRuntimeInfo;
  readonly requestedViewport: Viewport;
  readonly actualViewport: {
    readonly width: number;
    readonly height: number;
    readonly clientWidth: number;
    readonly scrollWidth: number;
    readonly scrollHeight: number;
  };
  readonly scale: number;
  readonly locale: string;
  readonly timezone: string;
  readonly fonts: readonly string[];
  readonly networkConditions: NetworkConditions;
  readonly clockSettings?: ClockSettings;
  readonly fixtureData?: Readonly<Record<string, unknown>>;
  readonly engineCoverageNote: string;
  readonly deviceCoverageNote: string;
}

export interface MatrixRuleSpec {
  readonly ruleId: string;
  readonly ruleVersion?: string;
  readonly applicableBrowsers?: readonly BrowserName[];
  readonly applicableViewports?: readonly Viewport[];
}

export interface PlannedWorkItem {
  readonly workId: string;
  readonly targetId: string;
  readonly browser: BrowserName;
  readonly viewport: Viewport;
  readonly ruleId: string;
  readonly ruleVersion: string;
  readonly environment: Environment;
  readonly settings: MatrixEnvironmentSettings;
}

export interface BuildBrowserMatrixInput {
  readonly browsers?: readonly BrowserName[];
  readonly viewports?: readonly Viewport[];
  readonly targets: readonly string[];
  readonly rules: readonly MatrixRuleSpec[];
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly scale?: number;
  readonly fonts?: readonly string[];
  readonly networkConditions?: NetworkConditions;
  readonly fixtureData?: Readonly<Record<string, unknown>>;
  readonly clockSettings?: ClockSettings;
}

export interface BrowserMatrixPlan {
  readonly browsers: readonly BrowserName[];
  readonly viewports: readonly Viewport[];
  readonly targets: readonly string[];
  readonly rules: readonly { readonly ruleId: string; readonly ruleVersion: string }[];
  readonly items: readonly PlannedWorkItem[];
  readonly cardinality: number;
  readonly settings: MatrixEnvironmentSettings;
  toPlannedMatrix(): PlannedMatrix;
}

export function getBrowserEngineName(
  browser: BrowserName,
): 'blink' | 'gecko' | 'webkit' {
  switch (browser) {
    case 'chromium':
      return 'blink';
    case 'firefox':
      return 'gecko';
    case 'webkit':
      return 'webkit';
  }
}

export function getRuntimeOsInfo(): OsRuntimeInfo {
  return {
    platform: process.platform,
    release: os.release(),
    arch: process.arch,
  };
}

export function getEngineCoverageNote(browser: BrowserName): string {
  if (browser === 'webkit') {
    return 'Playwright WebKit engine (not macOS/iOS Safari)';
  }
  if (browser === 'firefox') {
    return 'Playwright Firefox (Gecko engine)';
  }
  return 'Playwright Chromium (Blink engine)';
}

export const HEADLESS_EMULATION_NOTE =
  'Headless viewport and scale emulation (not physical device hardware coverage)';

export function createPlannedWorkId(
  targetId: string,
  browser: BrowserName,
  viewport: Viewport,
  ruleId: string,
): string {
  const canonical = `${targetId}|${browser}|${viewport.width}x${viewport.height}|${ruleId}`;
  const digest = createHash('sha256').update(canonical).digest('hex').slice(0, 12);
  return `work-${browser}-${viewport.width}x${viewport.height}-${digest}`;
}

function deduplicateBrowsers(
  input?: readonly BrowserName[],
): BrowserName[] {
  const source = input && input.length > 0 ? input : DEFAULT_MATRIX_BROWSERS;
  const seen = new Set<BrowserName>();
  const result: BrowserName[] = [];
  for (const browser of source) {
    if (!seen.has(browser)) {
      seen.add(browser);
      result.push(browser);
    }
  }
  return result;
}

function deduplicateViewports(input?: readonly Viewport[]): Viewport[] {
  const source = input && input.length > 0 ? input : DEFAULT_MATRIX_VIEWPORTS;
  const seen = new Set<string>();
  const result: Viewport[] = [];
  for (const vp of source) {
    const key = `${vp.width}x${vp.height}`;
    if (!seen.has(key)) {
      seen.add(key);
      result.push({ width: vp.width, height: vp.height });
    }
  }
  return result;
}

function deduplicateStrings(input: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of input) {
    if (!seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}

function viewportMatches(
  vp: Viewport,
  allowed?: readonly Viewport[],
): boolean {
  if (!allowed || allowed.length === 0) return true;
  return allowed.some((a) => a.width === vp.width && a.height === vp.height);
}

/**
 * Resolves the browser/viewport/target/rule execution matrix and assigns one
 * unique planned work ID per (target, browser, viewport, applicable rule).
 */
export function buildBrowserMatrix(
  input: BuildBrowserMatrixInput,
): BrowserMatrixPlan {
  const browsers = deduplicateBrowsers(input.browsers);
  const viewports = deduplicateViewports(input.viewports);
  const targets = deduplicateStrings(input.targets);

  const ruleSeen = new Set<string>();
  const normalizedRules: Array<
    MatrixRuleSpec & { readonly ruleVersion: string }
  > = [];
  for (const r of input.rules) {
    if (!ruleSeen.has(r.ruleId)) {
      ruleSeen.add(r.ruleId);
      normalizedRules.push({
        ...r,
        ruleVersion: r.ruleVersion ?? '1.0.0',
      });
    }
  }

  const settings: MatrixEnvironmentSettings = {
    locale: input.locale ?? DEFAULT_MATRIX_LOCALE,
    timezoneId: input.timezoneId ?? DEFAULT_MATRIX_TIMEZONE,
    scale: input.scale ?? DEFAULT_MATRIX_SCALE,
    fonts: input.fonts ? [...input.fonts] : [...DEFAULT_MATRIX_FONTS],
    networkConditions: input.networkConditions ?? DEFAULT_NETWORK_CONDITIONS,
    ...(input.fixtureData !== undefined
      ? { fixtureData: input.fixtureData }
      : {}),
    clockSettings: input.clockSettings ?? DEFAULT_CLOCK_SETTINGS,
  };

  const items: PlannedWorkItem[] = [];
  const workIds = new Set<string>();

  for (const targetId of targets) {
    for (const browser of browsers) {
      for (const viewport of viewports) {
        const environment: Environment = { browser, viewport };
        for (const rule of normalizedRules) {
          if (
            rule.applicableBrowsers &&
            rule.applicableBrowsers.length > 0 &&
            !rule.applicableBrowsers.includes(browser)
          ) {
            continue;
          }
          if (!viewportMatches(viewport, rule.applicableViewports)) {
            continue;
          }

          const workId = createPlannedWorkId(
            targetId,
            browser,
            viewport,
            rule.ruleId,
          );
          if (workIds.has(workId)) {
            throw new Error(`Duplicate planned work ID detected: ${workId}`);
          }
          workIds.add(workId);

          items.push({
            workId,
            targetId,
            browser,
            viewport,
            ruleId: rule.ruleId,
            ruleVersion: rule.ruleVersion,
            environment,
            settings,
          });
        }
      }
    }
  }

  const rulesSummary = normalizedRules.map((r) => ({
    ruleId: r.ruleId,
    ruleVersion: r.ruleVersion,
  }));

  return {
    browsers,
    viewports,
    targets,
    rules: rulesSummary,
    items,
    cardinality: items.length,
    settings,
    toPlannedMatrix(): PlannedMatrix {
      const entries: PlannedMatrixEntry[] = items.map((item) => ({
        workId: item.workId,
        targetId: item.targetId,
        browser: item.browser,
        viewport: item.viewport,
        ruleId: item.ruleId,
        ruleVersion: item.ruleVersion,
      }));
      return {
        browsers: [...browsers],
        viewports: [...viewports],
        targets: [...targets],
        cardinality: items.length,
        locale: settings.locale,
        timezoneId: settings.timezoneId,
        scale: settings.scale,
        fonts: [...settings.fonts],
        networkConditions: {
          offline: settings.networkConditions.offline,
          mode: settings.networkConditions.mode,
        },
        clockSettings: {
          deterministic: settings.clockSettings.deterministic,
          ...(settings.clockSettings.fixedTime !== undefined
            ? { fixedTime: settings.clockSettings.fixedTime }
            : {}),
        },
        entries,
      };
    },
  };
}
