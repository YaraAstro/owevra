import type { BrowserName, MaskRect, Viewport } from '@owerva/schema';
import pixelmatch from 'pixelmatch';
import { PNG } from 'pngjs';

export const DEFAULT_VISUAL_TOLERANCE = 0.001;
export const DEFAULT_PIXEL_THRESHOLD = 0.1;

export interface ComparableCaptureSettings {
  readonly target: string;
  readonly scenario: string;
  readonly state: string;
  readonly browser: BrowserName;
  readonly browserVersion?: string;
  readonly viewport: Viewport;
  readonly scale: number;
  readonly locale: string;
  readonly timezoneId: string;
}

export interface CompareVisualBuffersInput {
  readonly baselineBuffer: Buffer;
  readonly actualBuffer: Buffer;
  readonly baselineSettings: ComparableCaptureSettings;
  readonly actualSettings: ComparableCaptureSettings;
  readonly masks?: readonly MaskRect[];
  readonly tolerance?: number;
  readonly pixelThreshold?: number;
  readonly includeAA?: boolean;
}

export type CompareVisualBuffersOutput =
  | {
      readonly status: 'incomparable';
      readonly reasons: readonly string[];
    }
  | {
      readonly status: 'matched' | 'changed';
      readonly width: number;
      readonly height: number;
      readonly totalPixels: number;
      readonly maskedPixels: number;
      readonly comparablePixels: number;
      readonly changedPixels: number;
      readonly changedPixelRatio: number;
      readonly tolerance: number;
      readonly diffBuffer: Buffer;
    };

export function checkComparableSettings(
  baseline: ComparableCaptureSettings,
  actual: ComparableCaptureSettings,
): string[] {
  const reasons: string[] = [];

  if (baseline.target !== actual.target) {
    reasons.push(`Target mismatch (${baseline.target} vs ${actual.target})`);
  }

  if (baseline.browser !== actual.browser) {
    reasons.push(`Browser mismatch (${baseline.browser} vs ${actual.browser})`);
  }
  if (baseline.browserVersion && actual.browserVersion && baseline.browserVersion !== actual.browserVersion) {
    reasons.push(`Browser version mismatch (${baseline.browserVersion} vs ${actual.browserVersion})`);
  }
  if (
    baseline.viewport.width !== actual.viewport.width ||
    baseline.viewport.height !== actual.viewport.height
  ) {
    reasons.push(
      `Viewport mismatch (${baseline.viewport.width}x${baseline.viewport.height} vs ${actual.viewport.width}x${actual.viewport.height})`,
    );
  }
  if (baseline.scale !== actual.scale) {
    reasons.push(`Scale mismatch (${baseline.scale} vs ${actual.scale})`);
  }
  if (baseline.locale !== actual.locale) {
    reasons.push(`Locale mismatch (${baseline.locale} vs ${actual.locale})`);
  }
  if (baseline.timezoneId !== actual.timezoneId) {
    reasons.push(
      `Timezone mismatch (${baseline.timezoneId} vs ${actual.timezoneId})`,
    );
  }
  if (baseline.scenario !== actual.scenario) {
    reasons.push(
      `Scenario mismatch (${baseline.scenario} vs ${actual.scenario})`,
    );
  }
  if (baseline.state !== actual.state) {
    reasons.push(`Scenario state mismatch (${baseline.state} vs ${actual.state})`);
  }

  return reasons;
}

function applyMaskRegions(
  baselineData: Buffer,
  actualData: Buffer,
  width: number,
  height: number,
  masks: readonly MaskRect[],
): number {
  if (masks.length === 0) return 0;

  const maskedBitmap = new Uint8Array(width * height);
  for (const mask of masks) {
    const startX = Math.max(0, Math.floor(mask.x));
    const startY = Math.max(0, Math.floor(mask.y));
    const endX = Math.min(width, Math.ceil(mask.x + mask.width));
    const endY = Math.min(height, Math.ceil(mask.y + mask.height));

    for (let y = startY; y < endY; y += 1) {
      for (let x = startX; x < endX; x += 1) {
        const idx = y * width + x;
        maskedBitmap[idx] = 1;
        const offset = idx * 4;
        // Normalize masked pixels on copies only; original evidence buffers stay untouched
        baselineData[offset] = 0;
        baselineData[offset + 1] = 0;
        baselineData[offset + 2] = 0;
        baselineData[offset + 3] = 255;

        actualData[offset] = 0;
        actualData[offset + 1] = 0;
        actualData[offset + 2] = 0;
        actualData[offset + 3] = 255;
      }
    }
  }

  let count = 0;
  for (let i = 0; i < maskedBitmap.length; i += 1) {
    if (maskedBitmap[i] === 1) count += 1;
  }
  return count;
}

/**
 * Validates comparable settings and PNG dimensions first, applies explicit masks
 * to working copies before diffing, and computes changed-pixel ratio via pixelmatch.
 */
export function compareVisualBuffers(
  input: CompareVisualBuffersInput,
): CompareVisualBuffersOutput {
  const settingsReasons = checkComparableSettings(
    input.baselineSettings,
    input.actualSettings,
  );
  if (settingsReasons.length > 0) {
    return {
      status: 'incomparable',
      reasons: settingsReasons,
    };
  }

  const baselinePng = PNG.sync.read(input.baselineBuffer);
  const actualPng = PNG.sync.read(input.actualBuffer);

  if (
    baselinePng.width !== actualPng.width ||
    baselinePng.height !== actualPng.height
  ) {
    return {
      status: 'incomparable',
      reasons: [
        `Image dimensions differ (${baselinePng.width}x${baselinePng.height} vs ${actualPng.width}x${actualPng.height})`,
      ],
    };
  }

  const { width, height } = baselinePng;
  const maskedBaselineData = Buffer.from(baselinePng.data);
  const maskedActualData = Buffer.from(actualPng.data);
  const maskedPixels = applyMaskRegions(
    maskedBaselineData,
    maskedActualData,
    width,
    height,
    input.masks ?? [],
  );

  const diffPng = new PNG({ width, height });
  const changedPixels = pixelmatch(
    maskedBaselineData,
    maskedActualData,
    diffPng.data,
    width,
    height,
    {
      threshold: input.pixelThreshold ?? DEFAULT_PIXEL_THRESHOLD,
      includeAA: input.includeAA ?? false,
    },
  );

  const totalPixels = width * height;
  const comparablePixels = Math.max(0, totalPixels - maskedPixels);
  const changedPixelRatio =
    comparablePixels > 0 ? changedPixels / comparablePixels : 0;
  const tolerance = input.tolerance ?? DEFAULT_VISUAL_TOLERANCE;
  const diffBuffer = PNG.sync.write(diffPng);

  return {
    status: changedPixelRatio > tolerance ? 'changed' : 'matched',
    width,
    height,
    totalPixels,
    maskedPixels,
    comparablePixels,
    changedPixels,
    changedPixelRatio,
    tolerance,
    diffBuffer,
  };
}
