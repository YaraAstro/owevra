import type { PlaywrightPage } from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { DiscoverabilityEvaluationOutput } from './title.js';

export const DISC_EXT_RULE_VERSION = '1.0.0';
export const RULE_DISC_CANONICAL = 'OWERVA-DISC-CANONICAL';
export const RULE_DISC_ROBOTS = 'OWERVA-DISC-ROBOTS';
export const RULE_DISC_SITEMAP = 'OWERVA-DISC-SITEMAP';
export const RULE_DISC_HEADINGS = 'OWERVA-DISC-HEADINGS';
export const RULE_DISC_METADATA = 'OWERVA-DISC-METADATA';
export const RULE_DISC_STRUCTURED_DATA = 'OWERVA-DISC-STRUCTURED-DATA';

export interface ObservedDocumentSignals {
  readonly url: string;
  readonly htmlLang: string;
  readonly canonicalHrefs: readonly string[];
  readonly metaRobots: readonly string[];
  readonly metaDescription: string;
  readonly ogTitle: string;
  readonly ogDescription: string;
  readonly headings: readonly { readonly level: number; readonly text: string }[];
  readonly jsonLdScripts: readonly string[];
  readonly responseHeaders?: Readonly<Record<string, string>>;
}

export interface EvaluateDiscoverabilitySignalsInput {
  readonly runId: string;
  readonly targetId: string;
  readonly environment: Environment;
  readonly signals: ObservedDocumentSignals;
  readonly robotsTxtBody?: string | null;
  readonly sitemapXmlBody?: string | null;
  readonly observedUrls?: readonly string[];
  readonly evidenceIds: readonly string[];
  readonly planned?: boolean;
}

/**
 * Extracts rendered discoverability signals directly from a live Playwright page
 * without fetching any external schema URLs.
 */
export async function collectDiscoverabilitySignals(
  page: PlaywrightPage,
  url: string,
  responseHeaders?: Readonly<Record<string, string>>,
): Promise<ObservedDocumentSignals> {
  const dom = await page.evaluate(() => {
    const htmlLang = document.documentElement.getAttribute('lang') ?? '';
    const canonicalHrefs = Array.from(
      document.querySelectorAll('link[rel="canonical"]'),
    ).map((el) => el.getAttribute('href') ?? '');
    const metaRobots = Array.from(
      document.querySelectorAll('meta[name="robots" i]'),
    ).map((el) => el.getAttribute('content') ?? '');
    const metaDescription =
      document
        .querySelector('meta[name="description" i]')
        ?.getAttribute('content') ?? '';
    const ogTitle =
      document
        .querySelector('meta[property="og:title"]')
        ?.getAttribute('content') ?? '';
    const ogDescription =
      document
        .querySelector('meta[property="og:description"]')
        ?.getAttribute('content') ?? '';

    const headings = Array.from(
      document.querySelectorAll('h1, h2, h3, h4, h5, h6'),
    ).map((el) => ({
      level: Number(el.tagName.slice(1)),
      text: (el.textContent ?? '').trim(),
    }));

    const jsonLdScripts = Array.from(
      document.querySelectorAll('script[type="application/ld+json"]'),
    ).map((el) => el.textContent ?? '');

    return {
      htmlLang,
      canonicalHrefs,
      metaRobots,
      metaDescription,
      ogTitle,
      ogDescription,
      headings,
      jsonLdScripts,
    };
  });

  return {
    url,
    ...dom,
    ...(responseHeaders ? { responseHeaders } : {}),
  };
}

function makeOutcome(params: {
  readonly runId: string;
  readonly ruleId: string;
  readonly targetId: string;
  readonly url: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly planned: boolean;
  readonly outcome: 'passed' | 'failed' | 'manual-review' | 'not-tested';
  readonly expected: string;
  readonly actual: string;
  readonly remediation: string;
  readonly severity?: 'high' | 'medium' | 'low' | 'info';
}): { result: TestResult; coverage: CoverageEntry; finding?: Finding } {
  const {
    runId,
    ruleId,
    targetId,
    url,
    environment,
    evidenceIds,
    planned,
    outcome,
    expected,
    actual,
    remediation,
    severity = 'medium',
  } = params;

  const needsReason = outcome === 'manual-review' || outcome === 'not-tested';
  const result: TestResult = {
    ruleId,
    ruleVersion: DISC_EXT_RULE_VERSION,
    targetId,
    outcome,
    evidenceIds: [...evidenceIds],
    ...(outcome !== 'passed' || needsReason ? { reason: actual } : {}),
  };

  const coverage: CoverageEntry = {
    targetId,
    ruleId,
    environment,
    planned,
    outcome,
    ...(outcome !== 'passed' ? { reason: actual } : {}),
  };

  if (outcome === 'passed' || outcome === 'not-tested') {
    return { result, coverage };
  }

  return {
    result,
    coverage,
    finding: {
      observationId: `obs-${runId}-${ruleId.toLowerCase()}`,
      ruleId,
      ruleVersion: DISC_EXT_RULE_VERSION,
      targetId,
      location: { url },
      environment,
      severity,
      confidence: outcome === 'failed' ? 'high' : 'medium',
      verification: outcome === 'failed' ? 'verified' : 'manual-review',
      lifecycle: 'open',
      evidenceIds: [...evidenceIds],
      expected,
      actual,
      remediation,
      ...(outcome === 'manual-review' ? { manualReviewReason: actual } : {}),
    },
  };
}

/**
 * Evaluates canonical links, robots directives, sitemap consistency,
 * rendered headings, metadata, and local JSON-LD structured-data syntax.
 * Never fetches third-party schema URLs and never computes a fictional SEO score.
 */
export function evaluateExtendedDiscoverability(
  input: EvaluateDiscoverabilitySignalsInput,
): DiscoverabilityEvaluationOutput {
  const {
    runId,
    targetId,
    environment,
    signals,
    robotsTxtBody,
    sitemapXmlBody,
    observedUrls = [signals.url],
    evidenceIds,
    planned = true,
  } = input;

  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const findings: Finding[] = [];

  // 1. Canonical link
  let canonicalOutcome: 'passed' | 'failed' = 'passed';
  let canonicalActual: string;
  if (signals.canonicalHrefs.length === 0) {
    canonicalOutcome = 'failed';
    canonicalActual = 'Missing <link rel="canonical"> element';
  } else if (signals.canonicalHrefs.length > 1) {
    canonicalOutcome = 'failed';
    canonicalActual = `Multiple canonical links (${signals.canonicalHrefs.length}) found`;
  } else {
    const raw = signals.canonicalHrefs[0]!.trim();
    try {
      const parsed = new URL(raw, signals.url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        canonicalOutcome = 'failed';
        canonicalActual = `Canonical URL uses unsupported scheme '${parsed.protocol}'`;
      } else {
        canonicalActual = `Canonical link points to ${parsed.toString()}`;
      }
    } catch {
      canonicalOutcome = 'failed';
      canonicalActual = `Invalid canonical URL '${raw}'`;
    }
  }
  const cOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_CANONICAL,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: canonicalOutcome,
    expected: 'Single valid http/https <link rel="canonical"> element',
    actual: canonicalActual,
    remediation: 'Provide one valid absolute canonical URL in <head>.',
  });
  results.push(cOut.result);
  coverage.push(cOut.coverage);
  if (cOut.finding) findings.push(cOut.finding);

  // 2. Robots directives
  const xRobots = signals.responseHeaders?.['x-robots-tag'] ?? '';
  const allRobots = [...signals.metaRobots, xRobots]
    .map((v) => v.toLowerCase())
    .filter(Boolean);
  const hasNoindex = allRobots.some((v) => v.includes('noindex'));
  const hasIndex = allRobots.some((v) => /\bindex\b/.test(v));
  const disallowAll =
    typeof robotsTxtBody === 'string' &&
    /user-agent:\s*\*[\s\S]*?disallow:\s*\/\s*$/im.test(robotsTxtBody);

  let robotsOutcome: 'passed' | 'failed' | 'manual-review' = 'passed';
  let robotsActual = 'No conflicting or blocking robots directives observed';
  if (hasNoindex && hasIndex) {
    robotsOutcome = 'failed';
    robotsActual = 'Conflicting robots directives (both index and noindex)';
  } else if (hasNoindex || disallowAll) {
    robotsOutcome = 'manual-review';
    robotsActual = hasNoindex
      ? 'Page declares noindex directive; confirm whether indexing block is intentional'
      : 'robots.txt Disallow: / blocks all crawling; confirm whether intentional';
  }
  const rOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_ROBOTS,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: robotsOutcome,
    expected: 'Consistent and intentional robots indexing directives',
    actual: robotsActual,
    remediation:
      'Align <meta name="robots">, X-Robots-Tag, and robots.txt directives with intended indexability.',
  });
  results.push(rOut.result);
  coverage.push(rOut.coverage);
  if (rOut.finding) findings.push(rOut.finding);

  // 3. Sitemap consistency
  let sitemapOutcome: 'passed' | 'failed' | 'not-tested' = 'not-tested';
  let sitemapActual = 'No sitemap.xml observed within crawl budget';
  if (typeof sitemapXmlBody === 'string') {
    const locs = Array.from(
      sitemapXmlBody.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi),
    ).map((m) => m[1]!);
    if (!sitemapXmlBody.includes('<urlset') || locs.length === 0) {
      sitemapOutcome = 'failed';
      sitemapActual = 'Observed sitemap.xml is missing valid <urlset>/<loc> entries';
    } else {
      const targetOrigin = new URL(signals.url).origin;
      const crossOriginLoc = locs.find((loc) => {
        try {
          return new URL(loc).origin !== targetOrigin;
        } catch {
          return true;
        }
      });
      if (crossOriginLoc) {
        sitemapOutcome = 'failed';
        let locationSummary = '[invalid URL]';
        try {
          const parsed = new URL(crossOriginLoc);
          locationSummary = `${parsed.origin}${parsed.pathname}`;
        } catch {
          // Do not expose malformed raw sitemap values in findings.
        }
        sitemapActual = `Sitemap <loc> '${locationSummary}' is invalid or cross-origin`;
      } else {
        const normalizedLocs = new Set(locs.map((l) => new URL(l).pathname));
        const missingObserved = observedUrls.filter((u) => {
          try {
            return !normalizedLocs.has(new URL(u).pathname);
          } catch {
            return false;
          }
        });
        if (missingObserved.length > 0) {
          sitemapOutcome = 'failed';
          const missing = new URL(missingObserved[0]!);
          sitemapActual = `Observed URL(s) missing from sitemap.xml: ${missing.origin}${missing.pathname}`;
        } else {
          sitemapOutcome = 'passed';
          sitemapActual = `Sitemap contains ${locs.length} consistent same-origin URL(s)`;
        }
      }
    }
  }
  const sOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_SITEMAP,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: sitemapOutcome,
    expected: 'Valid same-origin sitemap.xml consistent with observed pages',
    actual: sitemapActual,
    remediation: 'Publish valid same-origin <loc> entries in sitemap.xml.',
  });
  results.push(sOut.result);
  coverage.push(sOut.coverage);
  if (sOut.finding) findings.push(sOut.finding);

  // 4. Rendered headings
  const h1Count = signals.headings.filter((h) => h.level === 1).length;
  let skippedLevel: string | undefined;
  for (let i = 1; i < signals.headings.length; i += 1) {
    const prev = signals.headings[i - 1]!.level;
    const curr = signals.headings[i]!.level;
    if (curr - prev > 1) {
      skippedLevel = `h${prev} -> h${curr}`;
      break;
    }
  }
  let headingsOutcome: 'passed' | 'failed' = 'passed';
  let headingsActual = `Rendered heading hierarchy valid (${signals.headings.length} heading(s))`;
  if (h1Count === 0) {
    headingsOutcome = 'failed';
    headingsActual = 'Missing rendered <h1> heading';
  } else if (skippedLevel) {
    headingsOutcome = 'failed';
    headingsActual = `Skipped heading level (${skippedLevel})`;
  }
  const hOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_HEADINGS,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: headingsOutcome,
    expected: 'At least one rendered <h1> and sequential heading levels',
    actual: headingsActual,
    remediation: 'Include a single primary <h1> and avoid skipping heading levels.',
  });
  results.push(hOut.result);
  coverage.push(hOut.coverage);
  if (hOut.finding) findings.push(hOut.finding);

  // 5. Metadata
  let metaOutcome: 'passed' | 'failed' = 'passed';
  let metaActual = 'Document lang and meta description present';
  const missingMeta: string[] = [];
  if (!signals.htmlLang.trim()) missingMeta.push('html[lang]');
  if (!signals.metaDescription.trim()) missingMeta.push('meta[name="description"]');
  if (missingMeta.length > 0) {
    metaOutcome = 'failed';
    metaActual = `Missing required metadata: ${missingMeta.join(', ')}`;
  }
  const mOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_METADATA,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: metaOutcome,
    expected: 'Non-empty html[lang] and meta[name="description"]',
    actual: metaActual,
    remediation: 'Add <html lang="..."> and a descriptive <meta name="description">.',
  });
  results.push(mOut.result);
  coverage.push(mOut.coverage);
  if (mOut.finding) findings.push(mOut.finding);

  // 6. Structured-data syntax (local JSON-LD validation only; never fetches external URLs)
  let ldOutcome: 'passed' | 'failed' | 'not-tested' = 'not-tested';
  let ldActual = 'No JSON-LD structured-data blocks present on page';
  if (signals.jsonLdScripts.length > 0) {
    ldOutcome = 'passed';
    ldActual = `Validated ${signals.jsonLdScripts.length} JSON-LD block(s) locally`;
    for (let i = 0; i < signals.jsonLdScripts.length; i += 1) {
      const raw = signals.jsonLdScripts[i]!;
      try {
        const parsed: unknown = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object') {
          ldOutcome = 'failed';
          ldActual = `JSON-LD block #${i + 1} must be an object or array`;
          break;
        }
      } catch {
        ldOutcome = 'failed';
        ldActual = `Invalid JSON-LD syntax in block #${i + 1}`;
        break;
      }
    }
  }
  const ldOut = makeOutcome({
    runId,
    ruleId: RULE_DISC_STRUCTURED_DATA,
    targetId,
    url: signals.url,
    environment,
    evidenceIds,
    planned,
    outcome: ldOutcome,
    expected: 'Syntactically valid JSON-LD object or array',
    actual: ldActual,
    remediation: 'Fix JSON-LD syntax errors and use an object or array at the top level.',
  });
  results.push(ldOut.result);
  coverage.push(ldOut.coverage);
  if (ldOut.finding) findings.push(ldOut.finding);

  return { results, coverage, findings, artifacts: [] };
}
