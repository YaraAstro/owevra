import type { ComparisonReport } from '@owerva/findings';
import type { AuditResult, AuditRun, CoverageEntry, Evidence, Finding } from '@owerva/schema';

export interface HtmlReportInput {
  readonly run?: AuditRun;
  readonly result: AuditResult;
  readonly exitCode?: number;
  readonly notice?: string;
  readonly comparison?: ComparisonReport;
}

const REPORT_CATEGORIES = [
  ['security', 'Security'],
  ['privacy', 'Privacy'],
  ['accessibility', 'Accessibility'],
  ['visual', 'Visual & responsive'],
  ['discoverability', 'Discoverability'],
  ['compatibility', 'Compatibility'],
  ['performance', 'Performance'],
  ['experience', 'Experience & reliability'],
  ['other', 'Other'],
] as const;

type ReportCategory = (typeof REPORT_CATEGORIES)[number][0];

export function categoryForRule(ruleId: string): ReportCategory {
  if (ruleId.startsWith('OWERVA-SEC-')) return 'security';
  if (ruleId.startsWith('OWERVA-PRIV-')) return 'privacy';
  if (ruleId.startsWith('OWERVA-A11Y-') || ruleId.startsWith('OWERVA-EXP-STATEFUL-A11Y') || ruleId.startsWith('OWERVA-EXP-SCREENREADER')) return 'accessibility';
  if (ruleId.startsWith('OWERVA-VISUAL-') || ruleId.startsWith('OWERVA-RESP-')) return 'visual';
  if (ruleId.startsWith('OWERVA-DISC-')) return 'discoverability';
  if (ruleId.startsWith('OWERVA-COMPAT-')) return 'compatibility';
  if (ruleId.startsWith('OWERVA-PERF-')) return 'performance';
  if (ruleId.startsWith('OWERVA-EXP-') || ruleId.startsWith('OWERVA-REL-') || ruleId.startsWith('OWERVA-NAV-')) return 'experience';
  return 'other';
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates that an evidence key is a safe, portable relative path (no traversal or absolute paths).
 */
export function toPortableEvidenceHref(relativeKey: string): string | null {
  const normalized = relativeKey.replace(/\\/g, '/');
  if (
    normalized.length === 0 ||
    normalized.startsWith('/') ||
    /^[a-zA-Z]:/.test(normalized) ||
    normalized.includes('\0')
  ) {
    return null;
  }
  const segments = normalized.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    return null;
  }
  return segments.map((s) => encodeURIComponent(s)).join('/');
}

function renderEvidenceLinks(
  evidenceIds: readonly string[],
  evidenceById: ReadonlyMap<string, Evidence>,
): string {
  if (evidenceIds.length === 0) {
    return '<span class="muted">None</span>';
  }
  return evidenceIds
    .map((id) => {
      const ev = evidenceById.get(id);
      if (!ev) {
        return `<code>${escapeHtml(id)}</code> <span class="muted">(missing metadata)</span>`;
      }
      const href = toPortableEvidenceHref(ev.relativeKey);
      const label = `${escapeHtml(ev.kind)} (${ev.bytes} B, ${escapeHtml(ev.redactionStatus)})`;
      if (!href) {
        return `<span>${label} [invalid path rejected]</span>`;
      }
      return `<a href="${escapeHtml(href)}">${label}</a>`;
    })
    .join('<br>');
}

/**
 * Renders a self-contained, offline-capable HTML audit report.
 * Escapes all captured/target text, avoids active scripts/remote assets,
 * and never displays an overall security percentage.
 */
export function formatHtmlReport(input: HtmlReportInput): string {
  const { run, result, exitCode, notice, comparison } = input;
  const evidenceById = new Map<string, Evidence>(
    result.artifacts.map((ev) => [ev.id, ev]),
  );

  const renderFindingsRows = (findings: readonly Finding[]): string =>
    findings.length === 0
      ? '<tr><td colspan="7" class="muted">No findings recorded.</td></tr>'
      : findings
          .map((f) => {
            const loc = f.location.selector
              ? `${f.location.url} (${f.location.selector})`
              : f.location.url;
            const env = `${f.environment.browser} ${f.environment.viewport.width}x${f.environment.viewport.height}`;
            return `<tr>
  <td><code>${escapeHtml(f.ruleId)}</code><br><small>v${escapeHtml(f.ruleVersion)}</small></td>
  <td>${escapeHtml(f.severity)} / ${escapeHtml(f.confidence)} / ${escapeHtml(f.verification)}</td>
  <td>${escapeHtml(loc)}<br><small>${escapeHtml(env)}</small></td>
  <td>${escapeHtml(f.expected)}</td>
  <td>${escapeHtml(f.actual)}${f.manualReviewReason ? `<br><small>Manual review: ${escapeHtml(f.manualReviewReason)}</small>` : ''}</td>
  <td>${escapeHtml(f.remediation)}</td>
  <td>${renderEvidenceLinks(f.evidenceIds, evidenceById)}</td>
</tr>`;
          })
          .join('\n');

  const renderCoverageRows = (coverage: readonly CoverageEntry[]): string =>
    coverage.length === 0
      ? '<tr><td colspan="5" class="muted">No coverage entries recorded.</td></tr>'
      : coverage
          .map((c) => {
            const env = `${c.environment.browser} ${c.environment.viewport.width}x${c.environment.viewport.height}`;
            return `<tr>
  <td><code>${escapeHtml(c.ruleId)}</code></td>
  <td>${escapeHtml(c.targetId)}</td>
  <td>${escapeHtml(env)}</td>
  <td>${c.planned ? 'required' : 'optional/inapplicable'}</td>
  <td>${escapeHtml(c.outcome)}${c.reason ? ` — ${escapeHtml(c.reason)}` : ''}</td>
</tr>`;
          })
          .join('\n');

  const renderTables = (findings: readonly Finding[], coverage: readonly CoverageEntry[]): string => `<section>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Rule</th><th>Severity / Confidence / Verification</th><th>Location &amp; Environment</th><th>Expected</th><th>Actual / Repro</th><th>Remediation</th><th>Evidence</th></tr></thead>
    <tbody>${renderFindingsRows(findings)}</tbody>
  </table>
</section>
<section>
  <h2>Coverage</h2>
  <table>
    <thead><tr><th>Rule</th><th>Target</th><th>Environment</th><th>Planned</th><th>Outcome</th></tr></thead>
    <tbody>${renderCoverageRows(coverage)}</tbody>
  </table>
</section>`;

  const categoryControls = REPORT_CATEGORIES.map(([key, label]) => {
    const count = result.findings.filter((finding) => categoryForRule(finding.ruleId) === key).length;
    return `<input type="radio" id="report-${key}" name="report-category"><label for="report-${key}">${label} (${count})</label>`;
  }).join('\n');
  const categoryPanels = REPORT_CATEGORIES.map(([key, label]) => {
    const findings = result.findings.filter((finding) => categoryForRule(finding.ruleId) === key);
    const coverage = result.coverage.filter((entry) => categoryForRule(entry.ruleId) === key);
    return `<div class="category-panel" id="panel-${key}"><h2>${label}</h2>${renderTables(findings, coverage)}</div>`;
  }).join('\n');
  const categorySelectors = REPORT_CATEGORIES.map(([key]) =>
    `#report-${key}:checked ~ #panel-${key} { display: block; }`,
  ).join('\n  ');
  const categoryTabs = `<div class="category-tabs" role="group" aria-label="Report category">
  <input type="radio" id="report-all" name="report-category" checked><label for="report-all">All (${result.findings.length})</label>
  ${categoryControls}
  <div class="category-panel" id="panel-all">${renderTables(result.findings, result.coverage)}</div>
  ${categoryPanels}
</div>`;

  const comparisonSection = comparison
    ? `<section>
  <h2>Run Comparison (${escapeHtml(comparison.baselineRunId)} → ${escapeHtml(comparison.latestRunId)})</h2>
  <p>Comparable: <strong>${comparison.comparable ? 'yes' : 'no'}</strong></p>
  ${
    comparison.incomparabilityReasons.length > 0
      ? `<ul>${comparison.incomparabilityReasons
          .map((r) => `<li>${escapeHtml(r)}</li>`)
          .join('')}</ul>`
      : ''
  }
  <ul>
    <li>New: ${comparison.counts.new}</li>
    <li>Persisting: ${comparison.counts.persisting}</li>
    <li>Resolved: ${comparison.counts.resolved}</li>
    <li>Worsened: ${comparison.counts.worsened}</li>
    <li>Suppressed: ${comparison.counts.suppressed}</li>
    <li>Incomparable: ${comparison.counts.incomparable}</li>
  </ul>
</section>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Owerva Audit Report — ${escapeHtml(result.runId)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111; background: #fff; }
  h1, h2 { margin-top: 1.5rem; }
  table { border-collapse: collapse; width: 100%; margin-top: 0.75rem; font-size: 0.9rem; }
  th, td { border: 1px solid #d0d7de; padding: 0.5rem; text-align: left; vertical-align: top; }
  th { background: #f6f8fa; }
  code { font-family: ui-monospace, monospace; font-size: 0.85em; }
  .muted { color: #57606a; }
  .meta { background: #f6f8fa; padding: 1rem; border: 1px solid #d0d7de; border-radius: 6px; }
  .category-tabs { display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 1.5rem; }
  .category-tabs > input { position: absolute; width: 1px; height: 1px; clip-path: inset(50%); }
  .category-tabs > label { padding: 0.5rem 0.7rem; border: 1px solid #d0d7de; border-radius: 6px; cursor: pointer; }
  .category-tabs > input:checked + label { background: #e8f0ff; border-color: #4f79bd; font-weight: 600; }
  .category-tabs > input:focus-visible + label { outline: 2px solid #1558b0; outline-offset: 2px; }
  .category-panel { display: none; flex-basis: 100%; min-width: 0; }
  #report-all:checked ~ #panel-all { display: block; }
  ${categorySelectors}
  @media print { #panel-all { display: block !important; } .category-panel:not(#panel-all), .category-tabs > input, .category-tabs > label { display: none !important; } }
</style>
</head>
<body>
<h1>Owerva Audit Report</h1>
<div class="meta">
  <p><strong>Run ID:</strong> <code>${escapeHtml(result.runId)}</code></p>
  ${run ? `<p><strong>Run State:</strong> ${escapeHtml(run.state)} | <strong>Tool Version:</strong> ${escapeHtml(run.toolVersion)} | <strong>Config Digest:</strong> <code>${escapeHtml(run.configDigest)}</code></p>` : ''}
  ${exitCode !== undefined ? `<p><strong>Exit Code:</strong> ${exitCode}</p>` : ''}
  ${notice ? `<p><strong>Notice:</strong> ${escapeHtml(notice)}</p>` : ''}
  <p><strong>Summary Counts:</strong> Results: ${result.results.length} | Findings: ${result.findings.length} | Coverage Entries: ${result.coverage.length} | Artifacts: ${result.artifacts.length}</p>
</div>
${comparisonSection}
${categoryTabs}
</body>
</html>
`;
}
