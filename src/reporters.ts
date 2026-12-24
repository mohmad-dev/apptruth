import type { AppTruthReport, CheckFinding, CheckSeverity, ReportFormat } from './types.js';

function severityLabel(severity: CheckSeverity): string {
  switch (severity) {
    case 'critical':
      return '[CRITICAL]';
    case 'error':
      return '[ERROR]   ';
    case 'warn':
      return '[WARN]    ';
    case 'info':
      return '[INFO]    ';
    case 'pass':
      return '[PASS]    ';
  }
}

export function formatPretty(report: AppTruthReport): string {
  const lines: string[] = [];
  lines.push(`AppTruth v${report.version} — Target: ${report.target}`);
  lines.push(
    `Result: ${report.ok ? 'PASS' : 'FAIL'} | Truth Score: ${report.score}/100 | Duration: ${report.summary.durationMs}ms`,
  );
  lines.push(
    `Summary: ${report.summary.passed} passed, ${report.summary.warnings} warnings, ${report.summary.errors} errors, ${report.summary.critical} critical (${report.summary.total} checks)`,
  );
  lines.push('');

  for (const f of report.findings) {
    lines.push(`${severityLabel(f.severity)} [${f.category}] ${f.target} — ${f.message}`);
    if (f.remediation && f.severity !== 'pass' && f.severity !== 'info') {
      lines.push(`           Fix: ${f.remediation}`);
    }
  }

  return lines.join('\n');
}

export function formatJson(report: AppTruthReport): string {
  return JSON.stringify(report, null, 2);
}

function mapSarifLevel(severity: CheckSeverity): 'error' | 'warning' | 'note' | 'none' {
  switch (severity) {
    case 'critical':
    case 'error':
      return 'error';
    case 'warn':
      return 'warning';
    case 'info':
      return 'note';
    case 'pass':
      return 'none';
  }
}

export function formatSarif(report: AppTruthReport): string {
  const actionable = report.findings.filter((f) => f.severity !== 'pass');
  const ruleMap = new Map<string, CheckFinding>();
  for (const f of actionable) {
    if (!ruleMap.has(f.id)) {
      ruleMap.set(f.id, f);
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AppTruth',
            version: report.version,
            informationUri: 'https://github.com/mohmad-dev/apptruth',
            rules: Array.from(ruleMap.values()).map((f) => ({
              id: f.id,
              shortDescription: { text: `[${f.category}] ${f.id}` },
              help: f.remediation ? { text: f.remediation } : undefined,
            })),
          },
        },
        results: actionable.map((f) => ({
          ruleId: f.id,
          level: mapSarifLevel(f.severity),
          message: {
            text: f.remediation ? `${f.message} Fix: ${f.remediation}` : f.message,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.target,
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatGithub(report: AppTruthReport): string {
  const lines: string[] = [];
  for (const f of report.findings) {
    if (f.severity === 'critical' || f.severity === 'error') {
      lines.push(`::error title=${f.id} (${f.target})::${f.message}`);
    } else if (f.severity === 'warn') {
      lines.push(`::warning title=${f.id} (${f.target})::${f.message}`);
    }
  }
  lines.push(
    `::notice title=AppTruth::${report.ok ? 'PASS' : 'FAIL'} — Score ${report.score}/100 (${report.summary.passed} passed, ${report.summary.warnings} warnings, ${report.summary.errors} errors, ${report.summary.critical} critical)`,
  );
  return lines.join('\n');
}

export function formatReport(report: AppTruthReport, format: ReportFormat): string {
  switch (format) {
    case 'json':
      return formatJson(report);
    case 'sarif':
      return formatSarif(report);
    case 'github':
      return formatGithub(report);
    case 'pretty':
    default:
      return formatPretty(report);
  }
}
