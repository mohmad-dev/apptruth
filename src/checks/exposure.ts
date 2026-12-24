import { URL } from 'node:url';
import type { CheckFinding, ExposureCheckConfig } from '../types.js';
import { performHttpRequest } from '../utils/http.js';

interface ExposureRule {
  path: string;
  label: string;
  detect: (body: string, contentType: string) => boolean;
  remediation: string;
}

const DEFAULT_EXPOSURE_RULES: ExposureRule[] = [
  {
    path: '/.env',
    label: 'Environment file (.env)',
    detect: (body, contentType) => {
      if (contentType.includes('text/html') && /<html/i.test(body)) return false;
      return /(?:^|\n)\s*(?:APP_KEY|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET|DATABASE_URL|JWT_SECRET|OPENAI_API_KEY)\s*=/.test(
        body,
      ) || (/^[A-Z][A-Z0-9_]{2,}\s*=.+/m.test(body) && !/<html/i.test(body));
    },
    remediation: 'Block dotfile access at the web server/CDN and rotate all exposed secrets immediately.',
  },
  {
    path: '/.git/HEAD',
    label: 'Git repository metadata (.git/HEAD)',
    detect: (body, contentType) => {
      if (contentType.includes('text/html') && /<html/i.test(body)) return false;
      return /^ref:\s+refs\//m.test(body) || /^[0-9a-f]{40}\s*$/i.test(body.trim());
    },
    remediation: 'Deny access to /.git/* in Nginx/Apache/CDN and verify no source history was leaked.',
  },
  {
    path: '/phpinfo.php',
    label: 'PHP phpinfo() diagnostics',
    detect: (body) => /phpinfo\(\)|PHP Version\s+\d+\.\d+/i.test(body),
    remediation: 'Delete phpinfo.php from the public web root immediately.',
  },
  {
    path: '/_debugbar/open',
    label: 'Laravel Debugbar endpoint',
    detect: (body, contentType) =>
      contentType.includes('application/json') && (body.includes('__meta') || body.includes('phpdebugbar')),
    remediation: 'Set APP_DEBUG=false and disable Debugbar in production.',
  },
  {
    path: '/telescope',
    label: 'Laravel Telescope dashboard',
    detect: (body) => /Laravel Telescope/i.test(body) && /telescope/i.test(body),
    remediation: 'Restrict Telescope with gate authorization or disable it in production.',
  },
  {
    path: '/horizon',
    label: 'Laravel Horizon dashboard',
    detect: (body) => /Laravel Horizon/i.test(body) && /horizon/i.test(body),
    remediation: 'Protect Horizon with Horizon::auth() in production.',
  },
  {
    path: '/actuator/env',
    label: 'Spring Boot Actuator env endpoint',
    detect: (body, contentType) =>
      contentType.includes('json') && (body.includes('activeProfiles') || body.includes('propertySources')),
    remediation: 'Restrict or disable /actuator/env in production Spring Security config.',
  },
  {
    path: '/server-status',
    label: 'Apache server-status page',
    detect: (body) => /Apache Server Status/i.test(body),
    remediation: 'Restrict mod_status (/server-status) to localhost or internal IPs only.',
  },
];

export async function runExposureProbe(
  baseUrl: string,
  config: ExposureCheckConfig = {},
  defaultTimeoutMs = 5000,
): Promise<CheckFinding[]> {
  if (config.enabled === false) {
    return [];
  }

  const resolvedBase = config.baseUrl ?? baseUrl;
  const timeoutMs = config.timeoutMs ?? defaultTimeoutMs;
  const customPaths = config.paths;
  const rules: ExposureRule[] = customPaths
    ? customPaths.map((p) => {
        const normalizedPath = p.startsWith('/') ? p : `/${p}`;
        const existing = DEFAULT_EXPOSURE_RULES.find((r) => r.path === normalizedPath);
        return (
          existing ?? {
            path: normalizedPath,
            label: `Sensitive path (${normalizedPath})`,
            detect: (body, contentType) =>
              !(contentType.includes('text/html') && /<html/i.test(body)) && body.trim().length > 0,
            remediation: `Restrict public access to ${normalizedPath}.`,
          }
        );
      })
    : DEFAULT_EXPOSURE_RULES;

  const findings: CheckFinding[] = [];
  let exposedCount = 0;

  for (const rule of rules) {
    const probeUrl = new URL(rule.path, resolvedBase).toString();
    try {
      const res = await performHttpRequest(probeUrl, {
        method: 'GET',
        timeoutMs,
        maxBytes: 4096,
        followRedirects: false,
      });

      const ct = res.headers['content-type'] ?? '';
      if (res.statusCode >= 200 && res.statusCode < 300 && rule.detect(res.body, ct)) {
        exposedCount += 1;
        findings.push({
          id: `exposure:${rule.path}`,
          category: 'exposure',
          severity: 'critical',
          target: probeUrl,
          message: `CRITICAL: ${rule.label} appears publicly accessible (HTTP ${res.statusCode}).`,
          remediation: rule.remediation,
          details: { statusCode: res.statusCode },
        });
      }
    } catch {
      // Unreachable/timed-out probe does not constitute an exposure.
    }
  }

  if (exposedCount === 0) {
    findings.push({
      id: 'exposure:clean',
      category: 'exposure',
      severity: 'pass',
      target: resolvedBase,
      message: `No sensitive files or debug endpoints exposed across ${rules.length} probes.`,
    });
  }

  return findings;
}
