import { URL } from 'node:url';
import type { CheckFinding, HeadersCheckConfig } from '../types.js';

export function auditSecurityHeaders(
  targetUrl: string,
  headers: Record<string, string>,
  config: HeadersCheckConfig = {},
): CheckFinding[] {
  if (config.enabled === false) {
    return [];
  }

  const findings: CheckFinding[] = [];
  const parsed = new URL(targetUrl);
  const isHttps = parsed.protocol === 'https:';

  const requireHsts = config.requireHsts ?? isHttps;
  const minHstsMaxAge = config.minHstsMaxAge ?? 15552000;
  const requireCsp = config.requireCsp ?? true;
  const requireNoSniff = config.requireNoSniff ?? true;
  const requireFrameGuard = config.requireFrameGuard ?? true;
  const requireReferrerPolicy = config.requireReferrerPolicy ?? true;
  const requirePermissionsPolicy = config.requirePermissionsPolicy ?? false;
  const flagLeakyHeaders = config.flagLeakyHeaders ?? true;

  if (requireHsts) {
    const hsts = headers['strict-transport-security'];
    if (!hsts) {
      findings.push({
        id: 'headers:hsts',
        category: 'headers',
        severity: isHttps ? 'error' : 'warn',
        target: targetUrl,
        message: 'Missing Strict-Transport-Security (HSTS) header.',
        remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains',
      });
    } else {
      const match = /max-age=(\d+)/i.exec(hsts);
      const maxAge = match ? Number(match[1]) : 0;
      if (maxAge < minHstsMaxAge) {
        findings.push({
          id: 'headers:hsts',
          category: 'headers',
          severity: 'warn',
          target: targetUrl,
          message: `HSTS max-age=${maxAge} is below recommended ${minHstsMaxAge} seconds.`,
          remediation: `Increase HSTS max-age to at least ${minHstsMaxAge}.`,
        });
      } else {
        findings.push({
          id: 'headers:hsts',
          category: 'headers',
          severity: 'pass',
          target: targetUrl,
          message: `HSTS configured (max-age=${maxAge}).`,
        });
      }
    }
  }

  const csp = headers['content-security-policy'];
  if (requireCsp) {
    if (!csp) {
      findings.push({
        id: 'headers:csp',
        category: 'headers',
        severity: 'warn',
        target: targetUrl,
        message: 'Missing Content-Security-Policy header.',
        remediation: 'Configure a Content-Security-Policy header restricting script-src and frame-ancestors.',
      });
    } else {
      findings.push({
        id: 'headers:csp',
        category: 'headers',
        severity: 'pass',
        target: targetUrl,
        message: 'Content-Security-Policy header is present.',
      });
    }
  }

  if (requireNoSniff) {
    const xcto = headers['x-content-type-options']?.toLowerCase().trim();
    if (xcto === 'nosniff') {
      findings.push({
        id: 'headers:nosniff',
        category: 'headers',
        severity: 'pass',
        target: targetUrl,
        message: 'X-Content-Type-Options: nosniff is set.',
      });
    } else {
      findings.push({
        id: 'headers:nosniff',
        category: 'headers',
        severity: 'error',
        target: targetUrl,
        message: `Expected X-Content-Type-Options: nosniff, got "${headers['x-content-type-options'] ?? '(missing)'}".`,
        remediation: 'Set X-Content-Type-Options: nosniff on all responses.',
      });
    }
  }

  if (requireFrameGuard) {
    const xfo = headers['x-frame-options'];
    const hasFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));
    if (xfo || hasFrameAncestors) {
      findings.push({
        id: 'headers:frame-guard',
        category: 'headers',
        severity: 'pass',
        target: targetUrl,
        message: 'Clickjacking protection present (X-Frame-Options or CSP frame-ancestors).',
      });
    } else {
      findings.push({
        id: 'headers:frame-guard',
        category: 'headers',
        severity: 'warn',
        target: targetUrl,
        message: 'Missing clickjacking guard (X-Frame-Options or CSP frame-ancestors).',
        remediation: 'Set X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors.',
      });
    }
  }

  if (requireReferrerPolicy) {
    const rp = headers['referrer-policy'];
    if (rp) {
      findings.push({
        id: 'headers:referrer-policy',
        category: 'headers',
        severity: 'pass',
        target: targetUrl,
        message: `Referrer-Policy set to "${rp}".`,
      });
    } else {
      findings.push({
        id: 'headers:referrer-policy',
        category: 'headers',
        severity: 'warn',
        target: targetUrl,
        message: 'Missing Referrer-Policy header.',
        remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
      });
    }
  }

  if (requirePermissionsPolicy) {
    if (headers['permissions-policy']) {
      findings.push({
        id: 'headers:permissions-policy',
        category: 'headers',
        severity: 'pass',
        target: targetUrl,
        message: 'Permissions-Policy header is present.',
      });
    } else {
      findings.push({
        id: 'headers:permissions-policy',
        category: 'headers',
        severity: 'warn',
        target: targetUrl,
        message: 'Missing Permissions-Policy header.',
        remediation: 'Set Permissions-Policy to disable unused browser APIs.',
      });
    }
  }

  if (flagLeakyHeaders) {
    const leakyNames = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'];
    for (const name of leakyNames) {
      if (headers[name]) {
        findings.push({
          id: `headers:leaky:${name}`,
          category: 'headers',
          severity: 'warn',
          target: targetUrl,
          message: `Server leaks technology header "${name}: ${headers[name]}".`,
          remediation: `Strip the ${name} header at your framework or reverse proxy.`,
        });
      }
    }

    const serverHeader = headers['server'];
    if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
      findings.push({
        id: 'headers:leaky:server-version',
        category: 'headers',
        severity: 'warn',
        target: targetUrl,
        message: `Server header exposes version details: "${serverHeader}".`,
        remediation: 'Configure server_tokens off (Nginx) or strip detailed Server banners.',
      });
    }
  }

  return findings;
}
