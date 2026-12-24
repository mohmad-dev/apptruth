import tls from 'node:tls';
import { URL } from 'node:url';
import type { CheckFinding, TlsCheckConfig } from '../types.js';

export async function runTlsCheck(
  targetUrl: string,
  config: TlsCheckConfig = {},
  defaultTimeoutMs = 6000,
): Promise<CheckFinding[]> {
  if (config.enabled === false) {
    return [];
  }

  const parsed = new URL(config.url ?? targetUrl);
  if (parsed.protocol !== 'https:') {
    return [
      {
        id: 'tls:skipped',
        category: 'tls',
        severity: 'info',
        target: parsed.toString(),
        message: `TLS check skipped for non-HTTPS URL (${parsed.protocol}).`,
      },
    ];
  }

  const port = parsed.port ? Number(parsed.port) : 443;
  const host = parsed.hostname;
  const timeoutMs = config.timeoutMs ?? defaultTimeoutMs;
  const warnDays = config.warnDays ?? 14;
  const errorDays = config.errorDays ?? 7;

  return new Promise((resolve) => {
    const findings: CheckFinding[] = [];
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      resolve(findings);
    };

    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const authorized = socket.authorized;
          const authError = socket.authorizationError;
          const protocol = socket.getProtocol() ?? 'unknown';
          const cert = socket.getPeerCertificate();

          if (!authorized) {
            findings.push({
              id: 'tls:trust',
              category: 'tls',
              severity: 'critical',
              target: parsed.toString(),
              message: `TLS certificate is NOT trusted by system CAs: ${String(authError ?? 'unknown error')}.`,
              remediation: 'Install a valid CA-signed certificate with full intermediate chain.',
            });
          } else {
            findings.push({
              id: 'tls:trust',
              category: 'tls',
              severity: 'pass',
              target: parsed.toString(),
              message: `TLS certificate is trusted (${protocol}).`,
            });
          }

          if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3') {
            findings.push({
              id: 'tls:protocol',
              category: 'tls',
              severity: 'error',
              target: parsed.toString(),
              message: `Deprecated TLS protocol negotiated: ${protocol}.`,
              remediation: 'Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.',
            });
          }

          if (cert && cert.valid_to) {
            const expiryMs = Date.parse(cert.valid_to);
            const daysRemaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            if (daysRemaining < 0) {
              findings.push({
                id: 'tls:expiry',
                category: 'tls',
                severity: 'critical',
                target: parsed.toString(),
                message: `TLS certificate expired ${Math.abs(daysRemaining)} day(s) ago (${cert.valid_to}).`,
                remediation: 'Renew and reload the TLS certificate immediately.',
              });
            } else if (daysRemaining <= errorDays) {
              findings.push({
                id: 'tls:expiry',
                category: 'tls',
                severity: 'error',
                target: parsed.toString(),
                message: `TLS certificate expires in ${daysRemaining} day(s) (${cert.valid_to}).`,
                remediation: 'Renew TLS certificate urgently and check ACME/Certbot auto-renewal.',
              });
            } else if (daysRemaining <= warnDays) {
              findings.push({
                id: 'tls:expiry',
                category: 'tls',
                severity: 'warn',
                target: parsed.toString(),
                message: `TLS certificate expires soon in ${daysRemaining} day(s) (${cert.valid_to}).`,
                remediation: 'Verify automated certificate renewal is healthy.',
              });
            } else {
              findings.push({
                id: 'tls:expiry',
                category: 'tls',
                severity: 'pass',
                target: parsed.toString(),
                message: `TLS certificate valid for ${daysRemaining} more day(s).`,
                details: { validTo: cert.valid_to, protocol },
              });
            }
          }
        } finally {
          socket.end();
          finish();
        }
      },
    );

    socket.on('timeout', () => {
      findings.push({
        id: 'tls:connect',
        category: 'tls',
        severity: 'error',
        target: parsed.toString(),
        message: `TLS handshake timed out after ${timeoutMs}ms.`,
        remediation: 'Check port 443 connectivity and TLS termination configuration.',
      });
      socket.destroy();
      finish();
    });

    socket.on('error', (err) => {
      findings.push({
        id: 'tls:connect',
        category: 'tls',
        severity: 'error',
        target: parsed.toString(),
        message: `TLS connection failed: ${err.message}`,
        remediation: 'Ensure HTTPS is enabled and reachable on the target port.',
      });
      finish();
    });
  });
}
