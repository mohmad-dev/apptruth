import dns from 'node:dns/promises';
import type { CheckFinding, DnsCheckConfig } from '../types.js';

export async function runDnsCheck(check: DnsCheckConfig): Promise<CheckFinding[]> {
  const rrtype = check.type ?? 'A';
  const target = `${check.hostname} (${rrtype})`;

  try {
    let values: string[];
    if (rrtype === 'TXT') {
      const records = await dns.resolveTxt(check.hostname);
      values = records.map((chunks) => chunks.join(''));
    } else if (rrtype === 'CNAME') {
      values = await dns.resolveCname(check.hostname);
    } else if (rrtype === 'AAAA') {
      values = await dns.resolve6(check.hostname);
    } else {
      values = await dns.resolve4(check.hostname);
    }

    if (values.length === 0) {
      return [
        {
          id: `dns:${check.hostname}:${rrtype}`,
          category: 'dns',
          severity: 'error',
          target,
          message: `No ${rrtype} DNS records returned for ${check.hostname}.`,
          remediation: `Verify ${rrtype} DNS record propagation for ${check.hostname}.`,
        },
      ];
    }

    if (check.includes && check.includes.length > 0) {
      const missing = check.includes.filter(
        (expected) => !values.some((val) => val.includes(expected)),
      );
      if (missing.length > 0) {
        return [
          {
            id: `dns:${check.hostname}:${rrtype}`,
            category: 'dns',
            severity: 'error',
            target,
            message: `DNS ${rrtype} records for ${check.hostname} missing expected entries: ${missing.join(', ')}.`,
            remediation: `Update DNS ${rrtype} records for ${check.hostname}.`,
          },
        ];
      }
    }

    return [
      {
        id: `dns:${check.hostname}:${rrtype}`,
        category: 'dns',
        severity: 'pass',
        target,
        message: `DNS ${rrtype} resolved (${values.length} record(s)).`,
        details: { records: values },
      },
    ];
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return [
      {
        id: `dns:${check.hostname}:${rrtype}`,
        category: 'dns',
        severity: 'error',
        target,
        message: `DNS ${rrtype} lookup failed for ${check.hostname}: ${msg}`,
        remediation: `Verify DNS configuration and resolver connectivity for ${check.hostname}.`,
      },
    ];
  }
}
