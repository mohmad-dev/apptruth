import { URL } from 'node:url';
import { runDnsCheck } from './checks/dns.js';
import { loadEnvSource, runEnvInvariants } from './checks/env.js';
import { runExposureProbe } from './checks/exposure.js';
import { auditSecurityHeaders } from './checks/headers.js';
import { runEndpointCheck } from './checks/http.js';
import { runTlsCheck } from './checks/tls.js';
import type { AppTruthConfig, AppTruthReport, CheckFinding, EndpointCheckConfig } from './types.js';

export const APPTRUTH_VERSION = '1.0.0';

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const limit = Math.max(1, Math.min(concurrency, items.length));
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runNext(): Promise<void> {
    while (true) {
      const idx = nextIndex++;
      if (idx >= items.length) return;
      const item = items[idx]!;
      results[idx] = await worker(item);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runNext()));
  return results;
}

function resolveEndpointUrl(rawUrl: string, baseUrl?: string): string {
  if (/^https?:\/\//i.test(rawUrl)) {
    return rawUrl;
  }
  if (!baseUrl) {
    throw new Error(`Relative endpoint URL "${rawUrl}" requires "baseUrl" to be set.`);
  }
  return new URL(rawUrl, baseUrl).toString();
}

export function calculateTruthScore(findings: CheckFinding[]): number {
  let score = 100;
  for (const f of findings) {
    switch (f.severity) {
      case 'critical':
        score -= 30;
        break;
      case 'error':
        score -= 15;
        break;
      case 'warn':
        score -= 5;
        break;
      default:
        break;
    }
  }
  return Math.max(0, Math.min(100, score));
}

export async function runAppTruth(config: AppTruthConfig): Promise<AppTruthReport> {
  const startMs = performance.now();
  const timeoutMs = config.timeoutMs ?? 8000;
  const concurrency = config.concurrency ?? 4;
  const strict = Boolean(config.strict);
  const findings: CheckFinding[] = [];

  const endpoints: EndpointCheckConfig[] =
    config.endpoints && config.endpoints.length > 0
      ? config.endpoints.map((ep) => ({
          ...ep,
          url: resolveEndpointUrl(ep.url, config.baseUrl),
        }))
      : config.baseUrl
        ? [
            {
              id: 'root',
              url: config.baseUrl,
              expectedStatus: 200,
              auditHeaders: true,
            },
          ]
        : [];

  const primaryBaseUrl = config.baseUrl ?? endpoints[0]?.url;

  const endpointOutcomes = await mapWithConcurrency(endpoints, concurrency, async (ep) => {
    const outcome = await runEndpointCheck(ep, timeoutMs);
    const all: CheckFinding[] = [...outcome.findings];
    const shouldAuditHeaders =
      config.headers?.enabled !== false && (ep.auditHeaders ?? ep === endpoints[0]);

    if (shouldAuditHeaders && outcome.response) {
      all.push(
        ...auditSecurityHeaders(
          outcome.response.finalUrl,
          outcome.response.headers,
          config.headers,
        ),
      );
    }
    return all;
  });

  for (const group of endpointOutcomes) {
    findings.push(...group);
  }

  const parallelTasks: Promise<CheckFinding[]>[] = [];

  if (primaryBaseUrl && config.exposure?.enabled !== false) {
    parallelTasks.push(runExposureProbe(primaryBaseUrl, config.exposure, timeoutMs));
  }

  if ((config.tls?.url || primaryBaseUrl) && config.tls?.enabled !== false) {
    const tlsTarget = config.tls?.url ?? primaryBaseUrl!;
    parallelTasks.push(runTlsCheck(tlsTarget, config.tls, timeoutMs));
  }

  if (config.dns && config.dns.length > 0) {
    parallelTasks.push(
      mapWithConcurrency(config.dns, concurrency, (d) => runDnsCheck(d)).then((r) => r.flat()),
    );
  }

  const asyncGroups = await Promise.all(parallelTasks);
  for (const group of asyncGroups) {
    findings.push(...group);
  }

  if (config.env && config.env.length > 0) {
    const envSource = loadEnvSource(config.envFile);
    findings.push(...runEnvInvariants(config.env, envSource));
  }

  let passed = 0;
  let info = 0;
  let warnings = 0;
  let errors = 0;
  let critical = 0;

  for (const f of findings) {
    if (f.severity === 'pass') passed += 1;
    else if (f.severity === 'info') info += 1;
    else if (f.severity === 'warn') warnings += 1;
    else if (f.severity === 'error') errors += 1;
    else if (f.severity === 'critical') critical += 1;
  }

  const durationMs = Math.round(performance.now() - startMs);
  const ok = errors === 0 && critical === 0 && (!strict || warnings === 0);

  return {
    version: APPTRUTH_VERSION,
    timestamp: new Date().toISOString(),
    target: primaryBaseUrl ?? 'env-invariants',
    ok,
    strict,
    score: calculateTruthScore(findings),
    summary: {
      total: findings.length,
      passed,
      info,
      warnings,
      errors,
      critical,
      durationMs,
    },
    findings,
  };
}
