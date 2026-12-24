import type { CheckFinding, EndpointCheckConfig, JsonAssertion } from '../types.js';
import { performHttpRequest, redactHeaders, type HttpResponseResult } from '../utils/http.js';

export interface EndpointCheckOutcome {
  findings: CheckFinding[];
  response?: HttpResponseResult;
}

function getJsonPathValue(data: unknown, dotPath: string): { found: boolean; value: unknown } {
  const parts = dotPath.split('.').filter((p) => p.length > 0);
  let current: unknown = data;

  for (const part of parts) {
    if (current === null || current === undefined) {
      return { found: false, value: undefined };
    }
    if (Array.isArray(current)) {
      const idx = Number(part);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) {
        return { found: false, value: undefined };
      }
      current = current[idx];
      continue;
    }
    if (typeof current === 'object') {
      const record = current as Record<string, unknown>;
      if (!(part in record)) {
        return { found: false, value: undefined };
      }
      current = record[part];
      continue;
    }
    return { found: false, value: undefined };
  }

  return { found: true, value: current };
}

function detectJsonType(value: unknown): JsonAssertion['type'] | 'null' | 'undefined' {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  const t = typeof value;
  if (t === 'string' || t === 'number' || t === 'boolean' || t === 'object') {
    return t;
  }
  return 'undefined';
}

function evaluateJsonAssertion(
  data: unknown,
  assertion: JsonAssertion,
  target: string,
  checkId: string,
): CheckFinding {
  const { found, value } = getJsonPathValue(data, assertion.path);

  if (assertion.exists === false) {
    if (found) {
      return {
        id: `${checkId}:json:${assertion.path}`,
        category: 'http',
        severity: 'error',
        target,
        message: `Expected JSON path "${assertion.path}" to be absent, but it exists.`,
        remediation: `Remove or omit "${assertion.path}" from the endpoint payload.`,
      };
    }
    return {
      id: `${checkId}:json:${assertion.path}`,
      category: 'http',
      severity: 'pass',
      target,
      message: `JSON path "${assertion.path}" is absent as expected.`,
    };
  }

  if (!found) {
    return {
      id: `${checkId}:json:${assertion.path}`,
      category: 'http',
      severity: 'error',
      target,
      message: `Expected JSON path "${assertion.path}" to exist, but it was missing.`,
      remediation: `Ensure the endpoint JSON response includes "${assertion.path}".`,
    };
  }

  if (assertion.type !== undefined) {
    const actualType = detectJsonType(value);
    if (actualType !== assertion.type) {
      return {
        id: `${checkId}:json:${assertion.path}`,
        category: 'http',
        severity: 'error',
        target,
        message: `JSON path "${assertion.path}" has type "${actualType}", expected "${assertion.type}".`,
        remediation: `Return a "${assertion.type}" value at "${assertion.path}".`,
      };
    }
  }

  if (assertion.equals !== undefined && value !== assertion.equals) {
    return {
      id: `${checkId}:json:${assertion.path}`,
      category: 'http',
      severity: 'error',
      target,
      message: `JSON path "${assertion.path}" equals ${JSON.stringify(value)}, expected ${JSON.stringify(assertion.equals)}.`,
      remediation: `Investigate why "${assertion.path}" returned ${JSON.stringify(value)} instead of ${JSON.stringify(assertion.equals)}.`,
    };
  }

  if (assertion.regex !== undefined) {
    const re = new RegExp(assertion.regex);
    if (typeof value !== 'string' || !re.test(value)) {
      return {
        id: `${checkId}:json:${assertion.path}`,
        category: 'http',
        severity: 'error',
        target,
        message: `JSON path "${assertion.path}" did not match regex /${assertion.regex}/.`,
        remediation: `Ensure "${assertion.path}" returns a string matching /${assertion.regex}/.`,
      };
    }
  }

  return {
    id: `${checkId}:json:${assertion.path}`,
    category: 'http',
    severity: 'pass',
    target,
    message: `JSON assertion passed for "${assertion.path}".`,
  };
}

export async function runEndpointCheck(
  check: EndpointCheckConfig,
  defaultTimeoutMs = 8000,
): Promise<EndpointCheckOutcome> {
  const checkId = check.id ?? `http:${check.url}`;
  const findings: CheckFinding[] = [];
  const timeoutMs = check.timeoutMs ?? defaultTimeoutMs;

  let res: HttpResponseResult;
  try {
    res = await performHttpRequest(check.url, {
      method: check.method,
      headers: check.headers,
      body: check.body,
      timeoutMs,
      followRedirects: check.followRedirects,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    findings.push({
      id: `${checkId}:request`,
      category: 'http',
      severity: 'critical',
      target: check.url,
      message: `HTTP request failed: ${message}`,
      remediation: 'Verify DNS, service availability, firewall rules, and endpoint URL.',
      details: check.headers ? { requestHeaders: redactHeaders(check.headers) } : undefined,
    });
    return { findings };
  }

  const expectedStatuses = check.expectedStatus === undefined
    ? [200]
    : Array.isArray(check.expectedStatus)
      ? check.expectedStatus
      : [check.expectedStatus];

  if (expectedStatuses.includes(res.statusCode)) {
    findings.push({
      id: `${checkId}:status`,
      category: 'http',
      severity: 'pass',
      target: res.finalUrl,
      message: `HTTP ${res.statusCode} matched expected status (${res.latencyMs}ms).`,
      details: { statusCode: res.statusCode, latencyMs: res.latencyMs, redirects: res.redirects },
    });
  } else {
    findings.push({
      id: `${checkId}:status`,
      category: 'http',
      severity: 'error',
      target: res.finalUrl,
      message: `Expected HTTP ${expectedStatuses.join('|')}, got ${res.statusCode} (${res.latencyMs}ms).`,
      remediation: 'Inspect application logs, routing rules, or upstream reverse proxy.',
      details: { statusCode: res.statusCode, expectedStatuses, latencyMs: res.latencyMs },
    });
  }

  if (check.maxLatencyMs !== undefined) {
    if (res.latencyMs <= check.maxLatencyMs) {
      findings.push({
        id: `${checkId}:latency`,
        category: 'http',
        severity: 'pass',
        target: res.finalUrl,
        message: `Latency ${res.latencyMs}ms is within budget (${check.maxLatencyMs}ms).`,
      });
    } else {
      findings.push({
        id: `${checkId}:latency`,
        category: 'http',
        severity: 'warn',
        target: res.finalUrl,
        message: `Latency ${res.latencyMs}ms exceeded budget of ${check.maxLatencyMs}ms.`,
        remediation: 'Profile cold starts, slow database queries, or missing edge caching.',
      });
    }
  }

  if (check.contentType !== undefined) {
    const actualCt = res.headers['content-type'] ?? '';
    if (actualCt.toLowerCase().includes(check.contentType.toLowerCase())) {
      findings.push({
        id: `${checkId}:content-type`,
        category: 'http',
        severity: 'pass',
        target: res.finalUrl,
        message: `Content-Type matches "${check.contentType}".`,
      });
    } else {
      findings.push({
        id: `${checkId}:content-type`,
        category: 'http',
        severity: 'error',
        target: res.finalUrl,
        message: `Expected Content-Type containing "${check.contentType}", got "${actualCt || '(none)'}".`,
        remediation: 'Ensure the endpoint sets the expected Content-Type response header.',
      });
    }
  }

  if (check.bodyIncludes) {
    for (const needle of check.bodyIncludes) {
      if (res.body.includes(needle)) {
        findings.push({
          id: `${checkId}:includes:${needle}`,
          category: 'http',
          severity: 'pass',
          target: res.finalUrl,
          message: `Response body includes "${needle}".`,
        });
      } else {
        findings.push({
          id: `${checkId}:includes:${needle}`,
          category: 'http',
          severity: 'error',
          target: res.finalUrl,
          message: `Response body does not include required text "${needle}".`,
          remediation: 'Check if an error page, maintenance screen, or partial render was served.',
        });
      }
    }
  }

  if (check.bodyExcludes) {
    for (const forbidden of check.bodyExcludes) {
      if (!res.body.includes(forbidden)) {
        findings.push({
          id: `${checkId}:excludes:${forbidden}`,
          category: 'http',
          severity: 'pass',
          target: res.finalUrl,
          message: `Response body does not contain "${forbidden}".`,
        });
      } else {
        findings.push({
          id: `${checkId}:excludes:${forbidden}`,
          category: 'http',
          severity: 'error',
          target: res.finalUrl,
          message: `Response body contains forbidden text "${forbidden}".`,
          remediation: 'Remove debug output, stack traces, or unexpected fallback markers.',
        });
      }
    }
  }

  if (check.bodyRegex !== undefined) {
    const re = new RegExp(check.bodyRegex);
    if (re.test(res.body)) {
      findings.push({
        id: `${checkId}:body-regex`,
        category: 'http',
        severity: 'pass',
        target: res.finalUrl,
        message: `Response body matched /${check.bodyRegex}/.`,
      });
    } else {
      findings.push({
        id: `${checkId}:body-regex`,
        category: 'http',
        severity: 'error',
        target: res.finalUrl,
        message: `Response body did not match /${check.bodyRegex}/.`,
        remediation: 'Verify response payload format matches the expected pattern.',
      });
    }
  }

  if (check.jsonAssert && check.jsonAssert.length > 0) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(res.body);
    } catch {
      findings.push({
        id: `${checkId}:json-parse`,
        category: 'http',
        severity: 'error',
        target: res.finalUrl,
        message: 'Expected valid JSON response for jsonAssert, but JSON.parse failed.',
        remediation: 'Return valid JSON from the health/API endpoint.',
      });
      return { findings, response: res };
    }

    for (const assertion of check.jsonAssert) {
      findings.push(evaluateJsonAssertion(parsed, assertion, res.finalUrl, checkId));
    }
  }

  return { findings, response: res };
}
