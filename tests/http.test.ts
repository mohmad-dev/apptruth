import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { redactHeaders, runEndpointCheck } from '../src/index.js';

let server: http.Server;
let baseUrl: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          status: 'ok',
          services: { db: { connected: true, latency: 4 } },
          version: '2.4.1',
        }),
      );
      return;
    }

    if (req.url === '/redirect') {
      res.writeHead(302, { location: '/health' });
      res.end();
      return;
    }

    if (req.url === '/slow') {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('ok');
      }, 80);
      return;
    }

    if (req.url === '/broken') {
      res.writeHead(503, { 'content-type': 'text/html' });
      res.end('<html><body>Application Error: SQLSTATE[HY000]</body></html>');
      return;
    }

    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
});

describe('HTTP endpoint contract checks', () => {
  it('passes status, content-type, and nested JSON assertions', async () => {
    const outcome = await runEndpointCheck({
      id: 'api-health',
      url: `${baseUrl}/health`,
      expectedStatus: 200,
      contentType: 'application/json',
      jsonAssert: [
        { path: 'status', equals: 'ok' },
        { path: 'services.db.connected', type: 'boolean', equals: true },
        { path: 'services.db.latency', type: 'number' },
        { path: 'version', regex: '^\\d+\\.\\d+\\.\\d+$' },
        { path: 'secretDebug', exists: false },
      ],
    });

    const failures = outcome.findings.filter((f) => f.severity !== 'pass');
    expect(failures).toHaveLength(0);
    expect(outcome.findings.length).toBeGreaterThanOrEqual(7);
  });

  it('follows redirects and validates the final response', async () => {
    const outcome = await runEndpointCheck({
      url: `${baseUrl}/redirect`,
      expectedStatus: 200,
      jsonAssert: [{ path: 'status', equals: 'ok' }],
    });

    expect(outcome.response?.redirects).toBe(1);
    expect(outcome.response?.finalUrl).toBe(`${baseUrl}/health`);
    expect(outcome.findings.every((f) => f.severity === 'pass')).toBe(true);
  });

  it('flags status mismatch, forbidden error strings, and latency budget violations', async () => {
    const broken = await runEndpointCheck({
      url: `${baseUrl}/broken`,
      expectedStatus: 200,
      bodyIncludes: ['Healthy'],
      bodyExcludes: ['SQLSTATE'],
    });

    const errorIds = broken.findings.filter((f) => f.severity === 'error').map((f) => f.id);
    expect(errorIds.some((id) => id.endsWith(':status'))).toBe(true);
    expect(errorIds.some((id) => id.includes(':includes:'))).toBe(true);
    expect(errorIds.some((id) => id.includes(':excludes:'))).toBe(true);

    const slow = await runEndpointCheck({
      url: `${baseUrl}/slow`,
      maxLatencyMs: 15,
    });
    expect(slow.findings.some((f) => f.severity === 'warn' && f.id.endsWith(':latency'))).toBe(true);
  });

  it('redacts sensitive request headers cleanly', () => {
    const redacted = redactHeaders({
      Authorization: 'Bearer super-secret-token',
      'X-Api-Key': 'sk_live_12345',
      Accept: 'application/json',
    });

    expect(redacted['Authorization']).toBe('[REDACTED]');
    expect(redacted['X-Api-Key']).toBe('[REDACTED]');
    expect(redacted['Accept']).toBe('application/json');
  });
});
