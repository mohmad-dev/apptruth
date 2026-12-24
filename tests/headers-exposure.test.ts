import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { auditSecurityHeaders, runExposureProbe } from '../src/index.js';

let exposedServer: http.Server;
let exposedUrl: string;
let spaServer: http.Server;
let spaUrl: string;

beforeAll(async () => {
  exposedServer = http.createServer((req, res) => {
    if (req.url === '/.env') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('APP_NAME=MyApp\nAPP_KEY=base64:abcdef123456\nDB_PASSWORD=supersecret\n');
      return;
    }
    if (req.url === '/.git/HEAD') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ref: refs/heads/main\n');
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });

  spaServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><body><div id="root">SPA App</div></body></html>');
  });

  await Promise.all([
    new Promise<void>((resolve) => {
      exposedServer.listen(0, '127.0.0.1', () => {
        const addr = exposedServer.address() as AddressInfo;
        exposedUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    }),
    new Promise<void>((resolve) => {
      spaServer.listen(0, '127.0.0.1', () => {
        const addr = spaServer.address() as AddressInfo;
        spaUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    }),
  ]);
});

afterAll(async () => {
  await Promise.all([
    new Promise<void>((resolve, reject) => {
      exposedServer.close((err) => (err ? reject(err) : resolve()));
    }),
    new Promise<void>((resolve, reject) => {
      spaServer.close((err) => (err ? reject(err) : resolve()));
    }),
  ]);
});

describe('Security headers audit', () => {
  it('passes when all hardened headers are present and non-leaky', () => {
    const findings = auditSecurityHeaders('https://example.com', {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'geolocation=()',
    }, { requirePermissionsPolicy: true });

    expect(findings.every((f) => f.severity === 'pass')).toBe(true);
  });

  it('flags missing HSTS/nosniff/CSP and leaky server headers', () => {
    const findings = auditSecurityHeaders('https://example.com', {
      'x-powered-by': 'Express',
      server: 'nginx/1.24.0',
    });

    const ids = findings.filter((f) => f.severity !== 'pass').map((f) => f.id);
    expect(ids).toContain('headers:hsts');
    expect(ids).toContain('headers:csp');
    expect(ids).toContain('headers:nosniff');
    expect(ids).toContain('headers:frame-guard');
    expect(ids).toContain('headers:referrer-policy');
    expect(ids).toContain('headers:leaky:x-powered-by');
    expect(ids).toContain('headers:leaky:server-version');
  });
});

describe('Exposure probes', () => {
  it('detects exposed /.env and /.git/HEAD as critical findings', async () => {
    const findings = await runExposureProbe(exposedUrl);
    const criticalIds = findings.filter((f) => f.severity === 'critical').map((f) => f.id);
    expect(criticalIds).toContain('exposure:/.env');
    expect(criticalIds).toContain('exposure:/.git/HEAD');
  });

  it('does not false-positive on SPA 200-OK HTML fallbacks', async () => {
    const findings = await runExposureProbe(spaUrl);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe('exposure:clean');
    expect(findings[0]?.severity).toBe('pass');
  });
});
