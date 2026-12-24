import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  calculateTruthScore,
  formatReport,
  generateDefaultConfig,
  loadConfig,
  parseEnvContent,
  runAppTruth,
  runEnvInvariants,
} from '../src/index.js';

let server: http.Server;
let baseUrl: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === '/ok') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
      });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    res.writeHead(404);
    res.end('nope');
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

describe('Environment invariants & redaction', () => {
  it('validates invariants without ever exposing secret values', () => {
    const secretVal = 'sk_live_VERY_SENSITIVE_VALUE_999';
    const envMap = parseEnvContent(`
      NODE_ENV=production
      APP_DEBUG=true
      STRIPE_KEY="${secretVal}"
    `);

    const findings = runEnvInvariants(
      [
        { name: 'NODE_ENV', equals: 'production' },
        { name: 'APP_DEBUG', forbiddenValues: ['true', '1'] },
        { name: 'STRIPE_KEY', required: true, matches: '^sk_live_' },
        { name: 'MISSING_VAR', required: true },
      ],
      envMap,
    );

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(secretVal);
    expect(findings.find((f) => f.target === 'NODE_ENV')?.severity).toBe('pass');
    expect(findings.find((f) => f.target === 'APP_DEBUG')?.severity).toBe('critical');
    expect(findings.find((f) => f.target === 'STRIPE_KEY')?.severity).toBe('pass');
    expect(findings.find((f) => f.target === 'MISSING_VAR')?.severity).toBe('error');
  });
});

describe('Runner, Truth Score, Reporters & Config', () => {
  it('computes score and formats pretty, json, sarif 2.1.0, and github outputs', async () => {
    const report = await runAppTruth({
      baseUrl,
      endpoints: [
        {
          id: 'ok-endpoint',
          url: '/ok',
          expectedStatus: 200,
          jsonAssert: [{ path: 'status', equals: 'ok' }],
          auditHeaders: true,
        },
      ],
      exposure: { enabled: true },
      tls: { enabled: true },
    });

    expect(report.ok).toBe(true);
    expect(report.score).toBe(100);

    const sarif = JSON.parse(formatReport(report, 'sarif')) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('AppTruth');

    const json = JSON.parse(formatReport(report, 'json')) as { score: number; ok: boolean };
    expect(json.score).toBe(100);
    expect(json.ok).toBe(true);

    const gh = formatReport(report, 'github');
    expect(gh).toContain('::notice title=AppTruth::PASS');

    const pretty = formatReport(report, 'pretty');
    expect(pretty).toContain('Truth Score: 100/100');
  });

  it('bounds score between 0 and 100 and enforces strict mode', () => {
    const score = calculateTruthScore([
      { id: '1', category: 'exposure', severity: 'critical', target: 'a', message: 'm' },
      { id: '2', category: 'http', severity: 'error', target: 'a', message: 'm' },
      { id: '3', category: 'headers', severity: 'warn', target: 'a', message: 'm' },
    ]);
    expect(score).toBe(50);

    const zeroScore = calculateTruthScore([
      { id: '1', category: 'exposure', severity: 'critical', target: 'a', message: 'm' },
      { id: '2', category: 'exposure', severity: 'critical', target: 'a', message: 'm' },
      { id: '3', category: 'exposure', severity: 'critical', target: 'a', message: 'm' },
      { id: '4', category: 'exposure', severity: 'critical', target: 'a', message: 'm' },
    ]);
    expect(zeroScore).toBe(0);
  });

  it('generates and loads apptruth.json configs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apptruth-cfg-'));
    try {
      const cfgPath = path.join(dir, 'apptruth.json');
      const starter = generateDefaultConfig('https://api.example.com/');
      fs.writeFileSync(cfgPath, JSON.stringify(starter, null, 2), 'utf8');
      const loaded = loadConfig(cfgPath);
      expect(loaded.baseUrl).toBe('https://api.example.com');
      expect(loaded.endpoints).toHaveLength(2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
