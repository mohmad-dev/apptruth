import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const CLI_PATH = path.resolve('dist/cli.js');
let server: http.Server;
let baseUrl: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, {
        'content-type': 'text/html',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
      });
      res.end('<html><body>OK</body></html>');
      return;
    }
    if (req.url === '/fail') {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('Internal Error');
      return;
    }
    res.writeHead(404);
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

function runCli(args: string[], cwd?: string): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: cwd ?? process.cwd(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ status: code, stdout, stderr });
    });
  });
}

describe('AppTruth CLI end-to-end', () => {
  it('prints version and help with exit code 0', async () => {
    const v = await runCli(['--version']);
    expect(v.status).toBe(0);
    expect(v.stdout.trim()).toBe('1.0.0');

    const h = await runCli(['--help']);
    expect(h.status).toBe(0);
    expect(h.stdout).toContain('AppTruth v1.0.0');
  });

  it('passes against healthy local server and returns JSON report (exit 0)', async () => {
    const res = await runCli(['check', baseUrl, '--format', 'json']);
    expect(res.status).toBe(0);
    const report = JSON.parse(res.stdout) as { ok: boolean; score: number };
    expect(report.ok).toBe(true);
    expect(report.score).toBe(100);
  });

  it('returns exit code 1 when endpoint fails and exit code 2 on missing config/target', async () => {
    const failRes = await runCli(['check', `${baseUrl}/fail`, '--format', 'sarif']);
    expect(failRes.status).toBe(1);
    const sarif = JSON.parse(failRes.stdout) as { version: string };
    expect(sarif.version).toBe('2.1.0');

    const badRes = await runCli(['check', '--config', 'nonexistent-apptruth.json']);
    expect(badRes.status).toBe(2);
  });

  it('creates apptruth.json via init subcommand', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apptruth-cli-'));
    try {
      const res = await runCli(['init', '--url', 'https://prod.example.com'], dir);
      expect(res.status).toBe(0);
      const created = path.join(dir, 'apptruth.json');
      expect(fs.existsSync(created)).toBe(true);
      const parsed = JSON.parse(fs.readFileSync(created, 'utf8')) as { baseUrl: string };
      expect(parsed.baseUrl).toBe('https://prod.example.com');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
