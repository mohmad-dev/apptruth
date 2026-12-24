import fs from 'node:fs';
import path from 'node:path';
import type { AppTruthConfig } from './types.js';

export function loadConfig(configPath: string): AppTruthConfig {
  const resolved = path.resolve(configPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Config file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid AppTruth config in ${resolved}: expected JSON object.`);
  }
  return parsed as AppTruthConfig;
}

export function generateDefaultConfig(baseUrl = 'https://example.com'): AppTruthConfig {
  const normalized = baseUrl.replace(/\/+$/, '');
  return {
    baseUrl: normalized,
    timeoutMs: 8000,
    concurrency: 4,
    strict: false,
    endpoints: [
      {
        id: 'home',
        url: `${normalized}/`,
        expectedStatus: 200,
        maxLatencyMs: 2500,
        auditHeaders: true,
      },
      {
        id: 'health',
        url: `${normalized}/api/health`,
        expectedStatus: 200,
        maxLatencyMs: 1500,
        jsonAssert: [
          { path: 'status', equals: 'ok' },
        ],
      },
    ],
    headers: {
      enabled: true,
      requireCsp: true,
      requireNoSniff: true,
      requireFrameGuard: true,
      requireReferrerPolicy: true,
      flagLeakyHeaders: true,
    },
    exposure: {
      enabled: true,
    },
    tls: {
      enabled: true,
      warnDays: 14,
      errorDays: 7,
    },
    env: [
      {
        name: 'NODE_ENV',
        equals: 'production',
      },
      {
        name: 'APP_DEBUG',
        forbiddenValues: ['true', '1'],
      },
    ],
  };
}
