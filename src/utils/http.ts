import http from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';

export interface HttpResponseResult {
  url: string;
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  latencyMs: number;
  redirects: number;
}

export interface HttpRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  followRedirects?: boolean;
  maxRedirects?: number;
}

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
]);

export function redactHeaders(headers: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = value;
    }
  }
  return out;
}

function normalizeHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    normalized[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  }
  return normalized;
}

export async function performHttpRequest(
  targetUrl: string,
  options: HttpRequestOptions = {},
): Promise<HttpResponseResult> {
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxBytes = options.maxBytes ?? 65536;
  const followRedirects = options.followRedirects ?? true;
  const maxRedirects = options.maxRedirects ?? 5;
  const method = (options.method ?? 'GET').toUpperCase();

  let currentUrl = targetUrl;
  let redirects = 0;
  const startTotal = performance.now();

  while (true) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
    }

    const res = await singleRequest(parsed, {
      method,
      headers: options.headers,
      body: redirects === 0 ? options.body : undefined,
      timeoutMs,
      maxBytes,
    });

    const isRedirect =
      followRedirects &&
      res.statusCode >= 300 &&
      res.statusCode < 400 &&
      Boolean(res.headers['location']);

    if (isRedirect && redirects < maxRedirects) {
      const location = res.headers['location']!;
      currentUrl = new URL(location, currentUrl).toString();
      redirects += 1;
      continue;
    }

    return {
      url: targetUrl,
      finalUrl: currentUrl,
      statusCode: res.statusCode,
      headers: res.headers,
      body: res.body,
      truncated: res.truncated,
      latencyMs: Math.round(performance.now() - startTotal),
      redirects,
    };
  }
}

function singleRequest(
  parsedUrl: URL,
  opts: {
    method: string;
    headers?: Record<string, string>;
    body?: string;
    timeoutMs: number;
    maxBytes: number;
  },
): Promise<{
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
}> {
  return new Promise((resolve, reject) => {
    const transport = parsedUrl.protocol === 'https:' ? https : http;
    const reqHeaders: Record<string, string> = {
      'user-agent': 'AppTruth/1.0.0',
      accept: 'application/json, text/html, text/plain;q=0.9, */*;q=0.8',
      ...opts.headers,
    };

    if (opts.body !== undefined && reqHeaders['content-length'] === undefined) {
      reqHeaders['content-length'] = String(Buffer.byteLength(opts.body, 'utf8'));
    }

    const req = transport.request(
      parsedUrl,
      {
        method: opts.method,
        headers: reqHeaders,
        timeout: opts.timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: normalizeHeaders(res.headers),
            body: Buffer.concat(chunks).toString('utf8'),
            truncated,
          });
        };

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const remaining = opts.maxBytes - totalBytes;
          if (remaining <= 0) {
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          if (chunk.length > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            totalBytes += remaining;
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
          totalBytes += chunk.length;
        });

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => {
          if (settled) return;
          if (truncated) {
            finish();
            return;
          }
          settled = true;
          reject(err);
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${opts.timeoutMs}ms`));
    });

    req.on('error', (err) => {
      reject(err);
    });

    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}
