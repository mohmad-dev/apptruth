#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { generateDefaultConfig, loadConfig } from './config.js';
import { formatReport } from './reporters.js';
import { APPTRUTH_VERSION, runAppTruth } from './runner.js';
import type { AppTruthConfig, ReportFormat } from './types.js';

const HELP_TEXT = `AppTruth v${APPTRUTH_VERSION} — Live production truth & health verifier

Usage:
  apptruth check [url] [options]    Run live checks against a URL or apptruth.json
  apptruth init [--url <url>]       Create a starter apptruth.json manifest

Options:
  -c, --config <path>       Path to apptruth.json (default: ./apptruth.json if present)
  -f, --format <fmt>        Output format: pretty | json | sarif | github (default: pretty)
  --strict                  Fail (exit 1) on warnings as well as errors/critical
  --timeout <ms>            Request timeout in milliseconds (default: 8000)
  --concurrency <n>         Max concurrent checks (default: 4)
  --no-exposure             Skip /.env, /.git/HEAD, and debug exposure probes
  --no-headers              Skip security headers audit
  --no-tls                  Skip TLS certificate inspection
  --out <path>              Output file path for 'init' (default: apptruth.json)
  -v, --version             Print version
  -h, --help                Show help

Exit codes:
  0  All checks passed
  1  One or more checks failed (or warnings in --strict mode)
  2  Invalid CLI usage or config error`;

interface ParsedArgs {
  command: string;
  targetUrl?: string;
  configPath?: string;
  format: ReportFormat;
  strict: boolean;
  timeoutMs?: number;
  concurrency?: number;
  noExposure: boolean;
  noHeaders: boolean;
  noTls: boolean;
  outPath: string;
  help: boolean;
  version: boolean;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const args = argv.slice(2);
  const parsed: ParsedArgs = {
    command: 'check',
    format: 'pretty',
    strict: false,
    noExposure: false,
    noHeaders: false,
    noTls: false,
    outPath: 'apptruth.json',
    help: false,
    version: false,
  };

  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === '-h' || token === '--help') {
      parsed.help = true;
    } else if (token === '-v' || token === '--version') {
      parsed.version = true;
    } else if (token === '--strict') {
      parsed.strict = true;
    } else if (token === '--no-exposure') {
      parsed.noExposure = true;
    } else if (token === '--no-headers') {
      parsed.noHeaders = true;
    } else if (token === '--no-tls') {
      parsed.noTls = true;
    } else if (token === '-c' || token === '--config') {
      const val = args[++i];
      if (!val) throw new Error(`Missing value for ${token}`);
      parsed.configPath = val;
    } else if (token === '-f' || token === '--format') {
      const val = args[++i];
      if (val !== 'pretty' && val !== 'json' && val !== 'sarif' && val !== 'github') {
        throw new Error(`Invalid format "${val ?? ''}". Expected pretty, json, sarif, or github.`);
      }
      parsed.format = val;
    } else if (token === '--timeout') {
      const val = Number(args[++i]);
      if (!Number.isFinite(val) || val <= 0) throw new Error('Invalid --timeout value.');
      parsed.timeoutMs = val;
    } else if (token === '--concurrency') {
      const val = Number(args[++i]);
      if (!Number.isFinite(val) || val < 1) throw new Error('Invalid --concurrency value.');
      parsed.concurrency = Math.floor(val);
    } else if (token === '--url') {
      const val = args[++i];
      if (!val) throw new Error('Missing value for --url');
      parsed.targetUrl = val;
    } else if (token === '--out') {
      const val = args[++i];
      if (!val) throw new Error('Missing value for --out');
      parsed.outPath = val;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option: ${token}`);
    } else {
      positionals.push(token);
    }
  }

  if (positionals.length > 0) {
    const first = positionals[0]!;
    if (first === 'check' || first === 'init') {
      parsed.command = first;
      if (positionals[1] && !parsed.targetUrl) {
        parsed.targetUrl = positionals[1];
      }
    } else if (/^https?:\/\//i.test(first)) {
      parsed.command = 'check';
      parsed.targetUrl = first;
    } else {
      throw new Error(`Unknown command "${first}". Run "apptruth --help" for usage.`);
    }
  }

  return parsed;
}

async function main(): Promise<number> {
  let opts: ParsedArgs;
  try {
    opts = parseCliArgs(process.argv);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    return 2;
  }

  if (opts.version) {
    process.stdout.write(`${APPTRUTH_VERSION}\n`);
    return 0;
  }

  if (opts.help) {
    process.stdout.write(`${HELP_TEXT}\n`);
    return 0;
  }

  if (opts.command === 'init') {
    const outFile = path.resolve(opts.outPath);
    if (fs.existsSync(outFile)) {
      process.stderr.write(`Error: ${outFile} already exists.\n`);
      return 2;
    }
    const starter = generateDefaultConfig(opts.targetUrl ?? 'https://example.com');
    fs.writeFileSync(outFile, `${JSON.stringify(starter, null, 2)}\n`, 'utf8');
    process.stdout.write(`Created ${outFile}\n`);
    return 0;
  }

  let config: AppTruthConfig = {};
  const defaultConfigPath = path.resolve('apptruth.json');

  try {
    if (opts.configPath) {
      config = loadConfig(opts.configPath);
    } else if (!opts.targetUrl && fs.existsSync(defaultConfigPath)) {
      config = loadConfig(defaultConfigPath);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    return 2;
  }

  if (opts.targetUrl) {
    config = {
      ...config,
      baseUrl: opts.targetUrl,
    };
  }

  if (!config.baseUrl && (!config.endpoints || config.endpoints.length === 0) && (!config.env || config.env.length === 0)) {
    process.stderr.write(
      'Error: Provide a target URL (`apptruth check https://example.com`) or an `apptruth.json` config.\n',
    );
    return 2;
  }

  if (opts.timeoutMs !== undefined) config.timeoutMs = opts.timeoutMs;
  if (opts.concurrency !== undefined) config.concurrency = opts.concurrency;
  if (opts.strict) config.strict = true;
  if (opts.noExposure) config.exposure = { ...config.exposure, enabled: false };
  if (opts.noHeaders) config.headers = { ...config.headers, enabled: false };
  if (opts.noTls) config.tls = { ...config.tls, enabled: false };

  const report = await runAppTruth(config);
  process.stdout.write(`${formatReport(report, opts.format)}\n`);
  return report.ok ? 0 : 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Fatal error: ${msg}\n`);
    process.exitCode = 2;
  });
