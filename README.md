# AppTruth

[![CI](https://github.com/mohmad-dev/apptruth/actions/workflows/ci.yml/badge.svg)](https://github.com/mohmad-dev/apptruth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/mohmad-dev/apptruth/blob/main/LICENSE)

**Zero-dependency live production truth & health verifier** for CLI, CI/CD pipelines, and post-deploy smoke verification.

Unlike static config linters or single-endpoint pingers, **AppTruth** verifies what your deployed application is *actually* serving in production:

- **HTTP Contract & JSON Assertions**: Status codes, redirect chains, latency budgets, Content-Type, body text/regex guards, and dot-path JSON assertions (`status == "ok"`, types, regexes).
- **Security Headers Audit**: Checks HSTS (`max-age`), `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` / CSP `frame-ancestors`, `Referrer-Policy`, and flags leaky headers (`X-Powered-By`, versioned `Server`).
- **Sensitive Exposure Probes**: Probes `/.env`, `/.git/HEAD`, `/phpinfo.php`, `/_debugbar/open`, `/telescope`, `/horizon`, `/actuator/env`, and `/server-status` using content-signature detection (SPA `200 OK` HTML fallbacks do not trigger false positives).
- **TLS Certificate Inspection**: Checks CA trust, negotiated protocol version, and certificate expiration thresholds (`warnDays` / `errorDays`).
- **Runtime Environment Invariants & DNS**: Validates required keys, forbidden values (`APP_DEBUG=true`), and DNS records without ever printing raw secret values.
- **CI-Native Reporters**: `pretty`, `json`, `sarif` (SARIF 2.1.0), and `github` workflow annotations.

---

## Quick Start

### Zero-config URL audit

```bash
npx @mohmad-dev/apptruth check https://your-app.example.com
```

### Manifest-driven verification (`apptruth.json`)

Generate a starter manifest:

```bash
npx @mohmad-dev/apptruth init --url https://your-app.example.com
```

Example `apptruth.json`:

```json
{
  "baseUrl": "https://your-app.example.com",
  "timeoutMs": 8000,
  "concurrency": 4,
  "strict": false,
  "endpoints": [
    {
      "id": "home",
      "url": "/",
      "expectedStatus": 200,
      "maxLatencyMs": 2500,
      "auditHeaders": true
    },
    {
      "id": "health",
      "url": "/api/health",
      "expectedStatus": 200,
      "maxLatencyMs": 1500,
      "contentType": "application/json",
      "jsonAssert": [
        { "path": "status", "equals": "ok" },
        { "path": "database.connected", "type": "boolean", "equals": true }
      ]
    }
  ],
  "headers": {
    "enabled": true,
    "requireCsp": true,
    "requireNoSniff": true,
    "requireFrameGuard": true,
    "requireReferrerPolicy": true,
    "flagLeakyHeaders": true
  },
  "exposure": {
    "enabled": true
  },
  "tls": {
    "enabled": true,
    "warnDays": 14,
    "errorDays": 7
  },
  "env": [
    { "name": "NODE_ENV", "equals": "production" },
    { "name": "APP_DEBUG", "forbiddenValues": ["true", "1"] }
  ]
}
```

Run against the manifest:

```bash
npx @mohmad-dev/apptruth check --config apptruth.json --format pretty
```

---

## GitHub Actions Usage

```yaml
name: Post-Deploy AppTruth

on:
  deployment_status:

jobs:
  verify:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mohmad-dev/apptruth@v1.0.0
        with:
          url: ${{ github.event.deployment_status.target_url }}
          format: github
          strict: 'false'
```

---

## Programmatic TypeScript / Node.js API

```ts
import { runAppTruth, formatReport } from '@mohmad-dev/apptruth';

const report = await runAppTruth({
  baseUrl: 'https://your-app.example.com',
  endpoints: [
    {
      id: 'health',
      url: '/api/health',
      expectedStatus: 200,
      jsonAssert: [{ path: 'status', equals: 'ok' }],
    },
  ],
});

console.log(formatReport(report, 'pretty'));
if (!report.ok) process.exit(1);
```

---

## CLI Options & Exit Codes

```text
apptruth check [url] [options]
apptruth init [--url <url>] [--out apptruth.json]

  -c, --config <path>   Path to apptruth.json
  -f, --format <fmt>    pretty | json | sarif | github
  --strict              Fail on warnings as well as errors/critical
  --timeout <ms>        Request timeout (default: 8000)
  --concurrency <n>     Max concurrent checks (default: 4)
  --no-exposure         Skip sensitive path exposure probes
  --no-headers          Skip security headers audit
  --no-tls              Skip TLS certificate inspection
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | All checks passed (`ok: true`) |
| `1` | One or more error/critical findings (or warnings in `--strict` mode) |
| `2` | Invalid CLI usage or configuration error |

---

## Security & Redaction Guarantees

- Sensitive request headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`) are automatically replaced with `[REDACTED]` in diagnostic details.
- Environment invariant checks never print raw secret values in terminal, JSON, SARIF, or GitHub annotations.
- Exposure probes cap response reads at 4 KB and verify content signatures to avoid false positives on SPA fallback routes.

---

## Development & Verification

```bash
npm install
npm run typecheck
npm run build
npm test
```

Verified locally: **16 tests across 4 test files** passing (`vitest run`).

---

## License

MIT © 2026 [mohmad-dev](https://github.com/mohmad-dev)
