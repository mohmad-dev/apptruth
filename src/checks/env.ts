import fs from 'node:fs';
import type { CheckFinding, EnvInvariantConfig } from '../types.js';

export function parseEnvContent(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cleaned = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eqIndex = cleaned.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = cleaned.slice(0, eqIndex).trim();
    let val = cleaned.slice(eqIndex + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

export function loadEnvSource(envFile?: string): Record<string, string | undefined> {
  if (!envFile) {
    return process.env;
  }
  const content = fs.readFileSync(envFile, 'utf8');
  return parseEnvContent(content);
}

export function runEnvInvariants(
  invariants: EnvInvariantConfig[],
  envSource: Record<string, string | undefined> = process.env,
): CheckFinding[] {
  const findings: CheckFinding[] = [];

  for (const rule of invariants) {
    const value = envSource[rule.name];
    const hasValue = value !== undefined && value.trim().length > 0;

    if (rule.required && !hasValue) {
      findings.push({
        id: `env:${rule.name}:required`,
        category: 'env',
        severity: 'error',
        target: rule.name,
        message: `Required environment variable "${rule.name}" is missing or empty.`,
        remediation: `Set "${rule.name}" in the production environment or secret manager.`,
      });
      continue;
    }

    if (rule.equals !== undefined) {
      if (value !== rule.equals) {
        findings.push({
          id: `env:${rule.name}:equals`,
          category: 'env',
          severity: 'error',
          target: rule.name,
          message: `Environment invariant failed: "${rule.name}" must equal "${rule.equals}".`,
          remediation: `Update "${rule.name}" to "${rule.equals}" for production safety.`,
        });
        continue;
      }
    }

    if (rule.notEquals !== undefined && value === rule.notEquals) {
      findings.push({
        id: `env:${rule.name}:not-equals`,
        category: 'env',
        severity: 'critical',
        target: rule.name,
        message: `Unsafe environment invariant: "${rule.name}" must not equal "${rule.notEquals}".`,
        remediation: `Change "${rule.name}" away from unsafe value "${rule.notEquals}" immediately.`,
      });
      continue;
    }

    if (rule.forbiddenValues && value !== undefined) {
      const matchedForbidden = rule.forbiddenValues.find(
        (bad) => bad.toLowerCase() === value.trim().toLowerCase(),
      );
      if (matchedForbidden !== undefined) {
        findings.push({
          id: `env:${rule.name}:forbidden`,
          category: 'env',
          severity: 'critical',
          target: rule.name,
          message: `Unsafe value detected for "${rule.name}" (matched forbidden value "${matchedForbidden}").`,
          remediation: `Replace "${rule.name}" with a safe production value.`,
        });
        continue;
      }
    }

    if (rule.matches !== undefined) {
      if (value === undefined || !new RegExp(rule.matches).test(value)) {
        findings.push({
          id: `env:${rule.name}:matches`,
          category: 'env',
          severity: 'error',
          target: rule.name,
          message: `Environment variable "${rule.name}" does not match required pattern /${rule.matches}/.`,
          remediation: `Ensure "${rule.name}" conforms to /${rule.matches}/.`,
        });
        continue;
      }
    }

    findings.push({
      id: `env:${rule.name}`,
      category: 'env',
      severity: 'pass',
      target: rule.name,
      message: `Environment invariant passed for "${rule.name}" (value redacted).`,
    });
  }

  return findings;
}
