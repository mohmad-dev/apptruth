export type CheckSeverity = 'pass' | 'info' | 'warn' | 'error' | 'critical';

export type CheckCategory = 'http' | 'headers' | 'exposure' | 'tls' | 'env' | 'dns';

export type ReportFormat = 'pretty' | 'json' | 'sarif' | 'github';

export interface JsonAssertion {
  path: string;
  exists?: boolean;
  equals?: string | number | boolean | null;
  type?: 'string' | 'number' | 'boolean' | 'object' | 'array';
  regex?: string;
}

export interface EndpointCheckConfig {
  id?: string;
  url: string;
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  headers?: Record<string, string>;
  body?: string;
  expectedStatus?: number | number[];
  maxLatencyMs?: number;
  timeoutMs?: number;
  followRedirects?: boolean;
  contentType?: string;
  bodyIncludes?: string[];
  bodyExcludes?: string[];
  bodyRegex?: string;
  jsonAssert?: JsonAssertion[];
  auditHeaders?: boolean;
}

export interface HeadersCheckConfig {
  enabled?: boolean;
  requireHsts?: boolean;
  minHstsMaxAge?: number;
  requireCsp?: boolean;
  requireNoSniff?: boolean;
  requireFrameGuard?: boolean;
  requireReferrerPolicy?: boolean;
  requirePermissionsPolicy?: boolean;
  flagLeakyHeaders?: boolean;
}

export interface ExposureCheckConfig {
  enabled?: boolean;
  baseUrl?: string;
  paths?: string[];
  timeoutMs?: number;
}

export interface TlsCheckConfig {
  enabled?: boolean;
  url?: string;
  warnDays?: number;
  errorDays?: number;
  timeoutMs?: number;
}

export interface EnvInvariantConfig {
  name: string;
  required?: boolean;
  equals?: string;
  notEquals?: string;
  forbiddenValues?: string[];
  matches?: string;
}

export interface DnsCheckConfig {
  hostname: string;
  type?: 'A' | 'AAAA' | 'CNAME' | 'TXT';
  includes?: string[];
}

export interface AppTruthConfig {
  baseUrl?: string;
  timeoutMs?: number;
  concurrency?: number;
  strict?: boolean;
  endpoints?: EndpointCheckConfig[];
  headers?: HeadersCheckConfig;
  exposure?: ExposureCheckConfig;
  tls?: TlsCheckConfig;
  env?: EnvInvariantConfig[];
  envFile?: string;
  dns?: DnsCheckConfig[];
}

export interface CheckFinding {
  id: string;
  category: CheckCategory;
  severity: CheckSeverity;
  target: string;
  message: string;
  remediation?: string;
  details?: Record<string, unknown>;
}

export interface ReportSummary {
  total: number;
  passed: number;
  info: number;
  warnings: number;
  errors: number;
  critical: number;
  durationMs: number;
}

export interface AppTruthReport {
  version: string;
  timestamp: string;
  target: string;
  ok: boolean;
  strict: boolean;
  score: number;
  summary: ReportSummary;
  findings: CheckFinding[];
}
