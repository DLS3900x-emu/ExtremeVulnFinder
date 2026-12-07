/**
 * ExtremeVulnFinder — shared domain model.
 * Proprietary. See LICENSE.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export type ScanKind = 'web' | 'code';

export interface Evidence {
  request?: string;
  response?: string;
  snippet?: string;
  note?: string;
}

export interface Finding {
  id: string;
  scanId: string;
  module: string;
  title: string;
  severity: Severity;
  cvss: number;
  cwe?: string;
  owasp?: string;
  target: string;
  confidence: 'confirmed' | 'firm' | 'tentative';
  description: string;
  remediation: string;
  evidence: Evidence;
  createdAt: string;
  /** For SAST: source → sink dataflow path. */
  flow?: FlowStep[];
  location?: { file: string; line: number; symbol?: string };
  tags: string[];
  dedupeKey: string;
}

export interface FlowStep {
  file: string;
  line: number;
  symbol: string;
  code?: string;
  role: 'source' | 'propagator' | 'sink' | 'sanitizer';
}

export type ScanPhase =
  | 'queued'
  | 'authorizing'
  | 'recon'
  | 'crawl'
  | 'probe'
  | 'verify'
  | 'correlate'
  | 'done'
  | 'failed'
  | 'stopped';

export interface ScanStats {
  requests: number;
  urlsDiscovered: number;
  endpointsTested: number;
  probesRun: number;
  filesScanned?: number;
  functionsIndexed?: number;
  flowsAnalyzed?: number;
  findings: number;
  bySeverity: Record<Severity, number>;
}

export interface ScanProgress {
  phase: ScanPhase;
  percent: number;
  message: string;
  stats: ScanStats;
}

export interface ScanConfig {
  kind: ScanKind;
  target: string;
  /** Web knobs */
  depth?: number;
  maxRequests?: number;
  concurrency?: number;
  timeoutMs?: number;
  userAgent?: string;
  headers?: Record<string, string>;
  cookies?: string;
  followRedirects?: boolean;
  aggressive?: boolean;
  /** SAST knobs */
  include?: string[];
  exclude?: string[];
  maxFileBytes?: number;
  /** Compliance */
  authorized: boolean;
  authorizedBy?: string;
}

export interface ScanRecord {
  id: string;
  kind: ScanKind;
  target: string;
  config: ScanConfig;
  status: 'running' | 'done' | 'failed' | 'stopped';
  startedAt: string;
  finishedAt?: string;
  progress: ScanProgress;
  findings: Finding[];
  error?: string;
  surface?: SurfaceItem[];
  files?: FileInsight[];
}

export interface SurfaceItem {
  url: string;
  method: string;
  params: string[];
  source: 'crawl' | 'form' | 'js' | 'robots' | 'sitemap' | 'probe';
}

export interface FileInsight {
  file: string;
  language: string;
  lines: number;
  functions: number;
  riskScore: number;
  findings: number;
}

export interface EngineEvent {
  type: 'progress' | 'finding' | 'log' | 'surface' | 'file' | 'done' | 'error';
  scanId: string;
  at: string;
  payload: unknown;
}

export interface AuthContext {
  authorized: boolean;
  authorizedBy?: string;
  localTarget: boolean;
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
