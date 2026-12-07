import type { Finding, ScanConfig, ScanRecord, Severity, SurfaceItem } from '../types.js';
import { newId } from '../util/core.js';
import type { Evidence } from '../types.js';

export interface FindingDraft {
  module: string;
  title: string;
  severity: Severity;
  cvss: number;
  description: string;
  remediation: string;
  confidence?: Finding['confidence'];
  cwe?: string;
  owasp?: string;
  target: string;
  evidence: Evidence;
  tags?: string[];
  dedupeKey?: string;
  flow?: Finding['flow'];
  location?: Finding['location'];
}

export function materialize(draft: FindingDraft, scan: Pick<ScanRecord, 'id' | 'target'>): Finding {
  return {
    id: newId('f'),
    scanId: scan.id,
    module: draft.module,
    title: draft.title,
    severity: draft.severity,
    cvss: draft.cvss,
    cwe: draft.cwe,
    owasp: draft.owasp,
    target: draft.target,
    confidence: draft.confidence ?? 'firm',
    description: draft.description,
    remediation: draft.remediation,
    evidence: draft.evidence,
    createdAt: new Date().toISOString(),
    flow: draft.flow,
    location: draft.location,
    tags: draft.tags ?? [],
    dedupeKey: draft.dedupeKey ?? `${draft.module}:${draft.title}:${draft.target}`,
  };
}

export interface WebProbeContext {
  scan: ScanRecord;
  surface: SurfaceItem[];
  emit: (f: Finding) => void;
  log: (level: 'info' | 'warn' | 'finding' | 'error', message: string) => void;
  bump: (field: 'probesRun' | 'endpointsTested' | 'requests' | 'urlsDiscovered') => void;
  stopped: () => boolean;
}

export function resolveConfig(input: Partial<ScanConfig> & { kind: ScanConfig['kind']; target: string }): ScanConfig {
  const defaultsWeb = { depth: 2, maxRequests: 900, concurrency: 6, timeoutMs: 8000, aggressive: false };
  return {
    authorized: input.authorized ?? false,
    authorizedBy: input.authorizedBy,
    userAgent: input.userAgent ?? 'ExtremeVulnFinder/1.0 (+authorized-security-assessment)',
    headers: input.headers ?? {},
    cookies: input.cookies,
    followRedirects: input.followRedirects ?? true,
    include: input.include ?? [],
    exclude: input.exclude ?? ['.git/', 'node_modules/', 'dist/', 'vendor/'],
    maxFileBytes: input.maxFileBytes ?? 1_500_000,
    ...defaultsWeb,
    ...input,
  } as ScanConfig;
}
