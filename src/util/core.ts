import { randomBytes } from 'node:crypto';
import { SEVERITY_ORDER, type Severity, type ScanStats } from '../types.js';

export function newId(prefix = ''): string {
  const stamp = Date.now().toString(36);
  const rand = randomBytes(4).toString('hex');
  return `${prefix}${prefix ? '_' : ''}${stamp}${rand}`;
}

export function clamp(v: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, v));
}

export function emptyStats(): ScanStats {
  return {
    requests: 0,
    urlsDiscovered: 0,
    endpointsTested: 0,
    probesRun: 0,
    findings: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  };
}

export function countFinding(stats: ScanStats, severity: Severity): void {
  stats.findings += 1;
  stats.bySeverity[severity] += 1;
}

export function riskScore(severities: Severity[]): number {
  if (severities.length === 0) return 0;
  const weights = severities.map((s) => [100, 70, 40, 18, 5][SEVERITY_ORDER[s]] ?? 0);
  const top = Math.max(...weights);
  const volume = Math.min(weights.reduce((a, b) => a + b, 0) - top, 100);
  return Math.round(clamp(top * 0.8 + volume * 0.2, 0, 100));
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

export class Semaphore {
  private active = 0;
  private queue: Array<() => void> = [];
  constructor(private readonly limit: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.limit) {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
    this.active += 1;
    try {
      return await fn();
    } finally {
      this.active -= 1;
      const next = this.queue.shift();
      if (next) next();
    }
  }
}

export function normalizeSeverity(v: string): Severity {
  const s = v.toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') return s;
  return 'info';
}

export function formatSeverityTag(s: Severity): string {
  return `[${s.toUpperCase()}]`;
}
