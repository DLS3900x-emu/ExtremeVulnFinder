import type { ScanRecord, Severity } from '../types.js';
import { SEVERITIES } from '../types.js';

export interface StatsSummary {
  scans: number;
  findings: number;
  bySeverity: Record<Severity, number>;
  byModule: Array<{ module: string; count: number }>;
  byTarget: Array<{ target: string; scans: number; findings: number; worst: Severity | null }>;
  timeline: Array<{ date: string; findings: number; critical: number }>;
  avgFindingsPerScan: number;
  latest: { id: string; target: string; at: string; findings: number } | null;
}

export function buildStatsSummary(scans: ScanRecord[]): StatsSummary {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const moduleMap = new Map<string, number>();
  const targetMap = new Map<string, { scans: number; findings: number; worst: Severity | null }>();
  const dayMap = new Map<string, { findings: number; critical: number }>();
  let total = 0;

  for (const s of scans) {
    let worst: Severity | null = null;
    let count = 0;
    for (const f of s.findings) {
      count += 1;
      total += 1;
      bySeverity[f.severity] += 1;
      moduleMap.set(f.module, (moduleMap.get(f.module) ?? 0) + 1);
      if (!worst || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(worst)) worst = f.severity;
    }
    const existing = targetMap.get(s.target) ?? { scans: 0, findings: 0, worst: null };
    existing.scans += 1;
    existing.findings += count;
    if (worst && (!existing.worst || SEVERITIES.indexOf(worst) < SEVERITIES.indexOf(existing.worst))) existing.worst = worst;
    targetMap.set(s.target, existing);

    const day = s.startedAt.slice(0, 10);
    const d = dayMap.get(day) ?? { findings: 0, critical: 0 };
    d.findings += count;
    d.critical += s.findings.filter((f) => f.severity === 'critical').length;
    dayMap.set(day, d);
  }

  return {
    scans: scans.length,
    findings: total,
    bySeverity,
    byModule: [...moduleMap.entries()].map(([module, count]) => ({ module, count })).sort((a, b) => b.count - a.count).slice(0, 12),
    byTarget: [...targetMap.entries()].map(([target, v]) => ({ target, ...v })).sort((a, b) => b.findings - a.findings).slice(0, 10),
    timeline: [...dayMap.entries()].map(([date, v]) => ({ date, ...v })).sort((a, b) => (a.date < b.date ? -1 : 1)).slice(-30),
    avgFindingsPerScan: scans.length > 0 ? Math.round((total / scans.length) * 10) / 10 : 0,
    latest: scans[0] ? { id: scans[0].id, target: scans[0].target, at: scans[0].startedAt, findings: scans[0].findings.length } : null,
  };
}
