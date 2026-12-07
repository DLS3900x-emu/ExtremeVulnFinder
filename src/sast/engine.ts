import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import type { EngineEvent, FileInsight, Finding, ScanConfig, ScanRecord, Severity } from '../types.js';
import { countFinding, newId, riskScore } from '../util/core.js';
import { collectFiles, indexProject, loadFile, type IndexedProject } from './parse.js';
import { analyzeTaint, scanCrypto, scanSecrets } from './taint.js';
import { materialize, resolveConfig } from '../web/context.js';

export class CodeScanError extends Error {}

export function createCodeScan(input: Partial<ScanConfig> & { target: string }, authorizedBy?: string): ScanRecord {
  const config = resolveConfig({ ...input, kind: 'code', authorized: true, authorizedBy });
  const now = new Date().toISOString();
  return {
    id: newId('scan'),
    kind: 'code',
    target: config.target,
    config,
    status: 'running',
    startedAt: now,
    progress: {
      phase: 'queued',
      percent: 0,
      message: 'Code scan queued',
      stats: {
        requests: 0,
        urlsDiscovered: 0,
        endpointsTested: 0,
        probesRun: 0,
        filesScanned: 0,
        functionsIndexed: 0,
        flowsAnalyzed: 0,
        findings: 0,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      },
    },
    findings: [],
  };
}

export interface CodeScanDeps {
  emit: (ev: EngineEvent) => void;
}

/**
 * Code SAST orchestration:
 *   1. Collect source files by language.
 *   2. Parse functions and build the project index / call graph.
 *   3. Run interprocedural taint analysis.
 *   4. Layer in secret and crypto heuristics.
 *   5. Attach per-file risk insights.
 */
export async function runCodeScan(record: ScanRecord, deps: CodeScanDeps, isStopped: () => boolean): Promise<ScanRecord> {
  const emitProgress = (phase: ScanRecord['progress']['phase'], percent: number, message: string): void => {
    record.progress = { ...record.progress, phase, percent, message };
    deps.emit({ type: 'progress', scanId: record.id, at: new Date().toISOString(), payload: record.progress });
  };
  const log = (level: 'info' | 'warn' | 'finding' | 'error', message: string): void => {
    deps.emit({ type: 'log', scanId: record.id, at: new Date().toISOString(), payload: { level, message } });
  };

  const root = resolve(record.target);
  try {
    if (!existsSync(root)) throw new CodeScanError(`Path does not exist: ${root}`);

    emitProgress('recon', 5, 'Enumerating source files');
    const files = await collectFiles(root, record.config.exclude);
    log('info', `indexed ${files.length} source files under ${root}`);
    if (files.length === 0) {
      record.status = 'done';
      record.finishedAt = new Date().toISOString();
      emitProgress('done', 100, 'No supported source files found');
      deps.emit({ type: 'done', scanId: record.id, at: new Date().toISOString(), payload: record.progress.stats });
      return record;
    }

    if (isStopped()) throw new StoppedCodeError();

    emitProgress('crawl', 25, 'Parsing functions & building call graph');
    const sources = files.map((f) => loadFile(f)).filter((f): f is NonNullable<typeof f> => Boolean(f));
    for (const s of sources) s.relPath = s.path.replace(root + '/', '').replaceAll('\\', '/');
    const project: IndexedProject = indexProject(sources);
    record.progress.stats.filesScanned = sources.length;
    record.progress.stats.functionsIndexed = project.functions.length;
    log('info', `parsed ${project.functions.length} functions across ${sources.length} files`);

    if (isStopped()) throw new StoppedCodeError();

    emitProgress('probe', 50, 'Running interprocedural taint analysis');
    const seen = new Set<string>();
    const addFinding = (f: Finding): void => {
      if (seen.has(f.dedupeKey)) return;
      seen.add(f.dedupeKey);
      record.findings.push(f);
      countFinding(record.progress.stats, f.severity);
      deps.emit({ type: 'finding', scanId: record.id, at: new Date().toISOString(), payload: f });
    };

    const taintFindings = analyzeTaint(project);
    record.progress.stats.flowsAnalyzed = taintFindings.length;
    for (const tf of taintFindings) {
      if (isStopped()) break;
      addFinding(
        materialize(
          {
            module: 'sast.taint',
            title: tf.title,
            severity: tf.severity,
            cvss: tf.cvss,
            cwe: tf.cwe,
            owasp: tf.owasp,
            description: buildDescription(tf.kind, tf.flow, tf.snippet),
            remediation: tf.remediation,
            confidence: tf.confidence,
            target: `${projectRoot(record)}/${tf.relPath}:${tf.line}`,
            evidence: { snippet: `${tf.relPath}:${tf.line}\n${tf.snippet}`, note: 'Taint path reconstructed below' },
            flow: tf.flow,
            location: { file: tf.relPath, line: tf.line },
            tags: ['sast', 'taint', tf.kind],
            dedupeKey: `sast.taint:${tf.relPath}:${tf.line}:${tf.kind}`,
          },
          record,
        ),
      );
    }

    emitProgress('probe', 72, `Taint flows: ${taintFindings.length} · scanning secrets & crypto`);
    const secrets = scanSecrets(project);
    for (const s of secrets) {
      if (isStopped()) break;
      addFinding(
        materialize(
          {
            module: 'sast.secrets',
            title: `Hardcoded secret: ${s.rule}`,
            severity: s.severity,
            cvss: s.cvss,
            cwe: s.cwe,
            description: `A ${s.rule} appears hardcoded in source. Secrets in VCS are irrevocably leaked to anyone with repository access (past or present) and to build logs/artifacts.`,
            remediation: 'Revoke and rotate the credential immediately, purge it from history, and load secrets at runtime from a managed vault (AWS Secrets Manager, HashiCorp Vault, GitHub OIDC).',
            confidence: 'confirmed',
            target: `${projectRoot(record)}/${s.relPath}:${s.line}`,
            evidence: { snippet: `${s.relPath}:${s.line}\n${s.snippet}` },
            location: { file: s.relPath, line: s.line },
            tags: ['sast', 'secrets', 'credentials'],
            dedupeKey: `sast.secrets:${s.relPath}:${s.line}:${s.rule}`,
          },
          record,
        ),
      );
    }

    const crypto = scanCrypto(project);
    for (const c of crypto) {
      if (isStopped()) break;
      addFinding(
        materialize(
          {
            module: 'sast.crypto',
            title: c.title,
            severity: c.severity,
            cvss: c.cvss,
            cwe: c.cwe,
            description: `Weak cryptographic construction detected. ${c.title} undermines confidentiality/integrity guarantees relied upon elsewhere in the application.`,
            remediation: c.remediation,
            confidence: 'firm',
            target: `${projectRoot(record)}/${c.relPath}:${c.line}`,
            evidence: { snippet: `${c.relPath}:${c.line}\n${c.snippet}` },
            location: { file: c.relPath, line: c.line },
            tags: ['sast', 'crypto'],
            dedupeKey: `sast.crypto:${c.relPath}:${c.line}:${c.title}`,
          },
          record,
        ),
      );
    }

    // Per-file insights for the UI heatmap
    const insights = buildFileInsights(project, record.findings);
    record.files = insights;
    for (const fi of insights.sort((a, b) => b.riskScore - a.riskScore).slice(0, 200)) {
      deps.emit({ type: 'file', scanId: record.id, at: new Date().toISOString(), payload: fi });
    }

    if (isStopped()) throw new StoppedCodeError();

    emitProgress('correlate', 92, 'Scoring and de-duplicating findings');
    record.findings.sort((a, b) => b.cvss - a.cvss);
    record.status = 'done';
    record.finishedAt = new Date().toISOString();
    emitProgress('done', 100, `Code scan complete — ${record.findings.length} findings in ${record.progress.stats.functionsIndexed} functions`);
    deps.emit({ type: 'done', scanId: record.id, at: new Date().toISOString(), payload: record.progress.stats });
    return record;
  } catch (err) {
    if (err instanceof StoppedCodeError) {
      record.status = 'stopped';
      record.finishedAt = new Date().toISOString();
      emitProgress('stopped', record.progress.percent, 'Scan stopped by operator');
      return record;
    }
    record.status = 'failed';
    record.error = (err as Error).message;
    record.finishedAt = new Date().toISOString();
    emitProgress('failed', record.progress.percent, `Code scan failed: ${record.error}`);
    deps.emit({ type: 'error', scanId: record.id, at: new Date().toISOString(), payload: { message: record.error } });
    return record;
  }
}

export class StoppedCodeError extends Error {
  constructor() {
    super('stopped');
  }
}

function projectRoot(record: ScanRecord): string {
  return record.target.replace(/\/$/, '');
}

function buildDescription(kind: string, flow: Finding['flow'], snippet: string): string {
  const path = (flow ?? [])
    .map((s) => `${s.file}:${s.line} ${s.role === 'source' ? 'SRC' : s.role === 'sink' ? 'SINK' : '->'}`)
    .join('  ');
  const base: Record<string, string> = {
    sqli: 'Untrusted input reaches a SQL query without parameterisation, enabling data exfiltration and authentication bypass.',
    rce: 'Untrusted input reaches a command/code execution primitive, which is typically full remote code execution.',
    pathtrav: 'Untrusted input reaches a filesystem operation, enabling reads/writes outside the intended directory.',
    xss: 'Untrusted input reaches an HTML output sink unencoded, enabling script execution in victim browsers.',
    deserialization: 'Untrusted data is deserialised with an unsafe loader, enabling object-graph gadget chains and RCE.',
    ssrf: 'Untrusted input controls a server-side outbound request, enabling access to internal networks and cloud metadata.',
    ldap: 'Untrusted input is embedded in an LDAP filter, enabling directory injection.',
    xpath: 'Untrusted input is embedded in an XPath expression.',
    openredirect: 'Untrusted input controls a redirect destination.',
    ssti: 'Untrusted input is compiled as a server-side template.',
  };
  return `${base[kind] ?? 'Untrusted data reaches a dangerous sink.'}\n\nTaint path: ${path}`;
}

function buildFileInsights(project: IndexedProject, findings: Finding[]): FileInsight[] {
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = f.location?.file ?? 'unknown';
    const arr = byFile.get(key) ?? [];
    arr.push(f);
    byFile.set(key, arr);
  }
  const fnCount = new Map<string, number>();
  for (const fn of project.functions) fnCount.set(fn.relPath, (fnCount.get(fn.relPath) ?? 0) + 1);

  return project.files.map((f) => {
    const fileFindings = byFile.get(f.relPath) ?? [];
    return {
      file: f.relPath,
      language: f.language.id,
      lines: f.lines.length,
      functions: fnCount.get(f.relPath) ?? 0,
      riskScore: riskScore(fileFindings.map((x) => x.severity as Severity)),
      findings: fileFindings.length,
    };
  });
}
