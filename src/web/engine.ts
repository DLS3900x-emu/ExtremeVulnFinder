import type { AuthContext, EngineEvent, ScanRecord, SurfaceItem } from '../types.js';
import { countFinding, newId, Semaphore } from '../util/core.js';
import { Scope } from '../util/url.js';
import { HttpClient } from './http.js';
import { runRecon, mapRobots } from './recon.js';
import { discoveryWordlist, parametricSeeds } from './wordlist.js';
import { crawl } from './crawler.js';
import { probeXss, probeSqli, probeSsti, probeCommandInjection, discoverySurface } from './probes/injection.js';
import { probeCors, probeTraversal, probeOpenRedirect, probeCsrf, probeTransport } from './probes/webchecks.js';
import { materialize, resolveConfig, type WebProbeContext } from './context.js';
import type { Finding, ScanConfig } from '../types.js';

export class AuthorizationError extends Error {}

/** Authorization gate: refuses non-local targets without explicit consent. */
export function authorize(config: ScanConfig, scope: Scope): AuthContext {
  if (!config.authorized) {
    if (!scope.isLocal()) {
      throw new AuthorizationError(
        'Refusing to scan a non-local target without explicit authorization. Set "authorized": true and confirm you have written permission. This is a hard safety gate, not a warning.',
      );
    }
    return { authorized: false, localTarget: true };
  }
  return { authorized: true, authorizedBy: config.authorizedBy, localTarget: scope.isLocal() };
}

export interface WebEngineDeps {
  emit: (ev: EngineEvent) => void;
}

export async function runWebScan(
  record: ScanRecord,
  deps: WebEngineDeps,
  isStopped: () => boolean,
): Promise<ScanRecord> {
  const { config } = record;
  const scope = new Scope(record.target);
  const started = Date.now();

  const emitProgress = (phase: ScanRecord['progress']['phase'], percent: number, message: string): void => {
    record.progress = { ...record.progress, phase, percent, message };
    deps.emit({ type: 'progress', scanId: record.id, at: new Date().toISOString(), payload: record.progress });
  };
  const log = (level: 'info' | 'warn' | 'finding' | 'error', message: string): void => {
    deps.emit({ type: 'log', scanId: record.id, at: new Date().toISOString(), payload: { level, message } });
  };

  let auth: AuthContext;
  try {
    auth = authorize(config, scope);
  } catch (err) {
    record.status = 'failed';
    record.error = (err as Error).message;
    record.finishedAt = new Date().toISOString();
    deps.emit({ type: 'error', scanId: record.id, at: new Date().toISOString(), payload: { message: record.error } });
    return record;
  }

  emitProgress('authorizing', 2, auth.localTarget ? 'Authorization: local target (lab mode)' : 'Authorization confirmed');
  log('info', `scan initiated against ${scope.baseUrl} (kind=web, depth=${config.depth})`);

  const seenDedupe = new Set<string>();
  const emit = (f: Finding): void => {
    if (seenDedupe.has(f.dedupeKey)) return;
    seenDedupe.add(f.dedupeKey);
    record.findings.push(f);
    countFinding(record.progress.stats, f.severity);
    deps.emit({ type: 'finding', scanId: record.id, at: new Date().toISOString(), payload: f });
  };

  const client = new HttpClient({
    scope,
    auth,
    timeoutMs: config.timeoutMs ?? 8000,
    concurrency: config.concurrency ?? 6,
    userAgent: config.userAgent ?? 'ExtremeVulnFinder/1.0',
    baseHeaders: config.headers,
    cookies: config.cookies,
    followRedirects: config.followRedirects,
    maxRequests: config.maxRequests ?? 900,
    onRequest: () => {
      record.progress.stats.requests += 1;
    },
  });

  const ctx: WebProbeContext = {
    scan: record,
    surface: [],
    emit,
    log,
    bump: (field) => {
      if (field === 'requests') return; // counted by client hook
      record.progress.stats[field] += 1;
    },
    stopped: () => isStopped(),
  };

  try {
    // ---- 1. Recon ----
    emitProgress('recon', 8, 'Fingerprinting target & checking security posture');
    await runRecon(client, ctx);
    await probeTransport(client, ctx);

    // ---- 2. Crawl ----
    emitProgress('crawl', 20, 'Crawling application & mapping attack surface');
    const robots = await mapRobots(client, ctx);
    const { surface, pages } = await crawl(client, ctx, config.depth ?? 2);
    const merged = new Map<string, SurfaceItem>();
    for (const s of [...robots, ...surface]) merged.set(`${s.method} ${s.url}`, s);
    // Content discovery: probe a high-signal wordlist and keep live endpoints.
    const baseline404 = await client.get(new URL('/__evf_probe_404__', scope.baseUrl).toString());
    const baselineLen = baseline404.body.length;
    const baselineSig = signatureOf(baseline404.body);
    log('info', `discovery: enumerating ${discoveryWordlist().length} candidate paths`);
    const discovered: string[] = [];
    for (const path of discoveryWordlist()) {
      if (ctx.stopped()) break;
      const url = new URL(path, scope.baseUrl).toString();
      const res = await client.get(url);
      if (res.error || res.status === 0) continue;
      const live = res.status === 200 || res.status === 301 || res.status === 302 || res.status === 401 || res.status === 403;
      if (!live) continue;
      // Suppress soft-404s: identical signature to the 404 baseline means "not really there".
      if (res.status === 200 && baseline404.status === 200 && signatureOf(res.body) === baselineSig && baselineLen > 0) continue;
      if (res.status === 200 && res.body.length === 0) continue;
      const key = `GET ${url}`;
      if (!merged.has(key)) {
        merged.set(key, { url, method: 'GET', params: [], source: 'probe' });
        discovered.push(path);
        deps.emit({ type: 'surface', scanId: record.id, at: new Date().toISOString(), payload: { url, method: 'GET', params: [], source: 'probe' } });
      }
    }
    log('info', `discovery: ${discovered.length} live paths -> ${discovered.slice(0, 12).join(', ')}${discovered.length > 12 ? '…' : ''}`);

    // Synthesise parameterised probe surface for known reflective endpoints.
    for (const seed of parametricSeeds()) {
      const url = new URL(seed.path, scope.baseUrl).toString();
      const exists = [...merged.values()].some((m) => m.url === url || m.url.startsWith(url));
      if (exists) {
        merged.set(`GET ${url}#params`, { url, method: 'GET', params: seed.params, source: 'probe' });
      }
    }
    const finalSurface = [...merged.values()];
    ctx.surface = finalSurface;
    record.surface = finalSurface;
    record.progress.stats.urlsDiscovered = pages.size + finalSurface.length;
    record.progress.stats.endpointsTested = finalSurface.length;
    for (const item of finalSurface) deps.emit({ type: 'surface', scanId: record.id, at: new Date().toISOString(), payload: item });
    log('info', `attack surface mapped: ${finalSurface.length} endpoints, ${pages.size} pages`);

    if (isStopped()) throw new StoppedError();

    // ---- 3. Probe (parallel lane execution, bounded) ----
    emitProgress('probe', 40, `Running adaptive probes across ${finalSurface.length} endpoints`);
    const paramSurface = discoverySurface(
      finalSurface.filter((s) => s.params.length > 0),
      scope.baseUrl,
    );

    const lanes = new Semaphore(config.concurrency ?? 6);
    const tasks: Array<{ name: string; fn: () => Promise<void> }> = [
      { name: 'xss', fn: () => probeXss(client, ctx, paramSurface) },
      { name: 'sqli', fn: () => probeSqli(client, ctx, paramSurface) },
      { name: 'ssti', fn: () => probeSsti(client, ctx, paramSurface) },
      { name: 'cors', fn: () => probeCors(client, ctx) },
      { name: 'traversal', fn: () => probeTraversal(client, ctx) },
      { name: 'redirect', fn: () => probeOpenRedirect(client, ctx, finalSurface) },
      { name: 'csrf', fn: () => probeCsrf(client, ctx, finalSurface, pages) },
    ];
    if (config.aggressive) {
      tasks.push({ name: 'cmdi', fn: () => probeCommandInjection(client, ctx, paramSurface) });
      log('warn', 'aggressive mode enabled — active time-based checks include command injection');
    }

    let done = 0;
    for (const task of tasks) {
      if (isStopped()) break;
      await lanes.run(async () => {
        try {
          await task.fn();
        } catch (err) {
          log('error', `module ${task.name} failed: ${(err as Error).message}`);
        }
        done += 1;
        const pct = 40 + Math.round((done / tasks.length) * 42);
        emitProgress('probe', pct, `Probe lane ${done}/${tasks.length} complete (${task.name})`);
      });
    }

    if (isStopped()) throw new StoppedError();

    // ---- 4. Correlate ----
    emitProgress('correlate', 88, 'Correlating findings & scoring risk');
    record.findings.sort((a, b) => b.cvss - a.cvss);
    emitProgress('done', 100, `Scan complete in ${Math.round((Date.now() - started) / 1000)}s — ${record.findings.length} findings`);
    record.status = isStopped() ? 'stopped' : 'done';
    record.finishedAt = new Date().toISOString();
    deps.emit({ type: 'done', scanId: record.id, at: new Date().toISOString(), payload: record.progress.stats });
    return record;
  } catch (err) {
    if (err instanceof StoppedError) {
      record.status = 'stopped';
      record.finishedAt = new Date().toISOString();
      emitProgress('stopped', record.progress.percent, 'Scan stopped by operator');
      deps.emit({ type: 'done', scanId: record.id, at: new Date().toISOString(), payload: record.progress.stats });
      return record;
    }
    record.status = 'failed';
    record.error = (err as Error).message;
    record.finishedAt = new Date().toISOString();
    emitProgress('failed', record.progress.percent, `Scan failed: ${record.error}`);
    deps.emit({ type: 'error', scanId: record.id, at: new Date().toISOString(), payload: { message: record.error } });
    return record;
  } finally {
    client.stop();
  }
}

export class StoppedError extends Error {
  constructor() {
    super('scan stopped');
  }
}

export function createWebScan(input: Partial<ScanConfig> & { target: string }, authFlag = false): ScanRecord {
  const config = resolveConfig({ ...input, kind: 'web', authorized: input.authorized ?? authFlag });
  const scope = new Scope(config.target);
  const now = new Date().toISOString();
  return {
    id: newId('scan'),
    kind: 'web',
    target: scope.baseUrl,
    config,
    status: 'running',
    startedAt: now,
    progress: {
      phase: 'queued',
      percent: 0,
      message: 'Scan queued',
      stats: { requests: 0, urlsDiscovered: 0, endpointsTested: 0, probesRun: 0, findings: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    },
    findings: [],
  };
}

export { materialize };


/** Signature of an HTML/JSON body with volatile parts removed, for soft-404 suppression. */
function signatureOf(body: string): string {
  return body
    .replace(/\d+/g, '0')
    .replace(/[a-f0-9]{8,}/gi, 'H')
    .replace(/\s+/g, ' ')
    .slice(0, 4000);
}
