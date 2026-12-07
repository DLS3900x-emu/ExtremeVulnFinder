import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, extname, normalize } from 'node:path';
import { EventEmitter } from 'node:events';
import type { EngineEvent, ScanConfig, ScanRecord } from '../types.js';
import { ScanStore } from './store.js';
import { createWebScan, runWebScan } from '../web/engine.js';
import { createCodeScan, runCodeScan } from '../sast/engine.js';
import { AUTHORIZATION_BANNER } from '../util/authorization.js';
import { toJson, toMarkdown, toSarif, reportFilename } from './report.js';
import { buildStatsSummary } from './stats.js';
import { embeddedAssetFor } from './assets.js';

const PORT = Number(process.env.PORT ?? 4310);
const HOST = process.env.HOST ?? '0.0.0.0';
/**
 * Directory holding the GUI assets for development runs.
 *
 * Deliberately resolved from the environment / working directory instead of
 * `import.meta.url`: the packaged Windows build is compiled to CommonJS by pkg,
 * which has no ESM module URL. Packaged builds serve the inlined assets in
 * `assets.ts` and never touch the filesystem for the UI.
 */
const PUBLIC_DIR = process.env.EVF_PUBLIC_DIR ?? join(process.cwd(), 'public');

const store = new ScanStore();
const bus = new EventEmitter();
bus.setMaxListeners(100);

const running = new Map<string, { stop: () => void }>();

function json(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

async function readBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 1_000_000) throw new Error('request body too large');
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.json': 'application/json',
};

async function serveStatic(res: http.ServerResponse, pathname: string): Promise<void> {
  // Packaged binaries carry the console inside them; emit it directly.
  const embedded = embeddedAssetFor(pathname);
  if (embedded) {
    res.writeHead(200, { 'Content-Type': embedded.contentType, 'Cache-Control': 'no-cache' });
    res.end(embedded.body);
    return;
  }

  // Development: serve from disk so the UI stays hot-editable. A missing file
  // falls through to index.html, which makes deep links work with the SPA router.
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const safe = normalize(rel).replace(/^(\.\.[/\\])+/, '');
  const full = join(PUBLIC_DIR, safe);
  try {
    const data = await readFile(full);
    res.writeHead(200, { 'Content-Type': MIME[extname(full)] ?? 'application/octet-stream' });
    res.end(data);
  } catch {
    try {
      const data = await readFile(join(PUBLIC_DIR, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end('not found');
    }
  }
}


function startScan(kind: 'web' | 'code', body: Partial<ScanConfig> & { target: string }): ScanRecord {
  const record = kind === 'web' ? createWebScan(body) : createCodeScan(body);
  store.save(record);

  const emit = (ev: EngineEvent): void => {
    bus.emit(`scan:${ev.scanId}`, ev);
    bus.emit('all', ev);
    if (ev.type === 'finding') store.save(record);
    if (ev.type === 'progress') {
      const last = record.progress.percent;
      if (last % 5 < 1) store.save(record);
    }
    if (ev.type === 'done' || ev.type === 'error') store.save(record);
  };

  let stopped = false;
  running.set(record.id, { stop: () => { stopped = true; } });

  const run = kind === 'web' ? runWebScan(record, { emit }, () => stopped) : runCodeScan(record, { emit }, () => stopped);
  run
    .then((final) => {
      store.save(final);
      bus.emit(`scan:${record.id}`, { type: 'done', scanId: record.id, at: new Date().toISOString(), payload: final.progress.stats });
    })
    .catch((err: Error) => {
      record.status = 'failed';
      record.error = err.message;
      store.save(record);
      bus.emit(`scan:${record.id}`, { type: 'error', scanId: record.id, at: new Date().toISOString(), payload: { message: err.message } });
    })
    .finally(() => running.delete(record.id));

  return record;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  const { pathname } = url;

  // --- CORS for local API use (desktop shell / curl) ---
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  try {
    if (pathname === '/api/health') {
      json(res, 200, { status: 'ok', version: '1.0.0', running: running.size, scans: store.list().length, banner: AUTHORIZATION_BANNER });
      return;
    }

    if (pathname === '/api/stats') {
      json(res, 200, buildStatsSummary(store.list()));
      return;
    }

    if (pathname === '/api/scans' && req.method === 'GET') {
      json(res, 200, store.list().map((s) => ({
        id: s.id, kind: s.kind, target: s.target, status: s.status,
        startedAt: s.startedAt, finishedAt: s.finishedAt,
        findings: s.findings.length, bySeverity: s.progress.stats.bySeverity,
        progress: s.progress.percent, phase: s.progress.phase,
      })));
      return;
    }

    if (pathname === '/api/scans' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req)) as Partial<ScanConfig> & { kind?: 'web' | 'code'; target: string };
      if (!body || typeof body.target !== 'string' || body.target.trim().length === 0) {
        json(res, 400, { error: 'target is required' });
        return;
      }
      const kind = body.kind === 'code' ? 'code' : 'web';
      const record = startScan(kind, { ...body, target: body.target.trim() });
      json(res, 201, { id: record.id, status: record.status, kind: record.kind, target: record.target });
      return;
    }

    const scanMatch = /^\/api\/scans\/([A-Za-z0-9_]+)(\/[a-z]+)?$/.exec(pathname);
    if (scanMatch) {
      const [, id, action] = scanMatch;
      const record = store.get(id);
      if (!record) {
        json(res, 404, { error: 'scan not found' });
        return;
      }
      if (!action && req.method === 'GET') {
        json(res, 200, record);
        return;
      }
      if (action === '/stop' && req.method === 'POST') {
        running.get(id)?.stop();
        json(res, 200, { ok: true, message: 'stop signalled' });
        return;
      }
      if (action === '/report' && req.method === 'GET') {
        const format = url.searchParams.get('format') ?? 'json';
        const download = url.searchParams.get('download') === '1';
        const map = { json: ['application/json', toJson(record)], md: ['text/markdown', toMarkdown(record)], sarif: ['application/json', toSarif(record)] } as const;
        const entry = map[(format as keyof typeof map) in map ? (format as keyof typeof map) : 'json'];
        res.writeHead(200, {
          'Content-Type': `${entry[0]}; charset=utf-8`,
          ...(download ? { 'Content-Disposition': `attachment; filename="${reportFilename(record, format as 'json' | 'md' | 'sarif')}"` } : {}),
        });
        res.end(entry[1]);
        return;
      }
      json(res, 405, { error: 'method not allowed' });
      return;
    }

    // --- SSE stream: per-scan or global ---
    const sseMatch = /^\/api\/stream(?:\/([A-Za-z0-9_]+))?$/.exec(pathname);
    if (sseMatch) {
      const scanId = sseMatch[1];
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write(`retry: 3000\n\n`);
      const send = (ev: EngineEvent): void => {
        res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
      };
      const channel = scanId ? `scan:${scanId}` : 'all';
      bus.on(channel, send);
      // Replay current state so late subscribers aren't blind.
      if (scanId) {
        const rec = store.get(scanId);
        if (rec) {
          send({ type: 'progress', scanId, at: new Date().toISOString(), payload: rec.progress });
          for (const f of rec.findings) send({ type: 'finding', scanId, at: new Date().toISOString(), payload: f });
        }
      }
      const keepAlive = setInterval(() => res.write(': keep-alive\n\n'), 15_000);
      req.on('close', () => {
        clearInterval(keepAlive);
        bus.off(channel, send);
      });
      return;
    }

    if (pathname.startsWith('/api/')) {
      json(res, 404, { error: 'unknown endpoint' });
      return;
    }

    await serveStatic(res, pathname);
  } catch (err) {
    json(res, 500, { error: (err as Error).message });
  }
});

/**
 * Start the console server on demand.
 *
 * This module is a library: importing it must never bind a port. The standalone
 * entry point is `src/serve.ts`; the packaged binary dispatches from `main.ts`.
 */
export function startServer(port = PORT, host = HOST): http.Server {
  return server.listen(port, host, () => {
    console.log(`ExtremeVulnFinder console on http://${host}:${port}`);
    console.log(AUTHORIZATION_BANNER.split('\n')[0]);
    const scans = store.list();
    if (scans.length > 0) console.log(`Loaded ${scans.length} historical scan(s)`);
  });
}

// Stop in-flight scans cleanly on Ctrl+C.
process.on('SIGINT', () => {
  for (const r of running.values()) r.stop();
  process.exit(0);
});
