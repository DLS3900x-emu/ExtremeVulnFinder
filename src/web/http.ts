import { performance } from 'node:perf_hooks';
import type { AuthContext } from '../types.js';
import { Scope } from '../util/url.js';
import { Semaphore, truncate } from '../util/core.js';

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  url: string;
  elapsedMs: number;
  error?: string;
  requestLine: string;
}

export interface HttpClientOptions {
  scope: Scope;
  auth: AuthContext;
  timeoutMs: number;
  concurrency: number;
  userAgent: string;
  baseHeaders?: Record<string, string>;
  cookies?: string;
  followRedirects?: boolean;
  maxRequests: number;
  ratePerSecond?: number;
  onRequest?: () => void;
}

/**
 * Hardened HTTP client used by every web module.
 *
 * Safety invariants enforced here (single choke point):
 *  - Every URL must pass Scope.inScope(), else the request is refused.
 *  - Request budget (maxRequests) is enforced centrally.
 *  - Non-HTTP(S) schemes are impossible: Scope only admits http/https.
 *  - Bodies are truncated before entering analysis to bound memory.
 */
export class HttpClient {
  private readonly sem: Semaphore;
  private requests = 0;
  private stopped = false;
  private lastTick = 0;

  constructor(private readonly opts: HttpClientOptions) {
    this.sem = new Semaphore(Math.max(1, opts.concurrency));
  }

  get requestCount(): number {
    return this.requests;
  }

  stop(): void {
    this.stopped = true;
  }

  private async throttle(): Promise<void> {
    const rps = this.opts.ratePerSecond ?? 12;
    const minGap = 1000 / rps;
    const now = performance.now();
    const wait = this.lastTick + minGap - now;
    this.lastTick = Math.max(now, this.lastTick + minGap);
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  }

  async request(
    url: string,
    init: { method?: string; headers?: Record<string, string>; body?: string } = {},
  ): Promise<HttpResponse> {
    const method = (init.method ?? 'GET').toUpperCase();
    const requestLine = `${method} ${url}`;

    if (this.stopped) return this.refused(url, requestLine, 'scan stopped');
    if (!this.opts.scope.inScope(url)) return this.refused(url, requestLine, 'out of scope');
    if (this.requests >= this.opts.maxRequests) return this.refused(url, requestLine, 'request budget exhausted');

    return this.sem.run(async () => {
      this.requests += 1;
      this.opts.onRequest?.();
      await this.throttle();

      const headers: Record<string, string> = {
        'User-Agent': this.opts.userAgent,
        Accept: 'text/html,application/json,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        ...(this.opts.baseHeaders ?? {}),
        ...(init.headers ?? {}),
      };
      if (this.opts.cookies && !headers['Cookie']) headers['Cookie'] = this.opts.cookies;

      const started = performance.now();
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), this.opts.timeoutMs);
      try {
        const res = await fetch(url, {
          method,
          headers,
          body: init.body,
          redirect: this.opts.followRedirects === false ? 'manual' : 'follow',
          signal: ac.signal,
        });
        const raw = await res.text();
        const responseHeaders: Record<string, string> = {};
        res.headers.forEach((v, k) => {
          responseHeaders[k.toLowerCase()] = v;
        });
        return {
          status: res.status,
          headers: responseHeaders,
          body: raw.length > 2_000_000 ? raw.slice(0, 2_000_000) : raw,
          url: res.url || url,
          elapsedMs: Math.round(performance.now() - started),
          requestLine,
        };
      } catch (err) {
        const e = err as Error;
        return {
          status: 0,
          headers: {},
          body: '',
          url,
          elapsedMs: Math.round(performance.now() - started),
          error: e.name === 'AbortError' ? 'timeout' : e.message,
          requestLine,
        };
      } finally {
        clearTimeout(timer);
      }
    });
  }

  get(url: string, headers?: Record<string, string>): Promise<HttpResponse> {
    return this.request(url, { method: 'GET', headers });
  }

  post(url: string, body: string, headers?: Record<string, string>): Promise<HttpResponse> {
    return this.request(url, { method: 'POST', body, headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers } });
  }

  private refused(url: string, requestLine: string, reason: string): HttpResponse {
    return { status: 0, headers: {}, body: '', url, elapsedMs: 0, error: `refused: ${reason}`, requestLine };
  }
}

export function evidenceOf(res: HttpResponse): string {
  const head = `${res.requestLine}\n→ HTTP ${res.status || res.error || 'ERR'} in ${res.elapsedMs}ms`;
  const body = res.body ? `\n\n${truncate(res.body, 1800)}` : '';
  return head + body;
}
