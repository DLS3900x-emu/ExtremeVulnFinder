import type { SurfaceItem } from '../types.js';
import type { HttpClient } from './http.js';
import type { WebProbeContext } from './context.js';
import { extractFormActions, extractLinks, parseParams, Scope } from '../util/url.js';
import { sleep } from '../util/core.js';

export interface CrawlResult {
  surface: SurfaceItem[];
  pages: Map<string, string>;
}

/**
 * Breadth-first crawler constrained by depth and the request budget.
 * Extracts links, form actions (method + parameters) and JS-referenced
 * API endpoints, producing the attack surface fed to probe modules.
 */
export async function crawl(client: HttpClient, ctx: WebProbeContext, depth = 2): Promise<CrawlResult> {
  const scope = new Scope(ctx.scan.target);
  const surface = new Map<string, SurfaceItem>();
  const pages = new Map<string, string>();
  const visited = new Set<string>();

  const seed = scope.normalize(ctx.scan.target);
  if (!seed) return { surface: [], pages };
  const queue: Array<{ url: string; level: number }> = [{ url: seed, level: 0 }];

  let requests = 0;
  const maxPages = 120;

  while (queue.length > 0 && pages.size < maxPages && !ctx.stopped()) {
    const { url, level } = queue.shift()!;
    if (visited.has(url)) continue;
    visited.add(url);

    const res = await client.get(url);
    requests += 1;
    ctx.bump('requests');
    if (res.error || res.status === 0) continue;
    const contentType = res.headers['content-type'] ?? '';
    if (/text\/html|application\/xhtml|text\/plain|application\/json/i.test(contentType) || res.body.includes('<html')) {
      pages.set(url, res.body);
    }

    // Track parameterised URLs as surface
    const params = parseParams(url);
    if (params.length > 0) {
      const item: SurfaceItem = { url, method: 'GET', params, source: 'crawl' };
      surface.set(`${item.method} ${url}`, item);
    }

    if (level >= depth) continue;

    // Forms
    for (const form of extractFormActions(res.body, url)) {
      if (!scope.inScope(form.action)) continue;
      const key = `${form.method} ${form.action}`;
      if (!surface.has(key)) {
        surface.set(key, { url: form.action, method: form.method, params: form.params, source: 'form' });
        if (form.method === 'GET' && form.params.length > 0) {
          const target = new URL(form.action);
          for (const p of form.params) if (!target.searchParams.has(p)) target.searchParams.set(p, '1');
          queue.push({ url: scope.normalize(target.toString()) ?? target.toString(), level: level + 1 });
        }
      }
    }

    // Links
    for (const link of extractLinks(res.body, url)) {
      const normalized = scope.normalize(link);
      if (!normalized || visited.has(normalized)) continue;
      if (/\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|css)(\?|$)/i.test(normalized)) continue;
      if (!pages.has(normalized) && !surface.has(`GET ${normalized}`)) {
        queue.push({ url: normalized, level: level + 1 });
      }
      if (parseParams(normalized).length > 0) {
        surface.set(`GET ${normalized}`, { url: normalized, method: 'GET', params: parseParams(normalized), source: 'js' });
      }
    }
    if (requests > 0 && requests % 8 === 0) await sleep(0);
  }

  ctx.log('info', `crawl: ${pages.size} pages, ${surface.size} parameterised endpoints`);

  // Seed known paths as surface even if not linked
  for (const p of ['/api', '/graphql', '/login', '/search']) {
    const u = new URL(p, ctx.scan.target).toString();
    if (!surface.has(`GET ${u}`) && !visited.has(u)) {
      surface.set(`GET ${u}`, { url: u, method: 'GET', params: [], source: 'probe' });
    }
  }

  return { surface: [...surface.values()], pages };
}

export function surfaceSummary(surface: SurfaceItem[]): string {
  const bySource = new Map<string, number>();
  for (const s of surface) bySource.set(s.source, (bySource.get(s.source) ?? 0) + 1);
  return [...bySource.entries()].map(([k, v]) => `${k}:${v}`).join(' ');
}
