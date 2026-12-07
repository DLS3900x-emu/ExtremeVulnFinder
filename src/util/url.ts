/**
 * Scope + URL utilities. All crawling and probing is constrained by Scope,
 * which is the primary safety boundary of the engine.
 */

export class Scope {
  readonly origin: URL;
  private readonly hostPatterns: string[];

  constructor(target: string, extraHosts: string[] = []) {
    const url = new URL(target.includes('://') ? target : `http://${target}`);
    this.origin = url;
    this.hostPatterns = [url.hostname, ...extraHosts.map((h) => h.toLowerCase())];
  }

  get baseUrl(): string {
    return `${this.origin.protocol}//${this.origin.host}`;
  }

  get hostname(): string {
    return this.origin.hostname;
  }

  isLocal(): boolean {
    const h = this.hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '0.0.0.0' || h.endsWith('.localhost');
  }

  inScope(raw: string): boolean {
    try {
      const u = new URL(raw, this.baseUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
      return this.hostPatterns.some(
        (p) => u.hostname.toLowerCase() === p || (p.startsWith('*.') && u.hostname.toLowerCase().endsWith(p.slice(1))),
      );
    } catch {
      return false;
    }
  }

  normalize(raw: string): string | null {
    try {
      const u = new URL(raw, this.baseUrl);
      if (!this.inScope(u.toString())) return null;
      u.hash = '';
      return u.toString();
    } catch {
      return null;
    }
  }

  resolve(path: string): string {
    return new URL(path, this.baseUrl).toString();
  }
}

export function parseParams(url: string): string[] {
  try {
    const u = new URL(url);
    return [...new Set([...u.searchParams.keys()])];
  } catch {
    return [];
  }
}

export function withParam(url: string, key: string, value: string): string {
  const u = new URL(url);
  u.searchParams.set(key, value);
  return u.toString();
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export function sameSite(a: string, b: string): boolean {
  try {
    const ha = new URL(a).hostname.split('.').slice(-2).join('.');
    const hb = new URL(b).hostname.split('.').slice(-2).join('.');
    return ha === hb;
  } catch {
    return false;
  }
}

const COMMON_PATHS = [
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/.env',
  '/.git/config',
  '/config.json',
  '/api',
  '/api/v1',
  '/api/docs',
  '/swagger.json',
  '/openapi.json',
  '/graphql',
  '/admin',
  '/login',
  '/debug',
  '/actuator/health',
  '/server-status',
];

export function discoveryPaths(): string[] {
  return [...COMMON_PATHS];
}

export function extractLinks(html: string, base: string): string[] {
  const out = new Set<string>();
  const attr = /\b(?:href|src|action)\s*=\s*["']([^"'#][^"']*)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = attr.exec(html))) {
    const raw = m[1].trim();
    if (!raw || raw.startsWith('javascript:') || raw.startsWith('mailto:') || raw.startsWith('data:')) continue;
    try {
      out.add(new URL(raw, base).toString());
    } catch {
      /* ignore malformed */
    }
  }
  const jsEndpoint = /["'`](\/(?:api|v\d|graphql|rest|internal|private)[A-Za-z0-9_\-/.]*)["'`]/g;
  while ((m = jsEndpoint.exec(html))) {
    try {
      out.add(new URL(m[1], base).toString());
    } catch {
      /* ignore */
    }
  }
  return [...out];
}

export function extractFormActions(html: string, base: string): Array<{ action: string; method: string; params: string[] }> {
  const forms: Array<{ action: string; method: string; params: string[] }> = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fm: RegExpExecArray | null;
  while ((fm = formRe.exec(html))) {
    const attrs = fm[1];
    const body = fm[2];
    const action = /\baction\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] ?? '';
    const method = (/\bmethod\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] ?? 'get').toUpperCase();
    const params: string[] = [];
    const inputRe = /<(?:input|textarea|select)\b([^>]*)>/gi;
    let im: RegExpExecArray | null;
    while ((im = inputRe.exec(body))) {
      const name = /\bname\s*=\s*["']([^"']+)["']/i.exec(im[1])?.[1];
      if (name) params.push(name);
    }
    try {
      forms.push({ action: new URL(action || base, base).toString(), method, params });
    } catch {
      /* ignore */
    }
  }
  return forms;
}
