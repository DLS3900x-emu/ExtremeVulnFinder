import type { Finding, SurfaceItem } from '../types.js';
import type { HttpClient } from './http.js';
import { materialize, type FindingDraft, type WebProbeContext } from './context.js';
import { discoveryPaths } from '../util/url.js';

const SECURITY_HEADERS: Array<{ key: string; name: string; severity: Finding['severity']; cvss: number; cwe: string; remediation: string }> = [
  {
    key: 'content-security-policy',
    name: 'Content-Security-Policy',
    severity: 'medium',
    cvss: 5.3,
    cwe: 'CWE-1021',
    remediation: 'Deploy a restrictive CSP, e.g. default-src \'self\'; script-src \'self\'; object-src \'none\'; base-uri \'none\'.',
  },
  {
    key: 'strict-transport-security',
    name: 'Strict-Transport-Security',
    severity: 'low',
    cvss: 3.1,
    cwe: 'CWE-319',
    remediation: 'Add Strict-Transport-Security: max-age=63072000; includeSubDomains; preload on HTTPS responses.',
  },
  {
    key: 'x-content-type-options',
    name: 'X-Content-Type-Options',
    severity: 'low',
    cvss: 3.1,
    cwe: 'CWE-16',
    remediation: 'Add X-Content-Type-Options: nosniff to every response.',
  },
  {
    key: 'x-frame-options',
    name: 'X-Frame-Options',
    severity: 'low',
    cvss: 3.1,
    cwe: 'CWE-1021',
    remediation: 'Add X-Frame-Options: DENY (or frame-ancestors \'none\' in CSP).',
  },
  {
    key: 'referrer-policy',
    name: 'Referrer-Policy',
    severity: 'info',
    cvss: 0,
    cwe: 'CWE-200',
    remediation: 'Add Referrer-Policy: strict-origin-when-cross-origin.',
  },
  {
    key: 'permissions-policy',
    name: 'Permissions-Policy',
    severity: 'info',
    cvss: 0,
    cwe: 'CWE-16',
    remediation: 'Add a Permissions-Policy disabling unused browser features (camera, microphone, geolocation).',
  },
];

interface Fingerprint {
  server?: string;
  poweredBy?: string;
  frameworks: string[];
}

export function fingerprint(headers: Record<string, string>, body: string): Fingerprint {
  const frameworks = new Set<string>();
  const server = headers['server'];
  const poweredBy = headers['x-powered-by'];
  const joined = `${poweredBy ?? ''} ${body.slice(0, 20_000)}`.toLowerCase();
  const hints: Array<[string, RegExp]> = [
    ['Express', /express|x-powered-by:\s*express/],
    ['Next.js', /__next_data__|_next\/static/],
    ['React', /react(?:-dom)?[./]/],
    ['Vue', /vue(?:\.runtime)?[./]|__vue__/],
    ['Angular', /ng-version|angular[./]/],
    ['WordPress', /wp-content|wp-includes/],
    ['Drupal', /drupal\.js|sites\/default\/files/],
    ['Laravel', /laravel_session|csrf-token/],
    ['Django', /csrftoken|django-admin/],
    ['Rails', /rails|csrf-token.*authenticity_token/],
    ['Spring', /whitelabel error page|spring/],
    ['ASP.NET', /asp\.net|__viewstate|x-aspnet-version/],
    ['GraphQL', /graphql|__schema/],
    ['jQuery', /jquery[.-]/],
    ['Bootstrap', /bootstrap[.-]/],
    ['PHP', /\.php|phpsessid/],
  ];
  for (const [name, re] of hints) if (re.test(joined)) frameworks.add(name);
  for (const v of Object.values(headers)) {
    const m = /^([\w.-]+)\/(\d[\w.]*)/.exec(v);
    if (m) frameworks.add(m[1]);
  }
  return { server, poweredBy, frameworks: [...frameworks] };
}

export async function runRecon(client: HttpClient, ctx: WebProbeContext): Promise<{ frameworks: string[]; server?: string }> {
  const { scan, emit, log, bump } = ctx;
  const base = scan.target;
  log('info', `recon: fingerprinting ${base}`);
  const res = await client.get(base);
  bump('requests');
  if (res.error) {
    log('warn', `recon: target unreachable (${res.error})`);
    return { frameworks: [] };
  }

  const fp = fingerprint(res.headers, res.body);
  log('info', `recon: server=${fp.server ?? 'unknown'} powered-by=${fp.poweredBy ?? '—'} tech=[${fp.frameworks.join(', ') || 'none'}]`);
  if (fp.poweredBy && /\d+\.\d+/.test(fp.poweredBy)) {
    emit(
      materialize(
        {
          module: 'recon.headers',
          title: 'Technology version disclosure via X-Powered-By',
          severity: 'low',
          cvss: 3.1,
          cwe: 'CWE-200',
          description: `The application advertises its framework and version ("${fp.poweredBy}"). Version disclosure accelerates exploit targeting.`,
          remediation: 'Disable X-Powered-By (Express: app.disable("x-powered-by"); PHP: expose_php = Off).',
          target: base,
          evidence: { response: `X-Powered-By: ${fp.poweredBy}` },
          tags: ['recon', 'disclosure'],
          dedupeKey: `recon.x-powered-by:${base}`,
        },
        scan,
      ),
    );
  }
  if (fp.server && /\/\d/.test(fp.server)) {
    emit(
      materialize(
        {
          module: 'recon.headers',
          title: 'Server version disclosure',
          severity: 'info',
          cvss: 0,
          cwe: 'CWE-200',
          description: `The Server header leaks product/version: "${fp.server}".`,
          remediation: 'Configure the reverse proxy to emit a generic Server header (e.g. nginx: server_tokens off;).',
          target: base,
          evidence: { response: `Server: ${fp.server}` },
          tags: ['recon', 'disclosure'],
          dedupeKey: `recon.server:${base}`,
        },
        scan,
      ),
    );
  }

  // Missing security headers
  const missing = SECURITY_HEADERS.filter((h) => !(h.key in res.headers));
  for (const h of missing) {
    const draft: FindingDraft = {
      module: 'recon.headers',
      title: `Missing security header: ${h.name}`,
      severity: h.severity,
      cvss: h.cvss,
      cwe: h.cwe,
      description: `The response for ${base} does not set ${h.name}. Absence weakens defence-in-depth against ${h.name.includes('Transport') ? 'protocol downgrade and cookie theft' : h.name.includes('Content-Security') ? 'XSS and injection' : h.name.includes('Frame') ? 'clickjacking' : 'content sniffing and information leakage'}.`,
      remediation: h.remediation,
      target: base,
      evidence: { response: `HTTP ${res.status}\nheaders present: ${Object.keys(res.headers).join(', ') || '(none)'}` },
      tags: ['recon', 'headers', 'hardening'],
      dedupeKey: `recon.missing-header:${h.key}:${base}`,
    };
    emit(materialize(draft, scan));
  }

  // Cookies without Secure/HttpOnly
  const setCookie = res.headers['set-cookie'];
  if (setCookie) {
    const cookies = setCookie.split(/,(?=[^;]+?=)/);
    const badSecure = cookies.filter((c) => !/;\s*secure/i.test(c) && !/;\s*samesite=none/i.test(c));
    const badHttpOnly = cookies.filter((c) => !/;\s*httponly/i.test(c));
    if (badSecure.length > 0) {
      emit(
        materialize(
          {
            module: 'recon.cookies',
            title: 'Cookie issued without Secure flag',
            severity: 'medium',
            cvss: 5.4,
            cwe: 'CWE-614',
            description: `${badSecure.length} cookie(s) are set without the Secure attribute, allowing transmission over plaintext channels and theft via passive network attacks.`,
            remediation: 'Set Secure; HttpOnly; SameSite=Lax on all session-bearing cookies.',
            target: base,
            evidence: { response: badSecure.map((c) => c.trim()).join('\n') },
            tags: ['recon', 'cookies'],
            dedupeKey: `recon.cookie-secure:${base}`,
          },
          scan,
        ),
      );
    }
    if (badHttpOnly.length > 0) {
      emit(
        materialize(
          {
            module: 'recon.cookies',
            title: 'Session cookie missing HttpOnly',
            severity: 'medium',
            cvss: 4.3,
            cwe: 'CWE-1004',
            description: 'A cookie is readable from JavaScript (no HttpOnly), so any XSS escalates directly to session theft.',
            remediation: 'Add HttpOnly to session cookies.',
            target: base,
            evidence: { response: badHttpOnly.map((c) => c.trim()).join('\n') },
            tags: ['recon', 'cookies'],
            dedupeKey: `recon.cookie-httponly:${base}`,
          },
          scan,
        ),
      );
    }
  }

  // Exposed artifacts
  const exposed = await checkExposedArtifacts(client, ctx);
  if (exposed.length > 0) log('warn', `recon: ${exposed.length} exposed artifact(s) reachable`);

  return { frameworks: fp.frameworks, server: fp.server };
}

const EXPOSURE_CHECKS: Array<{ path: string; title: string; severity: Finding['severity']; cvss: number; cwe: string; marker: RegExp; tags: string[] }> = [
  { path: '/.env', title: 'Exposed .env configuration file', severity: 'critical', cvss: 9.8, cwe: 'CWE-538', marker: /^\s*[A-Z0-9_]+\s*=/m, tags: ['secrets', 'exposure'] },
  { path: '/.git/config', title: 'Exposed .git repository metadata', severity: 'high', cvss: 7.5, cwe: 'CWE-538', marker: /\[core\]|repositoryformatversion/i, tags: ['exposure', 'source-leak'] },
  { path: '/server-status', title: 'Apache server-status publicly reachable', severity: 'medium', cvss: 5.3, cwe: 'CWE-200', marker: /Apache Server Status|requests currently being processed/i, tags: ['exposure', 'debug'] },
  { path: '/actuator/health', title: 'Spring Actuator management endpoint exposed', severity: 'high', cvss: 7.5, cwe: 'CWE-200', marker: /"status"\s*:\s*"UP"|"components"/i, tags: ['exposure', 'debug'] },
  { path: '/swagger.json', title: 'API schema (Swagger/OpenAPI) exposed', severity: 'low', cvss: 3.7, cwe: 'CWE-200', marker: /"swagger"|"openapi"/i, tags: ['exposure', 'api'] },
  { path: '/.well-known/security.txt', title: 'security.txt present (informational)', severity: 'info', cvss: 0, cwe: 'CWE-1059', marker: /^Contact:/im, tags: ['recon'] },
];

async function checkExposedArtifacts(client: HttpClient, ctx: WebProbeContext): Promise<string[]> {
  const { scan, emit, bump } = ctx;
  const found: string[] = [];
  for (const check of EXPOSURE_CHECKS) {
    if (ctx.stopped()) break;
    const url = new URL(check.path, scan.target).toString();
    const res = await client.get(url);
    bump('requests');
    bump('probesRun');
    if (res.status === 200 && check.marker.test(res.body)) {
      found.push(check.path);
      emit(
        materialize(
          {
            module: 'recon.exposure',
            title: check.title,
            severity: check.severity,
            cvss: check.cvss,
            cwe: check.cwe,
            description: `The file ${check.path} is served publicly and matched the expected content signature. ${check.path === '/.env' ? 'Environment files routinely contain database passwords, API keys and signing secrets — full compromise is usually one step away.' : ''}`,
            remediation: `Block ${check.path} at the edge/CDN, remove it from application roots, and rotate any secrets it contained.`,
            target: url,
            confidence: 'confirmed',
            evidence: { response: `HTTP ${res.status} ${check.path}\n${res.body.slice(0, 700)}` },
            tags: ['web', ...check.tags],
            dedupeKey: `recon.exposure:${check.path}:${scan.target}`,
          },
          scan,
        ),
      );
    }
  }
  return found;
}

export async function mapRobots(client: HttpClient, ctx: WebProbeContext): Promise<SurfaceItem[]> {
  const out: SurfaceItem[] = [];
  const res = await client.get(new URL('/robots.txt', ctx.scan.target).toString());
  ctx.bump('requests');
  if (res.status !== 200 || !/disallow|allow/i.test(res.body)) return out;
  ctx.log('info', 'crawl: robots.txt discovered — seeding with disallowed paths');
  for (const line of res.body.split('\n')) {
    const m = /^\s*(?:Disallow|Allow)\s*:\s*(\S+)/i.exec(line);
    if (!m) continue;
    const p = m[1];
    if (!p || p === '/' || p.includes('*')) continue;
    try {
      out.push({ url: new URL(p, ctx.scan.target).toString(), method: 'GET', params: [], source: 'robots' });
    } catch {
      /* ignore */
    }
  }
  return out;
}

export function discoverySeeds(base: string): string[] {
  return discoveryPaths().map((p) => new URL(p, base).toString());
}

export function headersToText(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}
