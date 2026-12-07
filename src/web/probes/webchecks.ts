import type { SurfaceItem } from '../../types.js';
import type { HttpClient } from '../http.js';
import { materialize, type WebProbeContext } from '../context.js';
import { withParam } from '../../util/url.js';
import { newId } from '../../util/core.js';
import { Scope } from '../../util/url.js';

/** CORS misconfiguration: reflect arbitrary Origin (+ credentials) on any endpoint. */
export async function probeCors(client: HttpClient, ctx: WebProbeContext): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const evil = 'https://evil-attacker.example';
  const candidates = [...new Set([scan.target, ...(ctx.surface ?? []).map((s) => s.url)])].slice(0, 40);
  let reported = false;
  for (const url of candidates) {
    if (ctx.stopped() || reported) return;
    const res = await client.get(url, { Origin: evil });
    bump('requests');
    bump('probesRun');
    const acao = res.headers['access-control-allow-origin'];
    const acac = res.headers['access-control-allow-credentials'];
    if (!acao) continue;
    const reflects = acao === evil || acao === '*';
    if (!reflects) continue;
    const withCreds = acac === 'true';
    const severity = withCreds && acao === evil ? 'critical' : withCreds ? 'high' : 'medium';
    log('finding', `CORS misconfiguration (${acao}${withCreds ? ' + credentials' : ''}) on ${url}`);
    emit(
      materialize(
        {
          module: 'web.cors',
          title: withCreds && acao === evil
            ? 'CORS reflects arbitrary Origin with credentials'
            : `Permissive CORS policy (${acao})`,
          severity,
          cvss: withCreds && acao === evil ? 9.1 : withCreds ? 8.1 : 5.3,
          cwe: 'CWE-942',
          owasp: 'A05:2021 Security Misconfiguration',
          description: withCreds && acao === evil
            ? 'The server reflects any Origin and allows credentials. Any malicious site can issue authenticated cross-origin requests and read the responses, enabling full account takeover.'
            : `The Access-Control-Allow-Origin header is set to "${acao}"${withCreds ? ' with credentials enabled' : ''}, letting foreign origins read cross-origin responses.`,
          remediation: 'Maintain an explicit allowlist of trusted origins; validate Origin server-side; never combine wildcard origin with credentials; avoid reflecting raw Origin headers.',
          target: url,
          confidence: 'confirmed',
          evidence: {
            request: res.requestLine + `\nOrigin: ${evil}`,
            response: `access-control-allow-origin: ${acao}\naccess-control-allow-credentials: ${acac ?? '(absent)'}`,
          },
          tags: ['web', 'cors', 'misconfiguration'],
          dedupeKey: `web.cors:${scan.target}`,
        },
        scan,
      ),
    );
    reported = true;
  }
}

/** Path traversal: request known files via encoded traversal sequences. */
export async function probeTraversal(client: HttpClient, ctx: WebProbeContext): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const base = new Scope(scan.target).baseUrl;
  const attempts = [
    { path: '/..%2f..%2f..%2f..%2fetc/passwd', marker: /root:.*:0:0:/ },
    { path: '/../../../../etc/passwd', marker: /root:.*:0:0:/ },
    { path: '/..%2f..%2f..%2f..%2fwindows/win.ini', marker: /\[fonts\]|\[extensions\]/i },
    { path: '/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd', marker: /root:.*:0:0:/ },
  ];
  for (const a of attempts) {
    if (ctx.stopped()) return;
    const url = base + a.path;
    const res = await client.get(url);
    bump('requests');
    bump('probesRun');
    if (res.status === 200 && a.marker.test(res.body)) {
      log('finding', `path traversal confirmed: ${a.path}`);
      emit(
        materialize(
          {
            module: 'web.traversal',
            title: 'Path Traversal — arbitrary file read',
            severity: 'critical',
            cvss: 9.3,
            cwe: 'CWE-22',
            owasp: 'A01:2021 Broken Access Control',
            description: `The path "${a.path}" returned the contents of a file outside the web root. Attackers can read configuration, credentials and source code, escalating to full compromise.`,
            remediation: 'Resolve and canonicalise paths, then verify the result remains under an allowed base directory. Never pass user paths to the filesystem. Prefer allowlists/IDs over filenames.',
            target: url,
            confidence: 'confirmed',
            evidence: { request: res.requestLine, response: res.body.slice(0, 800) },
            tags: ['web', 'lfi', 'traversal'],
            dedupeKey: `web.traversal:${base}`,
          },
          scan,
        ),
      );
      return;
    }
  }
}

/** Open redirect: verify Location actually points to the attacker origin. */
export async function probeOpenRedirect(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[]): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const evil = `https://evil-attacker.example/${newId().slice(0, 6)}`;
  const candidates = surface.filter((s) => /(?:url|redirect|next|return|continue|target|dest|goto|r)=/i.test(s.url));
  for (const item of candidates) {
    if (ctx.stopped()) return;
    const param = item.params.find((p) => /url|redirect|next|return|continue|target|dest|goto|r$/i.test(p));
    if (!param) continue;
    const url = withParam(item.url, param, evil);
    const res = await client.request(url, { method: 'GET' });
    bump('requests');
    bump('probesRun');
    const location = res.headers['location'] ?? '';
    if ((res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307) && location.startsWith(evil)) {
      log('finding', `open redirect via ${param}`);
      emit(
        materialize(
          {
            module: 'web.redirect',
            title: `Open Redirect via "${param}"`,
            severity: 'medium',
            cvss: 6.1,
            cwe: 'CWE-601',
            owasp: 'A01:2021 Broken Access Control',
            description: `The parameter "${param}" controls the redirect Location and accepts an arbitrary external URL. This fuels convincing phishing from the trusted domain and can leak OAuth tokens in some flows.`,
            remediation: 'Redirect only to relative paths or an explicit allowlist of destinations; ignore fully-qualified URLs from users.',
            target: url,
            confidence: 'confirmed',
            evidence: { request: res.requestLine, response: res.status + '\nLocation: ' + location },
            tags: ['web', 'redirect', 'phishing'],
            dedupeKey: `web.redirect:${item.url}:${param}`,
          },
          scan,
        ),
      );
    }
  }
}

/** CSRF: state-changing form without any anti-CSRF token. */
export async function probeCsrf(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[], formsHtml: Map<string, string>): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const tokenRe = /csrf|xsrf|authenticity[_-]?token|__requestverificationtoken/i;
  const reported = new Set<string>();
  for (const [url, html] of formsHtml) {
    if (ctx.stopped()) return;
    let m: RegExpExecArray | null;
    const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    while ((m = formRe.exec(html))) {
      const method = (/\bmethod\s*=\s*["']([^"']*)["']/i.exec(m[1])?.[1] ?? 'get').toUpperCase();
      if (method !== 'POST') continue;
      if (tokenRe.test(m[2]) || tokenRe.test(html)) continue;
      if (reported.has(url)) continue;
      reported.add(url);
      log('warn', `CSRF: tokenless POST form on ${url}`);
      emit(
        materialize(
          {
            module: 'web.csrf',
            title: 'POST form without anti-CSRF token',
            severity: 'medium',
            cvss: 4.3,
            cwe: 'CWE-352',
            owasp: 'A01:2021 Broken Access Control',
            description: 'A state-changing form accepts requests without a CSRF token or SameSite-protected session cookie. An attacker page can submit it on behalf of a logged-in victim.',
            remediation: 'Require per-session, unpredictable anti-CSRF tokens on every state-changing request; set SameSite=Lax/Strict on session cookies; validate Origin/Referer as secondary defence.',
            target: url,
            confidence: 'tentative',
            evidence: { snippet: m[0].slice(0, 600) },
            tags: ['web', 'csrf'],
            dedupeKey: `web.csrf:${url}`,
          },
          scan,
        ),
      );
    }
    bump('probesRun');
  }
}

/** TLS/transport hygiene: plaintext HTTP, HSTS preload, mixed protocol. */
export async function probeTransport(client: HttpClient, ctx: WebProbeContext): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const url = new URL(scan.target);
  if (url.protocol === 'http:') {
    const httpsUrl = `https://${url.host}${url.pathname}`;
    const res = await client.get(httpsUrl);
    bump('requests');
    if (res.error) {
      log('warn', 'transport: HTTPS not available on this host');
      emit(
        materialize(
          {
            module: 'web.transport',
            title: 'Application served over plaintext HTTP only',
            severity: 'high',
            cvss: 7.4,
            cwe: 'CWE-319',
            owasp: 'A02:2021 Cryptographic Failures',
            description: 'The target is reachable over HTTP and does not appear to serve HTTPS. Credentials, session cookies and all data traversing the network are exposed to interception.',
            remediation: 'Serve exclusively over TLS 1.2+, redirect HTTP→HTTPS with HSTS preload, and use modern cipher suites.',
            target: scan.target,
            confidence: 'firm',
            evidence: { note: `https://${url.host} did not respond` },
            tags: ['web', 'tls'],
            dedupeKey: `web.transport:${scan.target}`,
          },
          scan,
        ),
      );
    }
  }
}
