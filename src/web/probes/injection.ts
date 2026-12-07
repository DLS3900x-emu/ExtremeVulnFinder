import type { SurfaceItem } from '../../types.js';
import type { HttpClient } from '../http.js';
import { materialize, type WebProbeContext } from '../context.js';
import { withParam } from '../../util/url.js';
import { newId } from '../../util/core.js';

function canary(prefix: string): string {
  return `${prefix}${newId().slice(0, 10)}`;
}

/**
 * Reflected XSS: inject a unique executable payload and confirm that the
 * exact payload is reflected *unescaped* into an HTML execution context.
 * Escaped reflections (e.g. &lt;svg) are explicitly treated as safe to
 * avoid false positives that plague naive scanners.
 */
export async function probeXss(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[]): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const payloads = [
    (c: string) => `<svg/onload=${c}>`,
    (c: string) => `"><img src=x onerror=${c}>`,
    (c: string) => `'\"><${c}>`,
  ];

  for (const item of surface) {
    if (ctx.stopped()) return;
    if (item.method !== 'GET' && item.method !== 'POST') continue;
    for (const param of item.params.slice(0, 6)) {
      for (const make of payloads) {
        const id = canary('x');
        const payload = make(id);
        const url = withParam(item.url, param, payload);
        const res = item.method === 'POST'
          ? await client.post(item.url, `${encodeURIComponent(param)}=${encodeURIComponent(payload)}`)
          : await client.get(url);
        bump('requests');
        bump('probesRun');
        if (res.error || res.status >= 500) continue;

        const contentType = res.headers['content-type'] ?? '';
        const isHtml = /html|xml/i.test(contentType) || /<html|<!doctype/i.test(res.body);
        if (!isHtml) continue;

        // Exact reflected, unescaped, executable marker
        const unescaped = new RegExp(`(?:<svg/onload=${id}>|onerror=${id}>|<${id}>)`).test(res.body);
        const escaped = /&lt;|&#x3c;|&#60;/i.test(res.body);
        if (unescaped && !escaped) {
          log('finding', `XSS confirmed on ${param} @ ${item.url}`);
          emit(
            materialize(
              {
                module: 'inject.xss',
                title: `Reflected Cross-Site Scripting (XSS) via "${param}"`,
                severity: 'high',
                cvss: 8.2,
                cwe: 'CWE-79',
                owasp: 'A03:2021 Injection',
                description: `The parameter "${param}" reflects attacker-controlled input into an HTML execution context without encoding. Payload <svg/onload=${id}> was returned verbatim, so arbitrary JavaScript executes in the victim's origin — enabling session theft and account takeover.`,
                remediation: 'Context-aware output encoding (HTML, attribute, JS, URL) on every reflection; adopt a strict CSP without unsafe-inline as defence-in-depth. Use a templating engine with auto-escaping enabled.',
                target: url,
                confidence: 'confirmed',
                evidence: { request: res.requestLine, response: res.body.slice(0, 1600), note: `payload reflected unescaped: ${payload}` },
                tags: ['web', 'xss', 'injection'],
                dedupeKey: `inject.xss:${new URL(item.url).pathname}:${param}`,
              },
              scan,
            ),
          );
          return; // one confirmed finding per parameter
        }
      }
    }
  }
}

const SQL_ERRORS: Array<[string, RegExp]> = [
  ['MySQL', /SQL syntax.*MySQL|Warning.*mysql_|MySqlException|valid MySQL result/i],
  ['PostgreSQL', /PostgreSQL.*ERROR|Warning.*pg_|pg_query\(\)|unterminated quoted string at or near/i],
  ['MSSQL', /Microsoft OLE DB Provider for ODBC|Unclosed quotation mark after the character string|SqlException.*System\.Data\.SqlClient/i],
  ['Oracle', /ORA-\d{5}|quoted string not properly terminated/i],
  ['SQLite', /SQLite\/JDBCDriver|SQLite\.Exception|sqlite3\.OperationalError|unrecognized token: /i],
  ['MongoDB', /MongoServerError|E11000 duplicate key|CastError.*ObjectId/i],
];

/**
 * Error-based SQL injection with a differential control:
 * we compare the response to a benign quoted value vs. a deliberately
 * unbalanced quote — only a *new* SQL error in the break case is reported,
 * which suppresses the "error appears for every input" trap.
 */
export async function probeSqli(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[]): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const sqlReported = new Set<string>();
  for (const item of surface) {
    if (ctx.stopped()) return;
    for (const param of item.params.slice(0, 6)) {
      const controlUrl = withParam(item.url, param, canary('benign'));
      const control = item.method === 'POST'
        ? await client.post(item.url, `${encodeURIComponent(param)}=${encodeURIComponent(canary('benign'))}`)
        : await client.get(controlUrl);
      bump('requests');

      for (const breaker of [`'`, `"`, `')`]) {
        const probeUrl = withParam(item.url, param, `${breaker}${canary('s')}`);
        const res = item.method === 'POST'
          ? await client.post(item.url, `${encodeURIComponent(param)}=${encodeURIComponent(breaker)}`)
          : await client.get(probeUrl);
        bump('requests');
        bump('probesRun');
        if (res.error) continue;
        if (sqlReported.has(`${new URL(item.url).pathname}:${param}`)) break;
        for (const [db, re] of SQL_ERRORS) {
          if (re.test(res.body) && !re.test(control.body) && !sqlReported.has(`${new URL(item.url).pathname}:${param}`)) {
            sqlReported.add(`${new URL(item.url).pathname}:${param}`);
            log('finding', `SQLi (${db}) via ${param} @ ${item.url}`);
            emit(
              materialize(
                {
                  module: 'inject.sqli',
                  title: `SQL Injection (error-based, ${db}) via "${param}"`,
                  severity: 'critical',
                  cvss: 9.8,
                  cwe: 'CWE-89',
                  owasp: 'A03:2021 Injection',
                  description: `Injecting an unbalanced quote character into "${param}" produces a ${db} database error that is absent for benign input. This confirms the value reaches a SQL query unsanitised and enables data exfiltration, authentication bypass and often OS command execution.`,
                  remediation: 'Use parameterised queries / prepared statements everywhere. Never concatenate input into SQL. Apply least-privilege database roles and disable verbose error output in production.',
                  target: probeUrl,
                  confidence: 'confirmed',
                  evidence: {
                    request: res.requestLine,
                    response: res.body.slice(0, 1600),
                    note: `control response clean; breaker "${breaker}" triggered ${db} error`,
                  },
                  tags: ['web', 'sqli', 'injection'],
                  dedupeKey: `inject.sqli:${new URL(item.url).pathname}:${param}`,
                },
                scan,
              ),
            );
            break;
          }
        }
      }
    }
  }
}

/**
 * Server-Side Template Injection using arithmetic evaluation canaries.
 * Unique random operands avoid accidental matches and prove evaluation.
 */
export async function probeSsti(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[]): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const engines = [
    { name: 'Jinja2/Twig ({{ }})', wrap: (e: string) => `{{${e}}}`, sev: 'critical' as const },
    { name: 'Freemarker/EL (${ })', wrap: (e: string) => `\${${e}}`, sev: 'critical' as const },
    { name: 'ERB/Ruby (<%= %>)', wrap: (e: string) => `<%= ${e} %>`, sev: 'critical' as const },
  ];

  for (const item of surface) {
    if (ctx.stopped()) return;
    for (const param of item.params.slice(0, 5)) {
      const a = 4000 + Math.floor(Math.random() * 5000);
      const b = 3000 + Math.floor(Math.random() * 5000);
      const expected = String(a * b);
      for (const engine of engines) {
        const expr = `${a}*${b}`;
        const payload = engine.wrap(expr);
        const url = withParam(item.url, param, payload);
        const res = item.method === 'POST'
          ? await client.post(item.url, `${encodeURIComponent(param)}=${encodeURIComponent(payload)}`)
          : await client.get(url);
        bump('requests');
        bump('probesRun');
        if (res.error) continue;
        if (res.body.includes(expected)) {
          log('finding', `SSTI confirmed via ${param} @ ${item.url}`);
          emit(
            materialize(
              {
                module: 'inject.ssti',
                title: `Server-Side Template Injection via "${param}"`,
                severity: 'critical',
                cvss: 9.1,
                cwe: 'CWE-1336',
                owasp: 'A03:2021 Injection',
                description: `The ${engine.name} expression ${expr} was evaluated server-side and returned ${expected}. Template injection typically escalates to remote code execution via engine internals (e.g. Jinja2 config/__class__ chains).`,
                remediation: 'Never build templates from user input. Pass untrusted values as template *data* with sandboxed/auto-escaping environments, and restrict template engine capabilities in production.',
                target: url,
                confidence: 'confirmed',
                evidence: { request: res.requestLine, response: res.body.slice(0, 1600), note: `${expr} evaluated to ${expected}` },
                tags: ['web', 'ssti', 'rce', 'injection'],
                dedupeKey: `inject.ssti:${new URL(item.url).pathname}:${param}`,
              },
              scan,
            ),
          );
          break;
        }
      }
    }
  }
}

/**
 * Command injection detection via time-based blind canaries.
 * We use a sleep difference (3s) between benign and injected requests,
 * requiring the delta to exceed a conservative threshold.
 */
export async function probeCommandInjection(client: HttpClient, ctx: WebProbeContext, surface: SurfaceItem[]): Promise<void> {
  const { scan, emit, log, bump } = ctx;
  const sleepers = [';sleep 3', '|sleep 3', '`sleep 3`', '$(sleep 3)'];
  for (const item of surface) {
    if (ctx.stopped()) return;
    for (const param of item.params.slice(0, 4)) {
      const baselineUrl = withParam(item.url, param, canary('t'));
      const baseline = await client.get(baselineUrl);
      bump('requests');
      if (baseline.error) continue;
      for (const s of sleepers) {
        const url = withParam(item.url, param, `${canary('c')}${s}`);
        const res = await client.get(url);
        bump('requests');
        bump('probesRun');
        const delta = res.elapsedMs - baseline.elapsedMs;
        if (!res.error && delta > 2400) {
          log('finding', `command injection (time-based) via ${param} @ ${item.url}`);
          emit(
            materialize(
              {
                module: 'inject.cmdi',
                title: `OS Command Injection (time-based blind) via "${param}"`,
                severity: 'critical',
                cvss: 9.9,
                cwe: 'CWE-78',
                owasp: 'A03:2021 Injection',
                description: `Appending "${s}" to "${param}" delayed the response by ${delta}ms versus a ${baseline.elapsedMs}ms baseline, indicating the shell executed the injected command. This is generally direct remote code execution.`,
                remediation: 'Avoid shell invocation entirely; use language-native APIs (execFile with argument arrays, no shell). If shells are unavoidable, strict allowlist validation of every argument.',
                target: url,
                confidence: 'firm',
                evidence: {
                  request: res.requestLine,
                  note: `baseline ${baseline.elapsedMs}ms → injected ${res.elapsedMs}ms (Δ ${delta}ms)`,
                },
                tags: ['web', 'rce', 'cmdi', 'injection'],
                dedupeKey: `inject.cmdi:${item.url}:${param}`,
              },
              scan,
            ),
          );
          break;
        }
      }
    }
  }
}

export function discoverySurface(surface: SurfaceItem[], base: string): SurfaceItem[] {
  // Ensure base URL participates in probing even without parameters
  if (!surface.some((s) => s.url === base)) {
    return [{ url: base, method: 'GET', params: ['q', 'search', 'id', 'page', 'name', 'query'], source: 'probe' }, ...surface];
  }
  return surface;
}
