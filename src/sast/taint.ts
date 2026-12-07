import type { FlowStep, Severity } from '../types.js';
import type { FunctionUnit, IndexedProject } from './parse.js';
import { functionId } from './parse.js';
import { SINK_TITLES, type SinkRule } from './languages.js';

/**
 * Interprocedural taint analysis.
 *
 * Design: two-phase, context-insensitive forward propagation.
 *
 *  PHASE A — local analysis (per function, no cross-call knowledge):
 *    a) Collect variables assigned from a SOURCE (seeds).
 *    b) Collect variables assigned from an already-tainted variable.
 *    c) Collect sanitizer kills: a variable assigned through a sanitizer is
 *       removed from the tainted set (kill), so `parseInt(x)` breaks the flow.
 *
 *  PHASE B — interprocedural propagation:
 *    Seed a worklist with every function that has local taint. Walk the call
 *    graph FORWARD. A function reached from a tainted caller receives taint
 *    in its PARAMETERS (argument passing), which re-runs the local flow with
 *    those parameters pre-tainted ("parameter injection"). This is what makes
 *    route -> helper -> helper -> sink chains resolvable.
 *
 *  PHASE C — sink matching:
 *    For each function carrying taint, test every SINK. A sink fires when its
 *    dangerous argument references a tainted variable, a live parameter, or
 *    (for expression-less sinks like template compilation) the containing
 *    statement flows from taint. Sanitizer-killed variables suppress firing.
 *
 * Precision guards:
 *  - A sink line that itself contains a sanitizer call is skipped.
 *  - Parameterised/prepared statements are recognised as safe sinks.
 *  - Placeholder values ("example", "changeme", "<your-key>") never fire secrets.
 */

export interface TaintFinding {
  kind: SinkRule['kind'];
  severity: Severity;
  cvss: number;
  title: string;
  cwe: string;
  owasp: string;
  remediation: string;
  confidence: 'firm' | 'tentative';
  file: string;
  relPath: string;
  line: number;
  snippet: string;
  sinkCode: string;
  flow: FlowStep[];
  taintedVars: string[];
  interprocedural: boolean;
}

interface LocalFlow {
  /** Variables tainted by a local source or derivation. */
  tainted: Set<string>;
  /** Variables that passed through a sanitizer (kill set). */
  killed: Set<string>;
  sourceLine: number;
  /** Line indices (absolute) where a source appeared. */
  sourceLines: number[];
}

interface WorkItem {
  fn: FunctionUnit;
  /** Parameters receiving taint from the caller. */
  taintedParams: Set<string>;
  /** Set of tainted variables additionally carried in (locals from caller scope are NOT carried — only params). */
  depth: number;
  path: FlowStep[];
  interprocedural: boolean;
}

const MAX_DEPTH = 6;
const MAX_FINDINGS_PER_FUNCTION = 8;

/** Prepared-statement / ORM-binding detection — these sinks are safe by construction. */
const SAFE_SINK_HINTS: RegExp[] = [
  /\?["'`]?\s*,/, // positional placeholder e.g. execute("... ?", [x])
  /\?\s*(?:,|\))/,
  /\$\d+/, // PG positional $1
  /:\w+/, // named placeholder  :id
  /\{[^}]*\}/, // template binding {id} in ORM DSLs
  /setString\s*\(|setInt\s*\(|setParameter\s*\(/, // JDBC/ORM binding
  /\bParameterizedQuery\b|\bparams\s*:/i,
];

function isComment(line: string, fn: FunctionUnit): boolean {
  return fn.language.lineComment.test(line);
}

/**
 * Blank out string literals so words inside SQL/text don't create noise,
 * while PRESERVING interpolation expressions (`... ${x} ...` and f"...{x}...")
 * because those are exactly where taint flows in modern code.
 */
function stripStrings(line: string): string {
  let out = '';
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    const isFString = (ch === 'f' || ch === 'F') && (line[i + 1] === '"' || line[i + 1] === "'");
    if (isFString) {
      const q = line[i + 1];
      i += 2;
      let buf = '';
      while (i < line.length && line[i] !== q) {
        if (line[i] === '\\') { i += 2; continue; }
        if (line[i] === '{' && line[i + 1] !== '{') {
          let depth = 1;
          i += 1;
          const start = i;
          while (i < line.length && depth > 0) {
            if (line[i] === '{') depth += 1;
            else if (line[i] === '}') depth -= 1;
            if (depth > 0) i += 1;
          }
          buf += ' ' + line.slice(start, i) + ' ';
          i += 1;
        } else i += 1;
      }
      i += 1;
      out += '""' + buf;
      continue;
    }
    if (ch === '`') {
      i += 1;
      let buf = '';
      while (i < line.length && line[i] !== '`') {
        if (line[i] === '\\') { i += 2; continue; }
        if (line[i] === '$' && line[i + 1] === '{') {
          let depth = 1;
          i += 2;
          const start = i;
          while (i < line.length && depth > 0) {
            if (line[i] === '{') depth += 1;
            else if (line[i] === '}') depth -= 1;
            if (depth > 0) i += 1;
          }
          buf += ' ' + line.slice(start, i) + ' ';
          i += 1;
        } else i += 1;
      }
      i += 1;
      out += '``' + buf;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i += 1;
      while (i < line.length && line[i] !== q) {
        if (line[i] === '\\') i += 1;
        i += 1;
      }
      i += 1;
      out += '""';
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function assignmentTargets(line: string): string[] {
  const out: string[] = [];
  const re =
    /(?:^|[\s;{(,])(?:(?:const|let|var|final|val|auto|my|our|local|\$)?\s*)(?:(?:this|self|window|global)\.)?\$?([A-Za-z_][\w]*)\s*(?::[^=]+)?=(?!=|>)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    const name = m[1];
    if (['if', 'for', 'while', 'switch', 'return', 'typeof', 'new', 'else'].includes(name)) continue;
    out.push(name);
  }
  return out;
}

function refsVar(text: string, v: string): boolean {
  if (!v || v.length < 1) return false;
  const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Must not be preceded by an identifier char, and must not be followed by an
  // identifier char other than a property-access dot. This prevents a param
  // named "q" from matching inside a random token such as "xq3a".
  return new RegExp(`(?<![\w$])${esc}(?![\w])`).test(text);
}

function sanitized(line: string, fn: FunctionUnit): boolean {
  return fn.language.sanitizers.some((re) => re.test(line));
}

function hasSource(line: string, fn: FunctionUnit): boolean {
  return fn.language.sourcePatterns.some((re) => re.test(line));
}

/** Build the tainted-variable set for a single function given a set of pre-tainted params. */
function localFlow(fn: FunctionUnit, preTainted: Set<string>): LocalFlow {
  const tainted = new Set<string>(preTainted);
  const killed = new Set<string>();
  const sourceLines: number[] = [];

  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    const raw = fn.bodyLines[idx];
    if (isComment(raw, fn)) continue;
    const line = stripStrings(raw);
    const targets = assignmentTargets(line);
    if (targets.length === 0) continue;

    const src = hasSource(raw, fn);
    const usesTaint = [...tainted].some((v) => refsVar(line, v));
    const sanit = sanitized(raw, fn);

    if (src && !sanit) {
      for (const t of targets) {
        tainted.add(t);
        killed.delete(t);
      }
      sourceLines.push(fn.startLine + idx);
      continue;
    }
    if (sanit) {
      // Any assignment through a sanitizer is clean.
      for (const t of targets) {
        killed.add(t);
        tainted.delete(t);
      }
      continue;
    }
    if (usesTaint) {
      for (const t of targets) {
        if (!killed.has(t)) {
          tainted.add(t);
          sourceLines.push(fn.startLine + idx);
        }
      }
    }
  }
  return { tainted, killed, sourceLine: sourceLines[0] ?? 0, sourceLines };
}

function looksPrepared(line: string): boolean {
  // A query call whose arguments contain a placeholder is parameterised.
  // Only the argument region after the call's opening paren is examined, and
  // named placeholders must sit inside a quoted SQL string — so concatenation
  // like "SELECT " + w (containing ": ") is never mistaken for a binding.
  const callMatch = /\.(?:query|execute|executeQuery|executeUpdate|prepareStatement|raw|all|run|get|prepare)\s*\(([\s\S]*)$/i.exec(line);
  const args = callMatch ? callMatch[1] : line;
  if (/\?\s*["'`]?\s*[,)]/.test(args)) return true;
  if (/\?\s*["'`]?\s*$/.test(args)) return true;
  if (/\$\d+/.test(args)) return true;
  if (/["'`][^"'`]*:[A-Za-z_]\w*[^"'`]*["'`]/.test(args)) return true;
  if (/\b(?:setString|setInt|setParameter|setObject)\s*\(/.test(args)) return true;
  if (/\bparams\s*:/.test(args)) return true;
  return false;
}

interface SinkHit {
  rule: SinkRule;
  line: number;
  code: string;
  arg: string;
}

function sinkMatches(fn: FunctionUnit): SinkHit[] {
  const hits: SinkHit[] = [];
  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    const raw = fn.bodyLines[idx];
    const trimmed = raw.trim();
    if (isComment(raw, fn) || trimmed.length < 4) continue;
    if (sanitized(raw, fn)) continue;
    // Skip prepared/parameterised query continuations: bindings on the same or next line.
    const neighbourhood = `${raw}\n${fn.bodyLines[idx + 1] ?? ''}`;
    for (const rule of fn.language.sinks) {
      const m = rule.pattern.exec(raw);
      if (!m) continue;
      if (rule.kind === 'sqli' && looksPrepared(neighbourhood)) continue;
      const arg = rule.argGroup && m[rule.argGroup] !== undefined ? m[rule.argGroup] : m[0];
      hits.push({ rule, line: fn.startLine + idx, code: trimmed, arg });
      break;
    }
  }
  return hits;
}

export interface TaintOptions {
  maxDepth?: number;
}

export function analyzeTaint(project: IndexedProject, options: TaintOptions = {}): TaintFinding[] {
  const maxDepth = options.maxDepth ?? MAX_DEPTH;
  const findings: TaintFinding[] = [];
  const reported = new Set<string>();

  const idToFn = new Map<string, FunctionUnit>();
  const sinksById = new Map<string, SinkHit[]>();
  for (const fn of project.functions) {
    const id = functionId(fn);
    idToFn.set(id, fn);
    sinksById.set(id, sinkMatches(fn));
  }

  // ---- Seeding ----
  const worklist: WorkItem[] = [];
  const visited = new Map<string, number>(); // id -> best (lowest) depth at which it was expanded with params

  for (const fn of project.functions) {
    const flow = localFlow(fn, new Set());
    if (flow.tainted.size > 0) {
      worklist.push({
        fn,
        taintedParams: new Set(),
        depth: 0,
        path: [{ file: fn.relPath, line: flow.sourceLine || fn.startLine, symbol: fn.name, role: 'source' }],
        interprocedural: false,
      });
    }
  }

  // Entrypoints never called internally but shaped like request handlers: params are untrusted.
  // For Java/C#, public methods in a class are external entrypoints by convention.
  const handlerLike = /^(?:handle|route|get|post|put|delete|patch|main|index|run|serve|api|controller|endpoint|do_|on_|login|logout|register|upload|download|search|profile|admin|user|order|pay|checkout)/i;
  const bracedOop = new Set(['java', 'csharp']);
  for (const fn of project.functions) {
    if (worklist.some((w) => w.fn === fn)) continue;
    if (fn.params.length === 0) continue;
    const internals = project.callers.get(functionId(fn)) ?? new Set<string>();
    if (internals.size > 0) continue;
    const declLine = fn.language.extensions.length > 0 ? fn.bodyLines[0] ?? '' : '';
    const isPublicApi = bracedOop.has(fn.language.id) && /\bpublic\b/.test(declLine) && !/\bprivate\b/.test(declLine);
    const isHandler = handlerLike.test(fn.name) || /(?:Handler|Controller|Servlet|Endpoint|Service)$/.test(fn.name) || fn.name === 'main';
    if (!isPublicApi && !isHandler) continue;
    worklist.push({
      fn,
      taintedParams: new Set(fn.params),
      depth: 0,
      path: [{ file: fn.relPath, line: fn.startLine, symbol: `${fn.name}(${fn.params.join(', ')})`, role: 'source' }],
      interprocedural: false,
    });
  }

  // ---- Propagation + sink matching ----
  while (worklist.length > 0) {
    const item = worklist.shift()!;
    const fn = item.fn;
    const id = functionId(fn);
    const prevDepth = visited.get(id);
    if (prevDepth !== undefined && prevDepth <= item.depth) continue;
    visited.set(id, item.depth);

    const flow = localFlow(fn, new Set(item.taintedParams));
    const effTainted = new Set<string>([...flow.tainted, ...item.taintedParams]);
    for (const v of flow.killed) effTainted.delete(v);

    // ---- Sink matching for this function ----
    const hits = sinksById.get(id) ?? [];
    let emitted = 0;
    for (const hit of hits) {
      if (emitted >= MAX_FINDINGS_PER_FUNCTION) break;
      const argText = hit.arg;
      const guardText = `${hit.code}\n${fn.bodyLines[hit.line - fn.startLine + 1] ?? ''}`;
      const referenced = [...effTainted].filter((v) => refsVar(argText, v) || refsVar(hit.code, v));
      // Template injection / deserialization sinks fire on taint in the same statement.
      const expressionLess = hit.rule.kind === 'ssti' || hit.rule.kind === 'deserialization';
      const fired = referenced.length > 0 || (expressionLess && effTainted.size > 0);
      if (!fired) continue;
      // A sanitizer anywhere in the sink's own guard text kills the flow.
      if (/\bparseInt\b|\bNumber\s*\(|\bint\s*\(|\bhtmlspecialchars|escape|sanitize|encodeURIComponent|basename|realpath|prepared|setString|setInt\b/i.test(guardText)) continue;

      const key = `${fn.relPath}:${hit.line}:${hit.rule.kind}`;
      if (reported.has(key)) continue;
      reported.add(key);
      emitted += 1;

      const meta = SINK_TITLES[hit.rule.kind];
      const flowSteps: FlowStep[] = [...item.path];
      for (const p of item.taintedParams) {
        flowSteps.push({ file: fn.relPath, line: fn.startLine, symbol: `${p} (parameter)`, role: 'propagator' });
      }
      flowSteps.push({
        file: fn.relPath,
        line: hit.line,
        symbol: `${fn.name} → ${hit.rule.kind}`,
        role: 'sink',
        code: hit.code.slice(0, 240),
      });

      const interprocedural = flowSteps.length > 2 || (item.path[0]?.file !== fn.relPath);
      findings.push({
        kind: hit.rule.kind,
        severity: meta.severity,
        cvss: meta.cvss,
        title: `${meta.title} in ${fn.owner ? `${fn.owner}.` : ''}${fn.name}()`,
        cwe: meta.cwe,
        owasp: meta.owasp,
        remediation: meta.remediation,
        confidence: interprocedural ? 'firm' : 'tentative',
        file: fn.file,
        relPath: fn.relPath,
        line: hit.line,
        snippet: hit.code.slice(0, 300),
        sinkCode: argText.slice(0, 200),
        flow: dedupeFlow(flowSteps),
        taintedVars: [...effTainted].slice(0, 15),
        interprocedural,
      });
    }

    // ---- Forward propagation ----
    if (item.depth >= maxDepth) continue;
    for (const calleeId of project.callGraph.get(id) ?? []) {
      const callee = idToFn.get(calleeId);
      if (!callee) continue;
      const nextDepth = item.depth + 1;
      const known = visited.get(calleeId);
      if (known !== undefined && known <= nextDepth) continue;
      const path: FlowStep[] = [
        ...item.path,
        { file: fn.relPath, line: fn.startLine, symbol: `${fn.name} → ${callee.name}`, role: 'propagator' as const },
      ].slice(-10);
      worklist.push({
        fn: callee,
        taintedParams: new Set(callee.params),
        depth: nextDepth,
        path,
        interprocedural: true,
      });
    }
  }

  return findings.sort((a, b) => b.cvss - a.cvss);
}

function dedupeFlow(steps: FlowStep[]): FlowStep[] {
  const out: FlowStep[] = [];
  const seen = new Set<string>();
  for (const s of steps) {
    const key = `${s.file}:${s.line}:${s.role}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(s);
  }
  return out;
}

/** Heuristic secret detection, independent of taint flow. */
const SECRET_RULES: Array<{ name: string; re: RegExp; severity: Severity; cvss: number; cwe: string }> = [
  { name: 'AWS Access Key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, severity: 'critical', cvss: 9.4, cwe: 'CWE-798' },
  { name: 'AWS Secret Access Key', re: /aws(?:.{0,20})?(?:secret|private)[^A-Za-z0-9]{0,5}[A-Za-z0-9/+=]{40}/i, severity: 'critical', cvss: 9.4, cwe: 'CWE-798' },
  { name: 'GitHub Token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, severity: 'critical', cvss: 9.1, cwe: 'CWE-798' },
  { name: 'GitLab Token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/, severity: 'critical', cvss: 9.1, cwe: 'CWE-798' },
  { name: 'Slack Token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, severity: 'high', cvss: 8.1, cwe: 'CWE-798' },
  { name: 'Stripe Secret Key', re: /\bsk_live_[A-Za-z0-9]{20,}\b/, severity: 'critical', cvss: 9.1, cwe: 'CWE-798' },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/, severity: 'high', cvss: 7.5, cwe: 'CWE-798' },
  { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, severity: 'critical', cvss: 9.8, cwe: 'CWE-321' },
  { name: 'JWT (hardcoded)', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: 'medium', cvss: 5.9, cwe: 'CWE-798' },
  { name: 'Generic hardcoded password', re: /(?:password|passwd|pwd|secret|api[_-]?key|token)\s*(?::|=)\s*["'][^"'$#\s]{8,}["']/i, severity: 'high', cvss: 7.5, cwe: 'CWE-798' },
];

const PLACEHOLDER = /example|placeholder|your[_-]?(?:key|token|secret|password)|changeme|dummy|sample|fake|redacted|xxxx|\$\{|\$\(/i;

export interface SecretFinding {
  rule: string;
  severity: Severity;
  cvss: number;
  cwe: string;
  relPath: string;
  line: number;
  snippet: string;
}


/**
 * Reassemble a secret that was split across adjacent string literals with
 * `+` (JS/Java/C#) or `.` (PHP) concatenation. Returns the folded line when a
 * fold occurred, otherwise the original line.
 */
export function foldConcatLiterals(line: string): string {
  const joiner = /\s*(["'])((?:(?!\1)[^\\]|\\.)*)\1\s*[+.]\s*(["'])((?:(?!\3)[^\\]|\\.)*)\3\s*/g;
  let out = line;
  // Repeat so that three or more adjacent literals fold fully.
  for (let pass = 0; pass < 6; pass += 1) {
    const next = out.replace(joiner, (_m, q1: string, a: string, q2: string, b: string) => `${q1}${a}${b}${q2}`);
    if (next === out) break;
    out = next;
  }
  return out;
}

export function scanSecrets(project: IndexedProject): SecretFinding[] {
  const out: SecretFinding[] = [];
  const highEntropy = /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk_live_[A-Za-z0-9]{20,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|-----BEGIN /;
  for (const file of project.files) {
    for (let i = 0; i < file.lines.length; i += 1) {
      const line = file.lines[i];
      if (line.length > 500) continue;
      // Fold adjacent string literals joined with `+` or `.` so that a secret
      // deliberately split to evade scanners (`'sk_live_' . 'rest'`) is still
      // reassembled before matching. Only literal-to-literal joins are folded;
      // any variable or call keeps the expression opaque.
      const foldedLine = foldConcatLiterals(line);
      if (PLACEHOLDER.test(foldedLine) && !highEntropy.test(foldedLine)) continue;
      for (const rule of SECRET_RULES) {
        if (rule.re.test(foldedLine)) {
          out.push({
            rule: rule.name,
            severity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            relPath: file.relPath,
            line: i + 1,
            snippet: line.trim().slice(0, 300),
          });
          break;
        }
      }
    }
  }
  return out;
}

/** Weak-crypto and unsafe-configuration heuristics. */
export interface CryptoFinding {
  title: string;
  severity: Severity;
  cvss: number;
  cwe: string;
  relPath: string;
  line: number;
  snippet: string;
  remediation: string;
}

const CRYPTO_RULES: Array<{ title: string; re: RegExp; severity: Severity; cvss: number; cwe: string; remediation: string }> = [
  { title: 'Weak hash algorithm (MD5/SHA-1)', re: /\b(?:md5|sha1)\s*\(|\bcreateHash\(\s*["'](?:md5|sha1)["']|\bhashlib\.(?:md5|sha1)\s*\(/i, severity: 'medium', cvss: 5.3, cwe: 'CWE-328', remediation: 'Use SHA-256+ for integrity; bcrypt/scrypt/argon2 for passwords.' },
  { title: 'Insecure randomness for security value', re: /\bMath\.random\s*\(|\brandom\.random\s*\(|\brand\s*\(\s*\)/, severity: 'medium', cvss: 5.9, cwe: 'CWE-338', remediation: 'Use a CSPRNG: crypto.randomBytes/randomUUID (Node), secrets (Python), crypto/rand (Go), SecureRandom (Java/.NET).' },
  { title: 'TLS verification disabled', re: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true/, severity: 'high', cvss: 7.4, cwe: 'CWE-295', remediation: 'Never disable certificate validation in production paths.' },
  { title: 'Legacy cipher (DES/RC4/3DES)', re: /\b(?:DES|RC4|3DES)\b|\bDESede\b/, severity: 'high', cvss: 7.5, cwe: 'CWE-327', remediation: 'Use AES-GCM or ChaCha20-Poly1305 with proper key management.' },
  { title: 'ECB mode encryption', re: /\b(?:AES\/ECB|aes-?\d*-ecb)\b|\bCipher\.getInstance\(\s*["']AES["']\s*\)/i, severity: 'medium', cvss: 5.9, cwe: 'CWE-327', remediation: 'Use an authenticated mode (GCM) with a unique nonce per message.' },
];

export function scanCrypto(project: IndexedProject): CryptoFinding[] {
  const out: CryptoFinding[] = [];
  for (const file of project.files) {
    for (let i = 0; i < file.lines.length; i += 1) {
      const line = file.lines[i];
      if (line.trim().length < 5 || file.language.lineComment.test(line)) continue;
      for (const rule of CRYPTO_RULES) {
        if (rule.re.test(line)) {
          out.push({ title: rule.title, severity: rule.severity, cvss: rule.cvss, cwe: rule.cwe, relPath: file.relPath, line: i + 1, snippet: line.trim().slice(0, 300), remediation: rule.remediation });
          break;
        }
      }
    }
  }
  return out;
}
