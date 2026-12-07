import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { loadFile, parseFunctions, indexProject, collectFiles } from '../src/sast/parse.js';
import { analyzeTaint, scanSecrets, scanCrypto, foldConcatLiterals } from '../src/sast/taint.js';
import { runCodeScan, createCodeScan } from '../src/sast/engine.js';

function fixture(files: Record<string, string>): string {
  const dir = join(tmpdir(), `evf-test-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  for (const [name, content] of Object.entries(files)) {
    const full = join(dir, name);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}

function projectOf(files: Record<string, string>) {
  const dir = fixture(files);
  const loaded = Object.keys(files)
    .map((n) => loadFile(join(dir, n)))
    .filter((f): f is NonNullable<typeof f> => Boolean(f));
  loaded.forEach((f) => { f.relPath = f.path.split('/').pop()!; });
  const proj = indexProject(loaded);
  rmSync(dir, { recursive: true, force: true });
  return proj;
}

test('parses functions and preserves parameter names', () => {
  const proj = projectOf({
    'a.js': `
      function alpha(req, res) { const x = req.query.id; return x; }
      const beta = (inputValue) => inputValue;
    `,
  });
  const names = proj.functions.map((f) => f.name).sort();
  assert.deepEqual(names, ['alpha', 'beta']);
  const alpha = proj.functions.find((f) => f.name === 'alpha')!;
  assert.deepEqual(alpha.params, ['req', 'res']);
});

test('call graph resolves intra-project edges', () => {
  const proj = projectOf({
    'b.js': `
      function outer(req) { return middle(req.query.a); }
      function middle(v) { return inner(v); }
      function inner(v) { console.log(v); }
    `,
  });
  const outer = proj.functions.find((f) => f.name === 'outer')!;
  const key = `${outer.relPath}:${outer.name}:${outer.startLine}`;
  const edges = proj.callGraph.get(key)!;
  assert.ok([...edges].some((e) => e.includes('middle')));
});

test('detects 3-hop SQL injection in JavaScript', () => {
  const proj = projectOf({
    'sqli.js': `
      export function handleSearch(req, res) {
        const term = req.query.q;
        return runSearch(term);
      }
      function runSearch(t) {
        return executeQuery(t);
      }
      function executeQuery(q) {
        return db.query(\`SELECT * FROM t WHERE c = \${q}\`);
      }
    `,
  });
  const findings = analyzeTaint(proj);
  const sqli = findings.filter((f) => f.kind === 'sqli');
  assert.ok(sqli.length >= 1, `expected SQLi, got ${findings.map((f) => f.kind).join(',')}`);
  const withFlow = sqli.find((f) => f.flow.length >= 3);
  assert.ok(withFlow, 'expected an interprocedural flow of 3+ steps');
  assert.ok(withFlow!.interprocedural);
});

test('sanitizer breaks the taint flow', () => {
  const proj = projectOf({
    'safe.js': `
      export function handle(req, res) {
        const raw = req.query.id;
        const id = parseInt(raw, 10);
        return db.query("SELECT * FROM t WHERE id = " + id);
      }
    `,
  });
  const findings = analyzeTaint(proj).filter((f) => f.kind === 'sqli');
  assert.equal(findings.length, 0, 'parseInt must neutralise taint');
});

test('parameterised query is not reported', () => {
  const proj = projectOf({
    'param.js': `
      export function handle(req) {
        const id = req.query.id;
        return db.query("SELECT * FROM t WHERE id = ?", [id]);
      }
    `,
  });
  assert.equal(analyzeTaint(proj).filter((f) => f.kind === 'sqli').length, 0);
});

test('detects Python command injection across helpers', () => {
  const proj = projectOf({
    'rce.py': `
import os
def handle(request):
    name = request.args.get("n")
    run(name)

def run(value):
    os.system("ls " + value)
`,
  });
  const findings = analyzeTaint(proj);
  assert.ok(findings.some((f) => f.kind === 'rce'));
});

test('detects Java SQL injection from a public entrypoint', () => {
  const proj = projectOf({
    'Svc.java': `
public class Svc {
  public void handleLookup(String id) throws Exception {
    run(id);
  }
  private void run(String v) throws Exception {
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + v);
  }
}
`,
  });
  const findings = analyzeTaint(proj);
  assert.ok(findings.some((f) => f.kind === 'sqli' && f.relPath === 'Svc.java'));
});

test('secret scanner finds high-entropy tokens, ignores placeholders', () => {
  const proj = projectOf({
    'cfg.js': `
      const key = "AKIAIOSFODNN7EXAMPLE";
      const stripe = "${['sk', 'live', '51H8xYzExampleKey000000000'].join('_')}";
      const fake = "password: 'your-password-here'";
    `,
  });
  const secrets = scanSecrets(proj);
  assert.ok(secrets.some((s) => s.rule === 'AWS Access Key ID'));
  assert.ok(secrets.some((s) => s.rule === 'Stripe Secret Key'));
  assert.ok(!secrets.some((s) => s.snippet.includes('your-password-here')), 'placeholder must be ignored');
});

test('crypto scanner flags MD5 and Math.random', () => {
  const proj = projectOf({
    'crypto.js': `
      const h = crypto.createHash('md5');
      const id = Math.random().toString(36);
    `,
  });
  const crypto = scanCrypto(proj);
  assert.ok(crypto.some((c) => /Weak hash/.test(c.title)));
  assert.ok(crypto.some((c) => /randomness/.test(c.title)));
});

test('full code scan produces a well-formed record', async () => {
  const dir = fixture({
    'vuln.js': `
      export function h(req) {
        const x = req.query.a;
        exec("ping " + x);
      }
    `,
  });
  const rec = createCodeScan({ target: dir });
  const done = await runCodeScan(rec, { emit: () => {} }, () => false);
  assert.equal(done.status, 'done');
  assert.ok(done.progress.stats.filesScanned! >= 1);
  assert.ok(done.progress.stats.functionsIndexed! >= 1);
  assert.ok(done.findings.length >= 1);
  for (const f of done.findings) {
    assert.ok(f.id && f.dedupeKey && f.title && f.remediation);
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(f.severity));
  }
  assert.ok(done.files && done.files.length >= 1);
  rmSync(dir, { recursive: true, force: true });
});

test('collectFiles skips excluded and binary directories', async () => {
  const dir = fixture({
    'src/app.js': 'const a = 1;',
    'node_modules/pkg/index.js': 'const b = 2;',
  });
  const files = await collectFiles(dir, []);
  assert.ok(files.some((f) => f.endsWith('app.js')));
  assert.ok(!files.some((f) => f.includes('node_modules')));
  rmSync(dir, { recursive: true, force: true });
});

test('call resolution never crosses language boundaries', () => {
  const proj = projectOf({
    'a.js': `
      export function buildQuery(req) {
        const id = req.query.id;
        return run(id);
      }
      function run(v) { return db.query("SELECT " + v); }
    `,
    'B.java': `
      public class B {
        public void buildQuery(String req) throws Exception {
          go(req);
        }
        private void go(String v) throws Exception {
          st.executeQuery("SELECT " + v);
        }
      }
    `,
  });
  const findings = analyzeTaint(proj);
  for (const f of findings) {
    const langs = new Set(f.flow.map((s) => (s.file.endsWith('.java') ? 'java' : 'js')));
    assert.equal(langs.size, 1, `mixed-language flow: ${f.flow.map((s) => s.file).join(' -> ')}`);
  }
});

test('typed parameter lists yield the identifier, not the type', () => {
  const proj = projectOf({
    'T.java': `
      public class T {
        public void handle(String id, final java.util.List<Map<String,Integer>> rows) { }
      }
    `,
  });
  const h = proj.functions.find((f) => f.name === 'handle')!;
  assert.deepEqual(h.params, ['id', 'rows']);
});

test('C pointer parameters are named correctly', () => {
  const proj = projectOf({
    'c.c': `
      void copy_user(char *buffer, const char *src, int len) {
        strcpy(buffer, src);
      }
    `,
  });
  const f = proj.functions.find((x) => x.name === 'copy_user')!;
  assert.deepEqual(f.params, ['buffer', 'src', 'len']);
});

test('secrets split across concatenated literals are reassembled', () => {
  // Common evasion: split a key over literals so naive scanners miss it.
  // The fake key is assembled at runtime so this repo never stores it whole.
  const KEY = ['sk', 'live', '51H8xYzExampleKey000000000'].join('_');
  const phpStyle = "'sk_live_' . " + "'51H8xYzExampleKey000000000'";
  assert.ok(foldConcatLiterals(phpStyle).includes(KEY));
  assert.match(foldConcatLiterals('"abc" + "def"'), /abcdef/);

  const proj = projectOf({
    'split.js': `const k = "sk_live_" + "51H8xYzExampleKey000000000";`,
  });
  const secrets = scanSecrets(proj);
  assert.ok(secrets.some((s) => s.rule === 'Stripe Secret Key'), 'split literal must be detected');
});

test('concatenation with a variable is not folded', () => {
  const line = '"sk_live_" + someVariable';
  assert.equal(foldConcatLiterals(line), line, 'variable joins must stay opaque');
});
