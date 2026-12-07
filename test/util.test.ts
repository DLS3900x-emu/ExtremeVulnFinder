import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Scope, parseParams, withParam, extractLinks, extractFormActions } from '../src/util/url.js';
import { riskScore, countFinding, emptyStats, Semaphore, newId } from '../src/util/core.js';
import { decide } from '../src/util/authorization.js';

test('Scope keeps local targets in scope and rejects foreign hosts', () => {
  const scope = new Scope('http://127.0.0.1:4300');
  assert.equal(scope.inScope('http://127.0.0.1:4300/search?q=1'), true);
  assert.equal(scope.inScope('http://evil.example.com/'), false);
  assert.equal(scope.inScope('file:///etc/passwd'), false);
  assert.equal(scope.isLocal(), true);
  assert.equal(scope.baseUrl, 'http://127.0.0.1:4300');
});

test('Scope normalizes and strips fragments', () => {
  const scope = new Scope('https://app.company.com');
  assert.equal(scope.normalize('https://app.company.com/x#frag'), 'https://app.company.com/x');
  assert.equal(scope.normalize('https://other.company.com/'), null);
});

test('wildcard host patterns are honoured', () => {
  const scope = new Scope('https://api.company.com', ['*.company.com']);
  assert.equal(scope.inScope('https://dev.company.com/a'), true);
  assert.equal(scope.inScope('https://company.com.evil.io/a'), false);
});

test('parseParams and withParam round-trip', () => {
  assert.deepEqual(parseParams('http://h/p?a=1&b=2'), ['a', 'b']);
  assert.equal(withParam('http://h/p?a=1', 'a', 'x'), 'http://h/p?a=x');
});

test('extractLinks resolves relative URLs and ignores javascript:', () => {
  const links = extractLinks('<a href="/a">a</a><a href="javascript:void(0)">x</a><script src="/j.js"></script>', 'http://h/');
  assert.ok(links.includes('http://h/a'));
  assert.ok(links.includes('http://h/j.js'));
  assert.ok(!links.some((l) => l.startsWith('javascript:')));
});

test('extractFormActions finds method and named inputs', () => {
  const forms = extractFormActions('<form method="POST" action="/login"><input name="user"><input type="password" name="pass"></form>', 'http://h/');
  assert.equal(forms.length, 1);
  assert.equal(forms[0].method, 'POST');
  assert.deepEqual(forms[0].params, ['user', 'pass']);
});

test('riskScore weights severity correctly', () => {
  assert.equal(riskScore([]), 0);
  assert.ok(riskScore(['critical']) > riskScore(['high']));
  assert.ok(riskScore(['high', 'high']) >= riskScore(['high']));
  assert.equal(riskScore(['critical', 'critical', 'critical']), 100);
});

test('stats accumulator counts by severity', () => {
  const s = emptyStats();
  countFinding(s, 'critical');
  countFinding(s, 'low');
  assert.equal(s.findings, 2);
  assert.equal(s.bySeverity.critical, 1);
  assert.equal(s.bySeverity.low, 1);
});

test('Semaphore never exceeds its concurrency limit', async () => {
  const sem = new Semaphore(3);
  let active = 0;
  let peak = 0;
  await Promise.all(
    Array.from({ length: 20 }, () =>
      sem.run(async () => {
        active += 1;
        peak = Math.max(peak, active);
        await new Promise((r) => setTimeout(r, 5));
        active -= 1;
      }),
    ),
  );
  assert.ok(peak <= 3, `peak was ${peak}`);
  assert.equal(active, 0);
});

test('newId produces unique prefixed ids', () => {
  const ids = new Set(Array.from({ length: 200 }, () => newId('x')));
  assert.equal(ids.size, 200);
  assert.ok([...ids][0].startsWith('x_'));
});

test('authorization gate blocks external targets without consent', () => {
  const external = new URL('https://prod.customer.com');
  const denied = decide(external, false);
  assert.equal(denied.allowed, false);
  const allowed = decide(external, true, 'CISO');
  assert.equal(allowed.allowed, true);
  assert.match(allowed.auditLine, /CISO/);
  const local = decide(new URL('http://127.0.0.1:8080'), false);
  assert.equal(local.allowed, true);
});
