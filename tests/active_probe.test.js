import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];
const html = (body) => new Response(body, { status: 200, headers: { 'content-type': 'text/html' } });
const text = (body) => new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } });

function runProbe(fetchFn, target = 'https://example.com/') {
  return runAdapterScan('web-full', target, ['ishastra-active-probe'], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn });
}

test('Active probe finds reflected XSS, error-based SQLi and path traversal in discovered parameters', async () => {
  const seen = [];
  const fetchFn = async (url) => {
    const u = new URL(url);
    seen.push(`${u.pathname}?${u.search}`);
    if (u.pathname === '/') {
      return html('<html><body><a href="/search?q=hello">search</a>'
        + '<form action="/file" method="get"><input name="name"></form></body></html>');
    }
    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') ?? '';
      if (q.includes("'")) return html(`<html>Database error: You have an error in your SQL syntax near '${q}'</html>`);
      return html(`<html><body>Results for ${q}</body></html>`);
    }
    if (u.pathname === '/file') {
      const name = u.searchParams.get('name') ?? '';
      if (name.includes('etc/passwd')) return text('root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n');
      return text('no such file');
    }
    return new Response('not found', { status: 404 });
  };

  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', runs['ishastra-active-probe'].detail);

  const byCwe = (cwe) => findings.find((f) => f.cwe === cwe);
  assert.ok(byCwe('CWE-89'), 'error-based SQL injection on q');
  assert.ok(byCwe('CWE-79'), 'reflected XSS on q');
  assert.ok(byCwe('CWE-22'), 'path traversal on name');
  assert.equal(byCwe('CWE-89').severity, 'high');
  assert.equal(byCwe('CWE-89').category, 'injection');
  assert.equal(byCwe('CWE-22').confidence, 'high');

  // Non-destructive: only GET, only benign markers / a single read of a well-known file.
  assert.ok(seen.every((s) => !/DROP|DELETE|UPDATE|INSERT|SLEEP|WAITFOR/i.test(s)), 'no destructive or time-based payloads');
});

test('Active probe reports nothing on a parameter that escapes output and has no vulnerability', async () => {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fetchFn = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/') return html('<html><a href="/go?q=1">go</a></html>');
    if (u.pathname === '/go') return html(`<html><body>You searched: ${esc(u.searchParams.get('q') ?? '')}</body></html>`);
    return new Response('not found', { status: 404 });
  };
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok');
  assert.deepEqual(findings, [], 'no false positives when output is encoded and no errors leak');
});

test('Active probe reports ok with no findings when the page exposes no parameters', async () => {
  const fetchFn = async (url) => (new URL(url).pathname === '/'
    ? html('<html><body><p>Static site, nothing to probe.</p></body></html>')
    : new Response('not found', { status: 404 }));
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok');
  assert.match(runs['ishastra-active-probe'].detail, /No injectable query parameters/);
  assert.deepEqual(findings, []);
});

test('Active probe detects server-side template injection and OS command injection via computed markers', async () => {
  const fetchFn = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/') {
      return html('<html><body>'
        + '<a href="/render?name=guest">render</a>'
        + '<a href="/net?host=localhost">net</a>'
        + '</body></html>');
    }
    if (u.pathname === '/render') {
      // Simulated template engine: evaluates {{n*n}} only.
      const v = u.searchParams.get('name') ?? '';
      const out = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, x, y) => String(Number(x) * Number(y)));
      return new Response(`<p>Welcome ${out}</p>`, { status: 200, headers: { 'content-type': 'text/html' } });
    }
    if (u.pathname === '/net') {
      // Simulated shell: runs an injected `echo ISHA$((n*n))X`.
      const host = u.searchParams.get('host') ?? '';
      const m = /echo\s+ISHA\$\(\((\d+)\*(\d+)\)\)X/.exec(host);
      const body = m ? `ISHA${Number(m[1]) * Number(m[2])}X\n` : `pinging ${host}`;
      return new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } });
    }
    return new Response('not found', { status: 404 });
  };
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', runs['ishastra-active-probe'].detail);
  const ssti = findings.find((f) => f.cwe === 'CWE-1336');
  const cmd = findings.find((f) => f.cwe === 'CWE-78');
  assert.ok(ssti, 'template injection on name');
  assert.ok(cmd, 'command injection on host');
  assert.equal(cmd.severity, 'critical');
});

test('Active probe does not flag template or command injection when the value is only reflected literally', async () => {
  const fetchFn = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/') return html('<html><a href="/echo?q=1">echo</a></html>');
    // Reflects the raw value unchanged in plain text: braces and echo text come back literally.
    if (u.pathname === '/echo') return text(`you said: ${u.searchParams.get('q') ?? ''}`);
    return new Response('not found', { status: 404 });
  };
  const { findings } = await runProbe(fetchFn);
  assert.ok(!findings.some((f) => f.cwe === 'CWE-1336'), 'no SSTI false positive from literal reflection');
  assert.ok(!findings.some((f) => f.cwe === 'CWE-78'), 'no command-injection false positive from literal reflection');
});

test('Active probe discovers parameters referenced only in inline scripts / endpoint URLs', async () => {
  const fetchFn = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/') {
      return html('<html><head><script>'
        + 'const base = "/api/items?category=books";'
        + 'fetch("/api/items?category=books").then(r=>r.json());'
        + '</script></head><body>SPA</body></html>');
    }
    if (u.pathname === '/api/items') {
      const c = u.searchParams.get('category') ?? '';
      if (c.includes("'")) return html(`<html>You have an error in your SQL syntax near '${c}'</html>`);
      return new Response(JSON.stringify({ category: c, items: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('not found', { status: 404 });
  };
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', runs['ishastra-active-probe'].detail);
  assert.ok(findings.some((f) => f.cwe === 'CWE-89' && f.title.includes('category')), 'SQLi found on a param only present in inline script');
});

test('Active probe detects LDAP injection and CRLF response-header injection', async () => {
  const fetchFn = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/') {
      return html('<html><body>'
        + '<a href="/dir?user=admin">dir</a>'
        + '<a href="/goto?to=home">goto</a>'
        + '</body></html>');
    }
    if (u.pathname === '/dir') {
      const v = u.searchParams.get('user') ?? '';
      const body = v.includes(')(')
        ? 'javax.naming.directory.InvalidSearchFilterException: invalid filter'
        : 'directory search ok';
      return new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } });
    }
    if (u.pathname === '/goto') {
      const v = u.searchParams.get('to') ?? '';
      const headers = { 'content-type': 'text/plain' };
      const m = /[\r\n]+X-IshAstra-Probe:\s*(\d+)/i.exec(v);
      if (m) headers['x-ishastra-probe'] = m[1]; // simulated response-splitting
      return new Response('ok', { status: 200, headers });
    }
    return new Response('not found', { status: 404 });
  };
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', runs['ishastra-active-probe'].detail);
  assert.ok(findings.some((f) => f.cwe === 'CWE-90' && f.title.includes('user')), 'LDAP injection on user');
  const crlf = findings.find((f) => f.cwe === 'CWE-113');
  assert.ok(crlf, 'CRLF header injection on to');
  assert.equal(crlf.confidence, 'high');
});
