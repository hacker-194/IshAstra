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

const site = (links, respond) => async (url, init) => {
  const u = new URL(url);
  return u.pathname === '/' ? html(links) : respond(u, init);
};
const isAttack = (value) => !/^ishastra[0-9a-f]{6}$/.test(value);

test('Active probe does not count a parameter as tested when its attacks got no answer', async () => {
  const slowDown = (isLimited) => site('<a href="/a?q=1">a</a><a href="/b?q=1">b</a>', (u) => (isAttack(u.searchParams.get('q')) && isLimited(u)
    ? new Response('slow down', { status: 429 })
    : text('fine')));
  const all = await runProbe(slowDown(() => true));
  assert.equal(all.runs['ishastra-active-probe'].state, 'unreachable');
  assert.match(all.runs['ishastra-active-probe'].detail, /HTTP 429/);
  const one = await runProbe(slowDown((u) => u.pathname === '/a' && u.searchParams.get('q').includes('cn=')));
  assert.equal(one.runs['ishastra-active-probe'].state, 'incomplete');
  assert.match(one.runs['ishastra-active-probe'].detail, /1 of 2/);
});

test('Active probe reads error pages that come with HTTP 500', async () => {
  const errors = { "'": 'You have an error in your SQL syntax', '(cn=': 'javax.naming.NamingException: bad filter', '<ishastra': null };
  const { runs, findings } = await runProbe(site('<a href="/s?q=1">s</a>', (u) => {
    const q = u.searchParams.get('q');
    const trigger = Object.keys(errors).find((part) => q.includes(part));
    return trigger ? new Response(errors[trigger] ?? `cannot show ${q}`, { status: 500, headers: { 'content-type': 'text/html' } }) : text('fine');
  }));
  assert.deepEqual(findings.map((f) => f.cwe).sort(), ['CWE-79', 'CWE-89', 'CWE-90']);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', 'an error page is an answer to an attack');
});

test('Active probe recognises the SQLite error of a Node.js application', async () => {
  // The error page of OWASP Juice Shop 17.1.1 for /rest/products/search?q=test'"
  const page = '<title>Error: SQLITE_ERROR: near &quot;&quot;%&#39; OR description LIKE &#39;%test&#39;&quot;&quot;: syntax error</title>';
  const { findings } = await runProbe(site('<a href="/search?q=1">s</a>', (u) => (u.searchParams.get('q').includes("'")
    ? new Response(page, { status: 500, headers: { 'content-type': 'text/html' } })
    : text('{"status":"success"}'))));
  assert.deepEqual(findings.map((f) => f.cwe), ['CWE-89']);
});

test('Active probe tests a few parameters at the same time', async () => {
  let open = 0;
  let most = 0;
  const links = Array.from({ length: 9 }, (_, i) => `<a href="/p${i}?a=1">x</a>`).join('');
  const { runs } = await runProbe(site(links, async () => {
    open += 1;
    most = Math.max(most, open);
    await new Promise((resolve) => setTimeout(resolve, 2));
    open -= 1;
    return text('fine');
  }));
  assert.equal(most, 3);
  assert.match(runs['ishastra-active-probe'].detail, /^Probed 9 parameter/);
});

test('Active probe says when a page has more parameters than it tests', async () => {
  const page = (count) => site(Array.from({ length: count }, (_, i) => `<a href="/p${i}?a=1">x</a>`).join(''), () => text('fine'));
  const run = async (count) => (await runProbe(page(count))).runs['ishastra-active-probe'];
  assert.equal((await run(15)).state, 'ok');
  const more = await run(17);
  assert.equal(more.state, 'incomplete');
  assert.match(more.detail, /Only 15 of 17 parameters were tested/);
});

test('Active probe does not take text that is always on the page for a leaked system file', async () => {
  const { findings } = await runProbe(site('<a href="/help?topic=1">help</a>', () => html('<h1>Settings</h1> [fonts] and [extensions]')));
  assert.deepEqual(findings, []);
});

test('A scan with a sign-in opens links that sign out or change data without it', async () => {
  const links = ['/logout', '/sign-out?next=a', '/index.php?action=logoff', '/item/delete?id=5', '/account', '/item/view?id=5'];
  const signedIn = new Set();
  const fetchFn = site(links.map((link) => `<a href="${link}">x</a>`).join(''), (u, init) => {
    if (new Headers(init.headers).has('cookie')) signedIn.add(u.pathname);
    return html('page');
  });
  for (const id of ['ishastra-crawl', 'ishastra-active-probe']) {
    signedIn.clear();
    await runAdapterScan('web-full', 'https://example.com/', [id], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn, headers: { Cookie: 'sid=1' } });
    // The probe replaces the value "logoff" itself, so that address no longer signs out.
    assert.deepEqual([...signedIn].sort(), id === 'ishastra-crawl' ? ['/account', '/item/view'] : ['/index.php', '/item/view'], id);
  }
});

test('Active probe tests every place of an earlier finding, also more than its limit', async () => {
  const revisit = Array.from({ length: 17 }, (_, i) => ({ check: 'ishastra-active-probe', title: 'Reflected Cross-Site Scripting (q)', url: `https://example.com/old${i}`, param: 'q', status: 200 }));
  const tested = new Set();
  const { runs } = await runAdapterScan('web-full', 'https://example.com/', ['ishastra-active-probe'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, revisit, fetch: site('<a href="/new?q=1">new</a>', (u) => { tested.add(u.pathname); return text('fine'); }),
  });
  assert.equal(tested.size, 17);
  assert.deepEqual([runs['ishastra-active-probe'].state, runs['ishastra-active-probe'].capped], ['incomplete', true]);
});

test('Active probe tests the page even when the place of an earlier finding has left the scope', async () => {
  const tested = new Set();
  const { runs } = await runAdapterScan('web-full', 'https://example.com/', ['ishastra-active-probe'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    scopeDoc: { include: ['example.com'] },
    revisit: [{ check: 'ishastra-active-probe', title: 'Reflected Cross-Site Scripting (q)', url: 'https://old.example.org/a', param: 'q', status: 200 }],
    fetch: site('<a href="/new?q=1">new</a>', (u) => { tested.add(u.href.split('?')[0]); return text('fine'); }),
  });
  assert.deepEqual([...tested], ['https://example.com/new']);
  assert.equal(runs['ishastra-active-probe'].state, 'incomplete');
});

test('Active probe reads "&amp;" in a link as "&"', async () => {
  const names = new Set();
  await runProbe(site('<a href="/item?id=7&amp;tab=a">x</a>', (u) => { for (const name of u.searchParams.keys()) names.add(name); return text('fine'); }));
  assert.deepEqual([...names].sort(), ['id', 'tab']);
});

test('Active probe stores no value of a link that could be a password, and no fragment', async () => {
  const page = '<a href="/item?q=1&tab=a&pw=hunter2222">x</a><script>go("/doc?q=1#access=k9")</script>';
  const { findings } = await runProbe(site(page, (u) => html(u.searchParams.get('q'))));
  assert.equal(findings.length, 2);
  assert.doesNotMatch(JSON.stringify(findings), /hunter2222|access=k9/);
  assert.match(findings[0].evidence, /item\?q=1&tab=a&pw=value-not-stored /);
});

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
      const v = u.searchParams.get('name') ?? '';
      const out = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, x, y) => String(Number(x) * Number(y)));
      return new Response(`<p>Welcome ${out}</p>`, { status: 200, headers: { 'content-type': 'text/html' } });
    }
    if (u.pathname === '/net') {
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

test('Active probe submits a GET form with its other fields and button, so a single-field injection runs', async () => {
  // DVWA-style: the handler runs only when the submit button is sent, and only the "id" field is injectable.
  const fetchFn = site('<form action="/find" method="get"><input name="id"><input type="submit" name="go" value="go"></form>', (u) => {
    if (!u.searchParams.has('go')) return text('fill the form');
    return (u.searchParams.get('id') ?? '').includes("'")
      ? new Response('You have an error in your SQL syntax', { status: 500, headers: { 'content-type': 'text/html' } })
      : text('ok');
  });
  const { runs, findings } = await runProbe(fetchFn);
  assert.equal(runs['ishastra-active-probe'].state, 'ok', runs['ishastra-active-probe'].detail);
  assert.deepEqual(findings.map((f) => f.cwe), ['CWE-89']);
  assert.match(runs['ishastra-active-probe'].detail, /^Probed 1 parameter/, 'the submit button is not probed as a field');
});

test('Active probe never submits a GET form that could change data', async () => {
  const sent = [];
  const form = '<form action="/account" method="get"><input type="password" name="pw"><input type="submit" name="Change" value="Change"></form>';
  const { runs } = await runProbe(site(form, (u) => { sent.push(u.pathname); return text('ok'); }));
  assert.equal(runs['ishastra-active-probe'].state, 'ok');
  assert.match(runs['ishastra-active-probe'].detail, /No injectable query parameters/);
  assert.ok(!sent.includes('/account'), 'the password-change form was never sent');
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
      if (m) headers['x-ishastra-probe'] = m[1];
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
