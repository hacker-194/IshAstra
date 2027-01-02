import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, startTarget } from './helpers/server.js';

const SESSION = { Cookie: 'sid=abc' };
const isSignedIn = (req) => req.headers.cookie === SESSION.Cookie;
const LINK = '<a href="/search?q=a">search</a>';
const answer = (q, safe) => [200, `<p>Results for ${safe ? q.replaceAll('<', '&lt;') : q}</p>`];

async function setUp(t, handler, profile = 'web-deep') {
  const target = await startTarget(t, (req, res) => {
    const [status, body, headers] = handler(new URL(req.url, 'http://x'), req) ?? [404, 'not found'];
    res.writeHead(status, { 'content-type': 'text/html', ...headers }).end(body);
  });
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  return {
    async scan(headers) {
      const { status, json } = await api('POST', '/api/assess', { target: target.url, profile, auth_headers: headers });
      assert.equal(status, 201, JSON.stringify(json));
      return json;
    },
    async retest(fingerprint) {
      const started = await api('POST', `/api/findings/${fingerprint}/retest`);
      assert.equal(started.status, 202);
      for (;;) {
        const { json: job } = await api('GET', `/api/assess/${started.json.id}`);
        if (!['queued', 'running'].includes(job.state)) return job;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    },
    async state(fingerprint) {
      const { json: finding } = await api('GET', `/api/findings/${fingerprint}`);
      return [finding.status, (await api('GET', `/api/findings/${fingerprint}/proof`)).status];
    },
  };
}

const OPEN = ['open', 409];
const PROVEN = ['resolved', 200];
const xssOf = (job) => job.findings.find((f) => f.title.startsWith('Reflected Cross-Site'));

const loginPages = {
  'the site redirects to its login page': (path) => (path === '/login' ? [200, 'Please sign in'] : [302, '', { location: '/login' }]),
  'the login form has the same address': () => [200, '<form method="post"><input type="password" name="pw"></form>'],
  'only the page with the problem needs a login': (path) => (path === '/' ? [200, LINK] : [302, '', { location: '/login' }]),
};
for (const [name, loginPage] of Object.entries(loginPages)) {
  test(`an expired sign-in proves no fix: ${name}`, async (t) => {
    const site = { sessionAlive: true, safe: false };
    const { scan, retest, state } = await setUp(t, ({ pathname, searchParams }, req) => {
      if (!['/', '/search', '/login'].includes(pathname)) return null;
      if (!site.sessionAlive || !isSignedIn(req)) return loginPage(pathname);
      return pathname === '/' ? [200, LINK] : answer(searchParams.get('q') ?? '', site.safe);
    });
    const { fingerprint } = xssOf(await scan(SESSION));

    site.sessionAlive = false;
    assert.match((await retest(fingerprint)).verdict, /^Not decided/);
    assert.deepEqual(await state(fingerprint), OPEN);

    Object.assign(site, { sessionAlive: true, safe: true });
    assert.match((await retest(fingerprint)).verdict, /^Fixed/);
    assert.deepEqual(await state(fingerprint), PROVEN);
  });
}

test('an expired sign-in proves no fix: a file that only signed-in people can open', async (t) => {
  let sessionAlive = true;
  const { scan, retest, state } = await setUp(t, ({ pathname }, req) => {
    if (pathname === '/login') return [200, 'Please sign in'];
    if (!sessionAlive || !isSignedIn(req)) return pathname === '/' ? [302, '', { location: '/login' }] : null;
    return { '/': [200, 'welcome'], '/.git/HEAD': [200, 'ref: refs/heads/main', { 'content-type': 'text/plain' }] }[pathname];
  }, 'web');
  const { fingerprint } = (await scan(SESSION)).findings.find((f) => f.title.includes('/.git/HEAD'));
  sessionAlive = false;
  const { verdict } = await retest(fingerprint);
  assert.match(verdict, /^Not decided.*at http:\/\/127\.0\.0\.1:\d+\/login.*fresh sign-in headers/);
  assert.deepEqual(await state(fingerprint), OPEN);
});

test('an open finding from behind the login does not stop a scan without a sign-in from confirming its own fix', async (t) => {
  let safe = false;
  const { scan, state } = await setUp(t, ({ pathname, searchParams }, req) => {
    if (pathname === '/') return [200, isSignedIn(req) ? '<a href="/private?p=a">private</a>' : LINK];
    if (pathname === '/search') return answer(searchParams.get('q') ?? '', safe);
    if (pathname === '/private') return isSignedIn(req) ? answer(searchParams.get('p') ?? '', false) : [302, '', { location: '/' }];
    return null;
  });
  const [behindLogin, open] = [xssOf(await scan(SESSION)), xssOf(await scan())].map((f) => f.fingerprint);
  safe = true;
  await scan();
  assert.deepEqual(await state(open), PROVEN);
  assert.deepEqual(await state(behindLogin), OPEN);
});

test('a scan with a sign-in and one without confirm no fixes for each other', async (t) => {
  let isVulnerableFor;
  const { scan, state } = await setUp(t, ({ pathname, searchParams }, req) => {
    if (pathname === '/') return [200, LINK];
    return pathname === '/search' ? answer(searchParams.get('q') ?? '', !isVulnerableFor(req)) : null;
  });
  isVulnerableFor = isSignedIn;
  const { fingerprint } = xssOf(await scan(SESSION));
  await scan();
  assert.deepEqual(await state(fingerprint), OPEN, 'found with a sign-in, checked without one');

  isVulnerableFor = (req) => !isSignedIn(req);
  await scan();
  await scan(SESSION);
  assert.deepEqual(await state(fingerprint), OPEN, 'found without a sign-in, checked with one');
  isVulnerableFor = () => false;
  await scan();
  assert.deepEqual(await state(fingerprint), PROVEN);
});

const others = Array.from({ length: 15 }, (_, i) => `<a href="/p${i}?a=1">x</a>`).join('');
const isKnown = (pathname) => /^\/p\d+$/.test(pathname);
const SPEC = JSON.stringify({ openapi: '3.0.0', components: { securitySchemes: { key: { type: 'http' } } }, paths: { '/users': { get: { security: [{ key: [] }] } } } });
const JSON_TYPE = { 'content-type': 'application/json' };
const movedPlaces = {
  'a parameter after 15 new ones': {
    find: xssOf,
    site: ({ pathname, searchParams }, { changed, safe }) => {
      if (pathname === '/search') return answer(searchParams.get('q') ?? '', safe);
      if (pathname === '/') return [200, (changed ? others : '') + LINK];
      return isKnown(pathname) ? [200, 'fine'] : null;
    },
  },
  'a parameter that nothing links to, until its page is deleted': {
    find: xssOf,
    site: ({ pathname, searchParams }, { changed, safe }) => {
      if (pathname === '/search') return safe ? null : answer(searchParams.get('q') ?? '', false);
      return pathname === '/' ? [200, changed ? 'no link' : LINK] : null;
    },
  },
  'a parameter of a page that needs another parameter': {
    find: xssOf,
    site: ({ pathname, searchParams }, { changed, safe }) => {
      if (pathname === '/item' && searchParams.get('id') === '7') return answer(searchParams.get('tab') ?? '', safe);
      return pathname === '/' ? [200, changed ? 'no link' : '<a href="/item?id=7&tab=a">x</a>'] : null;
    },
  },
  'a script that no page loads': {
    profile: 'web-crawl',
    find: (job) => job.findings.find((f) => f.title.includes('AWS access key')),
    site: ({ pathname }, { changed, safe }) => {
      if (pathname === '/old.js' && !safe) return [200, 'key="AKIAABCDEFGHIJKLMNOP"', { 'content-type': 'text/javascript' }];
      return pathname === '/' ? [200, changed ? 'no script' : '<script src="/old.js"></script>'] : null;
    },
  },
  'an API endpoint whose document was removed': {
    profile: 'api',
    find: (job) => job.findings.find((f) => f.title.includes('GET /users')),
    site: ({ pathname }, { changed, safe }) => {
      if (pathname === '/openapi.json' && !changed) return [200, SPEC, JSON_TYPE];
      if (pathname === '/users') return safe ? [401, ''] : [200, '{"users":[1]}', JSON_TYPE];
      return pathname === '/' ? [200, 'hello'] : null;
    },
  },
};
for (const [name, { find, site, profile }] of Object.entries(movedPlaces)) {
  test(`a problem is looked for again where it was: ${name}`, async (t) => {
    const now = { changed: false, safe: false };
    const { scan, state } = await setUp(t, (url) => site(url, now), profile);
    const { fingerprint } = find(await scan());

    now.changed = true;
    const again = find(await scan());
    assert.equal(again?.fingerprint, fingerprint, 'the problem is still there and is found again');
    assert.deepEqual(await state(fingerprint), OPEN);

    now.safe = true;
    await scan();
    assert.deepEqual(await state(fingerprint), PROVEN, 'a real fix is still confirmed');
  });
}

test('a firewall that hides one problem gives no proof for it, but another problem that is fixed gets its proof', async (t) => {
  const now = { firewall: false, safe: false };
  const { scan, retest, state } = await setUp(t, ({ pathname, search, searchParams }) => {
    if (now.firewall && search.includes('%3C')) return [403, 'Request rejected'];
    if (pathname === '/') return [200, `${LINK}<a href="/file?name=a">file</a>`];
    if (pathname === '/search') return answer(searchParams.get('q') ?? '', false);
    const isLeaking = pathname === '/file' && !now.safe && searchParams.get('name')?.endsWith('../etc/passwd');
    return isLeaking ? [200, 'root:x:0:0:root:/root:/bin/sh'] : null;
  });
  const job = await scan();
  const hidden = xssOf(job).fingerprint;
  const { fingerprint: fixed } = job.findings.find((f) => f.title.startsWith('Path Traversal'));

  Object.assign(now, { firewall: true, safe: true });
  assert.match((await retest(fixed)).verdict, /^Fixed/);
  assert.deepEqual(await state(fixed), PROVEN);
  assert.match((await retest(hidden)).verdict, /^Not decided: .* a firewall or filter refuses the test value \(HTTP 403\)\. Let IshAstra through it/);
  assert.deepEqual(await state(hidden), OPEN);
});

test('a redirect with a new random value each time is still the same page', async (t) => {
  let safe = false;
  const { scan, state } = await setUp(t, ({ pathname }) => {
    if (pathname === '/') return [302, '', { location: `/start;jsessionid=${Math.random()}?state=${Math.random()}` }];
    if (pathname.startsWith('/start')) return [200, 'welcome'];
    return pathname === '/.git/HEAD' && !safe ? [200, 'ref: refs/heads/main', { 'content-type': 'text/plain' }] : null;
  }, 'web');
  const { fingerprint } = (await scan()).findings.find((f) => f.title.includes('/.git/HEAD'));
  safe = true;
  await scan();
  assert.deepEqual(await state(fingerprint), PROVEN);
});

test('a long value of a link, which may be a secret, is not stored; without the link nothing is confirmed', async (t) => {
  const token = 'f3a9c1d27b6e4805aa51';
  let isLinked = true;
  const { scan, state } = await setUp(t, ({ pathname, searchParams }) => {
    if (pathname === '/') return [200, isLinked ? `<a href="/doc?token=${token}&name=a">doc</a>` : 'no link'];
    return pathname === '/doc' && searchParams.get('token') === token ? answer(searchParams.get('name') ?? '', false) : null;
  });
  const job = await scan();
  assert.equal(JSON.stringify(job).includes(token), false);
  assert.equal(xssOf(await scan())?.fingerprint, xssOf(job).fingerprint, 'the link of the page is used while it exists');
  isLinked = false;
  await scan();
  assert.deepEqual(await state(xssOf(job).fingerprint), OPEN);
});

test('a target that redirects to another host gets no sign-in there, and the assessment says so', async (t) => {
  const cookies = [];
  const other = await startTarget(t, (req, res) => {
    cookies.push(req.headers.cookie);
    res.writeHead(200, { 'content-type': 'text/html' }).end('<a href="/account">account</a>');
  });
  const target = await startTarget(t, (_req, res) => res.writeHead(302, { location: `http://localhost:${other.port}/` }).end());
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { include: ['127.0.0.1', 'localhost'], allowed_ports: [target.port, other.port] });
  const { json: job } = await api('POST', '/api/assess', { target: target.url, profile: 'web-deep', auth_headers: SESSION });
  assert.ok(cookies.length > 5, 'the other host was checked');
  assert.deepEqual(cookies.filter(Boolean), []);
  assert.equal(job.authenticated, false);
  assert.match(job.verdict, /sign-in headers were not sent to http:\/\/localhost:\d+/);
});
