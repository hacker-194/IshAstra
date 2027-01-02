import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { boot, startTarget } from './helpers/server.js';

const ALICE = { Cookie: 'sid=alice' };
const BOB = { Cookie: 'sid=bob' };
const ORDERS = { 17: { owner: 'alice', text: 'Blue chair for Alice, Lalitpur' }, 18: { owner: 'bob', text: 'Red lamp for Bob, Pokhara' } };
let clock = 0;
const html = (user, body) => [200, `<html><nav><a href="/orders">Orders</a> Hello ${user}</nav><p>Served at ${clock += 1} ms, visit a${clock}f</p>${body}</html>`, 'text/html'];
const json = (data, status = 200) => [status, JSON.stringify(data), 'application/json'];
const LOGIN = [200, '<html><h1>Sign in</h1><form><input type="password"></form></html>', 'text/html'];

// A shop with pages and an API. Each case replaces a part of it.
function shop({ mayRead = () => true, denied = () => [403, 'Forbidden', 'text/plain'], order, listed = (user) => Object.keys(ORDERS).filter((id) => ORDERS[id].owner === user) } = {}) {
  return (pathname, cookie = '') => {
    const user = /sid=(alice|bob)\b/.exec(cookie)?.[1];
    const id = /^\/(?:api\/)?orders\/(\w+)$/.exec(pathname)?.[1];
    const isApi = pathname.startsWith('/api/');
    if (order && id) return order(id, user);
    if (!user) return isApi ? json({ error: 'login required' }, 401) : LOGIN;
    if (pathname === '/') return html(user, '<script>fetch("/api/orders")</script>');
    if (pathname === '/orders') return html(user, listed(user).map((n) => `<a href="/orders/${n}">${n}</a>`).join(''));
    if (pathname === '/api/orders') return json({ items: listed(user).map((n) => ({ id: Number(n) })) });
    if (!ORDERS[id]) return isApi ? json({ error: 'not found' }, 404) : html(user, '<h1>No such order</h1>');
    if (ORDERS[id].owner !== user && !mayRead(pathname)) return denied(user);
    return isApi ? json({ id: Number(id), text: ORDERS[id].text, seen: Date.now() }) : html(user, `<h1>Order ${id}</h1><p>${ORDERS[id].text}</p><p>Paid</p>`);
  };
}

async function compare(app, { headers = ALICE, secondHeaders = BOB, revisit = [], target = 'https://shop.example.com/' } = {}) {
  const asked = [];
  const { runs, findings } = await runAdapterScan('full', target, ['ishastra-account-access'], ADAPTER_LIST, {
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    headers,
    secondHeaders,
    revisit: revisit.map((url) => ({ check: 'ishastra-account-access', url })),
    fetch: async (url, init) => {
      const { pathname, search } = new URL(url);
      asked.push(`${init.method} ${pathname}${search}`);
      const [status, body, type] = app(pathname, new Headers(init.headers).get('cookie') ?? '');
      return new Response(body, { status, headers: { 'content-type': type } });
    },
  });
  return { run: runs['ishastra-account-access'], findings, titles: findings.map((f) => f.title).sort(), asked };
}

test('Records that one account can read from another are found in pages and in an API', async () => {
  const { run, findings, titles, asked } = await compare(shop());
  assert.equal(run.state, 'ok', run.detail);
  assert.deepEqual(titles, ["One Account Can Read Another Account's Data (/api/orders/{id})", "One Account Can Read Another Account's Data (/orders/{id})"]);
  assert.deepEqual([findings[0].severity, findings[0].cwe, findings[0].category], ['high', 'CWE-639', 'authz']);
  assert.doesNotMatch(JSON.stringify(findings), /chair|sid=/, 'neither the data nor a sign-in is stored');
  assert.ok(asked.every((line) => line.startsWith('GET ')), 'nothing is changed on the target');

  const onlyApi = await compare(shop({ mayRead: (pathname) => pathname.startsWith('/api/') }));
  assert.deepEqual(onlyApi.titles, ["One Account Can Read Another Account's Data (/api/orders/{id})"]);
});

test('Accounts that are kept apart, and data meant for both, give no alarm', async () => {
  const cases = {
    'a refusal': [shop({ mayRead: () => false }), 'ok'],
    'a refusal with HTTP 200': [shop({ mayRead: () => false, denied: (user) => html(user, '<h1>You may not see this order</h1>') }), 'ok'],
    'the start page instead of a refusal': [shop({ mayRead: () => false, denied: (user) => html(user, '') }), 'ok'],
    'a page that everybody can read': [shop({ order: (id) => (ORDERS[id] ? [200, `<h1>Chair ${id}</h1><p>In stock</p>`, 'text/html'] : [404, 'not found', 'text/plain']) }), 'ok'],
    'an empty page with the time': [shop({ order: (id, user) => (user ? [200, `<h1>No such order</h1><p>Updated at 12:0${id === '17' ? 1 : 2}</p>`, 'text/html'] : LOGIN) }), 'incomplete'],
    'a catalogue that both accounts see': [shop({ listed: () => ['17', '18'] }), 'incomplete'],
  };
  for (const [name, [app, state]] of Object.entries(cases)) {
    const { run, titles } = await compare(app);
    assert.deepEqual(titles, [], name);
    assert.equal(run.state, state, `${name}: ${run.detail}`);
  }
  assert.match((await compare(shop({ listed: () => ['17', '18'] }))).run.detail, /nothing to compare/);
});

test('A record that is a sibling of the list address (/orders/all then /orders/{id}) is compared', async () => {
  // crAPI-style: the list lives at /orders/all, each record at its sibling /orders/{id}, and the server forgets to check the owner.
  const OWNER = { 17: 'alice', 18: 'bob' };
  const app = (pathname, cookie) => {
    const user = /sid=(alice|bob)\b/.exec(cookie)?.[1];
    if (!user) return [401, '{"error":"login required"}', 'application/json'];
    if (pathname === '/') return [200, html(user, '<script>fetch("/orders/all")</script>')[1], 'text/html'];
    if (pathname === '/orders/all') return json({ orders: Object.keys(OWNER).filter((id) => OWNER[id] === user).map((id) => ({ id: Number(id) })) });
    const id = /^\/orders\/(\d+)$/.exec(pathname)?.[1];
    if (id && OWNER[id]) return json({ id: Number(id), note: `Chair for ${OWNER[id]}, Lalitpur`, seen: Date.now() });
    return [404, '{}', 'application/json'];
  };
  const { run, titles } = await compare(app);
  assert.equal(run.state, 'ok', run.detail);
  assert.deepEqual(titles, ["One Account Can Read Another Account's Data (/orders/{id})"]);
});

test('A leak is found when the target is a JSON list that already shows the full records', async () => {
  // crAPI-style: the assessment points straight at /orders/all, which returns full records; the record's own data must not count as boilerplate.
  const OWNER = { 17: 'alice', 18: 'bob' };
  const record = (id) => ({ id: Number(id), note: `Chair for ${OWNER[id]}, Lalitpur`, owner: OWNER[id], at: Date.now() });
  const app = (pathname, cookie) => {
    const user = /sid=(alice|bob)\b/.exec(cookie)?.[1];
    if (!user) return [401, '{"error":"login required"}', 'application/json'];
    if (pathname === '/orders/all') return json({ orders: Object.keys(OWNER).filter((id) => OWNER[id] === user).map((id) => record(id)) });
    const id = /^\/orders\/(\d+)$/.exec(pathname)?.[1];
    if (id && OWNER[id]) return json(record(id));                 // no owner check on the single record = the leak
    return [404, '{}', 'application/json'];
  };
  const { run, titles } = await compare(app, { target: 'https://shop.example.com/orders/all' });
  assert.equal(run.state, 'ok', run.detail);
  assert.deepEqual(titles, ["One Account Can Read Another Account's Data (/orders/{id})"]);
});

test('Without two working sign-ins the check does not count as done', async () => {
  const expired = { Cookie: 'sid=expired' };
  const second = await compare(shop({ mayRead: () => false }), { secondHeaders: expired });
  assert.deepEqual([second.run.state, second.titles], ['incomplete', []]);
  assert.match(second.run.detail, /second sign-in .*expired/);
  assert.match((await compare(shop(), { headers: expired })).run.detail, /first sign-in .*expired/);

  const again = await compare(shop({ mayRead: () => false }), { revisit: ['https://shop.example.com/orders/99'] });
  assert.equal(again.run.state, 'incomplete', 'the earlier record is gone, so nothing shows that it is protected now');
});

test('Links that could change something or carry a secret are not opened', async () => {
  const links = ['/orders/17/delete', '/orders/17?token=8f4b2c9d7e6a5f4b3c2d1e0f', '/orders/17;jsessionid=A1B2C3', '/reset/8f4b2c9d7e6a5f4b3c2d1e0f9a8b'];
  const app = shop();
  const { asked } = await compare((pathname, cookie) => (pathname === '/' && cookie === ALICE.Cookie
    ? html('alice', links.map((link) => `<a href="${link}">x</a>`).join('')) : app(pathname, cookie)));
  for (const link of links) assert.ok(!asked.includes(`GET ${link}`), link);
});

test('A scan with two sign-ins finds the leak, keeps both secret, and proves the fix only with both', async (t) => {
  const site = { open: true, bob: true };
  const target = await startTarget(t, (req, res) => {
    const cookie = req.headers.cookie ?? '';
    const [status, body, type] = shop({ mayRead: () => site.open })(req.url.split('?')[0], cookie.includes('bob') && !site.bob ? '' : cookie);
    res.writeHead(status, { 'content-type': type });
    res.end(body);
  });
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { program: 'Two accounts', include: ['127.0.0.1'], allowed_ports: [target.port] });
  const assess = (body) => api('POST', '/api/assess', { target: target.url, profile: 'quick-evidence', ...body });

  const { json: job } = await assess({ auth_headers: ALICE, second_auth_headers: BOB });
  const leak = job.findings.find((f) => f.title.includes('(/orders/{id})'));
  assert.ok(leak, JSON.stringify(job.coverage));
  assert.equal(job.coverage.total, 3, 'the check is added to the two checks of the profile');
  const everything = JSON.stringify([job, (await api('GET', `/api/assess/${job.id}`)).json, (await api('GET', '/api/assess')).json]);
  assert.doesNotMatch(everything, /auth_sealed|sid=/);

  const retest = async () => {
    const { json: started } = await api('POST', `/api/findings/${leak.fingerprint}/retest`);
    for (;;) {
      const { json } = await api('GET', `/api/assess/${started.id}`);
      if (!['queued', 'running'].includes(json.state)) return json.verdict;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  };
  assert.match(await retest(), /^Still there/);
  site.bob = false;
  assert.match(await retest(), /^Not decided/, 'an expired second sign-in proves nothing');
  Object.assign(site, { open: false, bob: true });
  assert.match(await retest(), /^Fixed/);

  for (const bad of [{ second_auth_headers: BOB }, { auth_headers: ALICE, second_auth_headers: ALICE }, { auth_headers: ALICE, second_auth_headers: { Host: 'evil.test' } }]) {
    const { status, json } = await assess(bad);
    assert.deepEqual([status, /second_auth_headers/.test(json.detail)], [400, true], JSON.stringify(bad));
  }
});
