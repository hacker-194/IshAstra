import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { placesOf, runAdapterScan } from '../lib/scanner.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];
const ORIGIN = 'https://example.com';
const page = (text) => [200, `<h1>Shop</h1><p>${text}</p>`];
const encode = (x) => x.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
const LOGIN = [401, 'Please sign in'];

// A page that links to /page?x=... and answers it with the given function.
const field = (answer, own = 'a') => (url) => {
  if (url.pathname === '/') return page(`<a href="/page?x=${own}">open</a>`);
  return url.pathname === '/page' ? answer(url.searchParams.get('x') ?? '', url.href) : null;
};
// It reads every parameter, also those that the site does not know.
const firewall = (pattern, site, refusal = [403, 'Request rejected']) => (url, init) => (pattern.test(decodeURIComponent(url.search.replaceAll('+', ' '))) ? refusal : site(url, init));
function ban(pattern, site) {
  let isBanned = false;
  return (url, init) => {
    isBanned ||= pattern.test(decodeURIComponent(url.search));
    return isBanned ? [403, 'Request rejected'] : site(url, init);
  };
}

async function scan(check, site, revisit = []) {
  const fetch = async (address, init) => {
    const [status, body, headers] = site(new URL(address), init) ?? [404, 'not found'];
    return new Response(body, { status, headers: { 'content-type': 'text/html', ...headers } });
  };
  const { runs, findings } = await runAdapterScan('full', ORIGIN, [check], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch, revisit });
  return { findings, ...runs[check] };
}

// The same rule as in the server: a problem is fixed when its check ran in full and did not find it again.
async function outcomeOf(check, title, before, after) {
  const problem = (await scan(check, before)).findings.find((f) => f.title.startsWith(title));
  assert.ok(problem, `the first scan finds: ${title}`);
  const again = await scan(check, after, placesOf(problem));
  if (again.findings.some((f) => f.title === problem.title)) return 'still there';
  return again.state === 'ok' ? 'fixed' : `not decided: ${again.detail}`;
}

const FAILS = 'You have an error in your SQL syntax';
const breaksText = (x) => x.replaceAll("''", '').includes("'");
const noItem = (x) => page(`No item is called ${encode(x)}.`);
const sql = (error) => field((x) => (breaksText(x) ? error : noItem(x)));
const ITEMS = { 7: 'Brass lamp', 8: 'Oak chair' };
const calculate = (x) => {
  const [, a, b = 0] = /^(\d+)(?:-\((\d+)\))?$/.exec(x) ?? [];
  return a - b;
};
const numericSql = (error) => field((x) => (Number.isNaN(calculate(x)) ? error : page(ITEMS[calculate(x)] ?? 'No item')), 7);
const open = (file) => (posix.normalize(file) === '/etc/passwd' ? [200, 'root:x:0:0:root:/root:/bin/sh', { 'content-type': 'text/plain' }] : [404, 'No such file']);
const shell = (...separators) => field((x) => {
  const [, separator, a, b] = /(;|\|\|?|&&?|`|\n|\$\() ?echo ISHA\$\(\((\d+)\*(\d+)\)\)X/.exec(x) ?? [];
  return page(separators.includes(separator) ? `ISHA${a * b}X` : 'Host not found');
});
const template = (pattern) => field((x) => page(encode(x.replace(pattern, (_, a, b) => a * b))));
const ldap = (error) => field((x) => (/[()]/.test(x) ? error : page('Nobody found')));
const header = (pattern) => field((x) => {
  const [, value] = pattern.exec(x) ?? [];
  return [200, 'ok', value ? { 'x-ishastra-probe': value } : {}];
});
const redirect = (isAllowed) => (url) => {
  const next = url.searchParams.get('next');
  if (url.pathname === '/') return page('<a href="/go?next=/home">go</a>');
  if (url.pathname !== '/go') return null;
  return [302, null, { location: isAllowed(next) ? next : '/home' }];
};
const cors = (isAllowed) => (_url, init) => {
  const origin = new Headers(init.headers).get('origin');
  return [200, 'ok', origin && isAllowed(origin) ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' } : {}];
};
const json = (body) => [200, JSON.stringify(body), { 'content-type': 'application/json' }];
const admin = (isRefused) => (url) => {
  if (isRefused(url.pathname)) return LOGIN;
  return /^\/+api\/admin\/?$/i.test(decodeURI(url.pathname)) ? json({ users: ['ann'] }) : null;
};
const documented = (isRefused) => (url) => {
  if (url.pathname === '/openapi.json') return json({ openapi: '3.0.0', security: [{ key: [] }], paths: { '/orders': { get: {} } } });
  if (isRefused(url.pathname)) return LOGIN;
  return /^\/+orders\/?$/i.test(url.pathname) ? json({ orders: ['lamp'] }) : null;
};
const environment = (isRefused) => (url) => {
  if (isRefused(url.pathname)) return [403, 'Forbidden'];
  return /^\/+actuator\/env\/?$/i.test(url.pathname) ? json({ propertySources: [{ name: 'systemEnvironment' }] }) : null;
};

const PROBE = 'ishastra-active-probe';
const XSS = 'Reflected Cross-Site';
const SQL = 'Error-Based SQL';
const results = field((x) => page(`Results for ${x}`));
const attribute = field((x) => page(`<input name="x" value="${x}">`));
const script = field((x) => page(`<script>var x = '${x}';</script>`));

const STILL_THERE = 'still there';
const FIXED = 'fixed';
const NOT_DECIDED = /^not decided/;
const cases = [
  ['only tags with a known name are removed', STILL_THERE, PROBE, XSS, results, field((x) => page(`Results for ${x.replace(/<\/?(?:script|svg|img|iframe)\b[^>]*>/gi, '')}`))],
  ['only complete tags are removed', STILL_THERE, PROBE, XSS, results, field((x) => page(`Results for ${x.replace(/<[^>]*>/g, '')}`))],
  ['only the first "<" is encoded', STILL_THERE, PROBE, XSS, results, field((x) => page(`Results for ${x.replace('<', '&lt;')}`))],
  ['"<" and ">" are encoded, but not the quote that ends an attribute', STILL_THERE, PROBE, XSS, attribute, field((x) => page(`<input name="x" value="${x.replace(/</g, '&lt;').replace(/>/g, '&gt;')}">`))],
  ['"<" and ">" are encoded, but not the quote that ends a text in a script', STILL_THERE, PROBE, XSS, script, field((x) => page(`<script>var x = '${x.replace(/</g, '&lt;').replace(/>/g, '&gt;')}';</script>`))],
  ['a firewall refuses tags', /firewall.*HTTP 403/, PROBE, XSS, results, firewall(/<[a-z]/i, results)],
  ['a firewall refuses tags with a page of its own and HTTP 200', /firewall.*HTTP 200/, PROBE, XSS, results, firewall(/<[a-z]/i, results, [200, '<title>Request Rejected</title>Please consult your administrator.'])],
  ['a firewall refuses everything after the first test value', /HTTP 403 instead of HTTP 200/, PROBE, XSS, results, ban(/<[a-z]/i, results)],
  ['the value is encoded', FIXED, PROBE, XSS, results, field((x) => page(`Results for ${encode(x)}`))],
  ['the value is encoded in an attribute', FIXED, PROBE, XSS, attribute, field((x) => page(`<input name="x" value="${encode(x)}">`))],
  ['the value is escaped in a script', FIXED, PROBE, XSS, script, field((x) => page(`<script>var x = '${x.replace(/[^\w ]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)}';</script>`))],
  ['the site itself accepts only letters and digits', FIXED, PROBE, XSS, results, field((x) => (/^\w*$/.test(x) ? page(`Results for ${x}`) : [400, 'Invalid search']))],

  ['the database error is hidden behind HTTP 500', STILL_THERE, PROBE, SQL, sql([500, FAILS]), sql([500, 'Something went wrong'])],
  ['the database error is hidden behind an ordinary page', STILL_THERE, PROBE, SQL, sql([500, FAILS]), sql(page('Please try again later.'))],
  ['only the first quote is escaped', STILL_THERE, PROBE, SQL, sql([500, FAILS]), field((x) => (breaksText(x.replace("'", "''")) ? [500, 'Something went wrong'] : noItem(x)))],
  ['the database error for a number is hidden', STILL_THERE, PROBE, SQL, numericSql([500, FAILS]), numericSql(page('No item'))],
  ['a firewall refuses quotes', /firewall.*HTTP 403/, PROBE, SQL, sql([500, FAILS]), firewall(/'/, sql([500, FAILS]))],
  ['a firewall refuses one quote, but not two', /firewall.*HTTP 403/, PROBE, SQL, sql([500, FAILS]), firewall(/(?<!')'(?!')/, field(noItem))],
  ['the query has parameters', FIXED, PROBE, SQL, sql([500, FAILS]), field(noItem)],
  ['the site itself refuses quotes', FIXED, PROBE, SQL, sql([500, FAILS]), field((x) => (/^\w*$/.test(x) ? noItem(x) : page('Only letters and digits, please.')))],
  ['the site itself accepts only numbers', FIXED, PROBE, SQL, numericSql([500, FAILS]), field((x) => (/^\d+$/.test(x) ? page(ITEMS[x] ?? 'No item') : [400, 'Not a number']), 7)],
  ['the site refuses large numbers', FIXED, PROBE, SQL, numericSql([500, FAILS]), field((x) => page(x.match(/\d+/g)?.some((n) => n > 2e9) ? 'This number is too large' : ITEMS[Number.parseInt(x, 10)] ?? 'No item'), 7)],
  ['the site reads the number at the start', FIXED, PROBE, SQL, numericSql([500, FAILS]), field((x) => page(ITEMS[Number.parseInt(x, 10)] ?? 'No item'), 7)],

  ['"../" is removed once', STILL_THERE, PROBE, 'Path Traversal', field((x) => open(`/srv/docs/${x}`)), field((x) => open(`/srv/docs/${x.replaceAll('../', '')}`))],
  ['only ".." is refused, not a complete path', STILL_THERE, PROBE, 'Path Traversal', field((x) => open(`/srv/docs/${x}`)), field((x) => (x.includes('..') ? [400, 'Invalid name'] : open(posix.resolve('/srv/docs', x))))],
  ['the name is decoded again after the check', STILL_THERE, PROBE, 'Path Traversal', field((x) => open(`/srv/docs/${x}`)), field((x) => (x.includes('..') ? [400, 'Invalid name'] : open(`/srv/docs/${x.replace(/%[\da-f]{2}/gi, decodeURIComponent)}`)))],
  ['a firewall refuses "../"', /firewall.*HTTP 403/, PROBE, 'Path Traversal', field((x) => open(`/srv/docs/${x}`)), firewall(/\.\.|%2e|etc.passwd/i, field((x) => open(`/srv/docs/${x}`)))],
  ['the site itself refuses names outside its folder', FIXED, PROBE, 'Path Traversal', field((x) => open(`/srv/docs/${x}`)), field((x) => (posix.resolve('/srv/docs', x).startsWith('/srv/docs/') ? [404, 'No such file'] : [403, 'Forbidden']))],

  ['only some separators of a shell are removed', STILL_THERE, PROBE, 'OS Command', shell(';', '|', '&&', '`', '\n', '$('), field((x) => shell('\n', '$(')(new URL(`${ORIGIN}/page?x=${encodeURIComponent(x.replace(/[;|&`]/g, ''))}`)))],
  ['the command fails now', NOT_DECIDED, PROBE, 'OS Command', shell(';'), field((x) => (x.includes(';') ? [500, 'Something went wrong'] : page('Host not found')))],
  ['no shell is used', FIXED, PROBE, 'OS Command', shell(';'), field(() => page('Host not found'))],

  ['only "{{" is removed', STILL_THERE, PROBE, 'Server-Side Template', template(/\{\{(\d+)\*(\d+)\}\}|\{%print\((\d+)\*(\d+)\)%\}/), field((x) => page(encode(x.replaceAll('{{', '').replace(/\{%print\((\d+)\*(\d+)\)%\}/, (_, a, b) => a * b))))],
  ['the value is only data of the template', FIXED, PROBE, 'Server-Side Template', template(/\{\{(\d+)\*(\d+)\}\}/), field((x) => page(encode(x)))],

  ['the error of the directory is hidden behind HTTP 500', NOT_DECIDED, PROBE, 'LDAP', ldap([500, 'javax.naming.directory.InvalidSearchFilterException']), ldap([500, 'Something went wrong'])],
  ['the error of the directory is hidden behind an ordinary page', NOT_DECIDED, PROBE, 'LDAP', ldap([500, 'javax.naming.directory.InvalidSearchFilterException']), ldap(page('Please try again later.'))],
  ['the filter is escaped', FIXED, PROBE, 'LDAP', ldap([500, 'javax.naming.directory.InvalidSearchFilterException']), field(() => page('Nobody found'))],

  ['only CR and LF together are removed', STILL_THERE, PROBE, 'CRLF', header(/\r\nX-IshAstra-Probe: (\d+)/), header(/(?<!\r)\nX-IshAstra-Probe: (\d+)/)],
  ['a firewall refuses LF with an empty page', /firewall.*HTTP 403/, PROBE, 'CRLF', header(/\nX-IshAstra-Probe: (\d+)/), firewall(/\n/, header(/\nX-IshAstra-Probe: (\d+)/), [403, ''])],
  ['CR and LF are removed', FIXED, PROBE, 'CRLF', header(/\r\nX-IshAstra-Probe: (\d+)/), header(/^never$/)],

  ['only addresses with a scheme are refused', STILL_THERE, 'ishastra-ssrf-oob', 'Unvalidated Open Redirect', redirect(() => true), redirect((next) => !/^https?:/.test(next))],
  ['only "//" is refused as well', STILL_THERE, 'ishastra-ssrf-oob', 'Unvalidated Open Redirect', redirect(() => true), redirect((next) => !/^(?:https?:|\/\/)/.test(next))],
  ['the address must only start with the own one', STILL_THERE, 'ishastra-ssrf-oob', 'Unvalidated Open Redirect', redirect(() => true), redirect((next) => /^(?:\/[\w-]|https:\/\/example\.com)/.test(next))],
  ['a firewall refuses addresses of other hosts', /firewall.*HTTP 403/, 'ishastra-ssrf-oob', 'Unvalidated Open Redirect', redirect(() => true), firewall(/=[^&]*(?:\/\/|\\)/, redirect(() => true))],
  ['only own addresses are allowed', FIXED, 'ishastra-ssrf-oob', 'Unvalidated Open Redirect', redirect(() => true), redirect((next) => /^\/[\w-]/.test(next))],

  ['an origin must only contain the own host', STILL_THERE, 'ishastra-dynamic-validation', 'Arbitrary CORS', cors(() => true), cors((origin) => origin.includes('example.com'))],
  ['an origin must only end with the own host', STILL_THERE, 'ishastra-dynamic-validation', 'Arbitrary CORS', cors(() => true), cors((origin) => origin.endsWith('example.com'))],
  ['only the own origin is allowed', FIXED, 'ishastra-dynamic-validation', 'Arbitrary CORS', cors(() => true), cors((origin) => origin === ORIGIN)],

  ['only the exact address is refused, not the same with "/" at the end', STILL_THERE, 'ishastra-authz', 'Unauthenticated Privileged Endpoint Accessible (/api/admin)', admin(() => false), admin((path) => /^\/+api\/admin$/i.test(decodeURI(path)))],
  ['only the address in small letters is refused', STILL_THERE, 'ishastra-authz', 'Unauthenticated Privileged Endpoint Accessible (/api/admin)', admin(() => false), admin((path) => /^\/+api\/admin/.test(decodeURI(path)))],
  ['the address with "//" is not refused', STILL_THERE, 'ishastra-authz', 'Unauthenticated Privileged Endpoint Accessible (/api/admin)', admin(() => false), admin((path) => /^\/api\/admin/i.test(decodeURI(path)))],
  ['the address with an encoded letter is not refused', STILL_THERE, 'ishastra-authz', 'Unauthenticated Privileged Endpoint Accessible (/api/admin)', admin(() => false), admin((path) => /^\/+api\/admin/i.test(path))],
  ['every spelling needs a sign-in', FIXED, 'ishastra-authz', 'Unauthenticated Privileged Endpoint Accessible (/api/admin)', admin(() => false), admin((path) => /^\/+api\/admin/i.test(decodeURI(path)))],
  ['only the exact address of a documented endpoint is refused', STILL_THERE, 'ishastra-openapi', 'Documented API Endpoint', documented(() => false), documented((path) => path === '/orders')],
  ['a documented endpoint needs a sign-in in every spelling', FIXED, 'ishastra-openapi', 'Documented API Endpoint', documented(() => false), documented((path) => /^\/+orders/i.test(path))],
  ['only the exact address of a server page is refused', STILL_THERE, 'ishastra-cloud-config', 'Exposed Spring', environment(() => false), environment((path) => path === '/actuator/env')],
  ['the server page is refused in every spelling', FIXED, 'ishastra-cloud-config', 'Exposed Spring', environment(() => false), environment((path) => /^\/+actuator/i.test(path))],
];

// How a page with two versions can change by itself: in turn, for one request only, or by chance.
const CHANGES = [
  ...['AB', 'ABBA', 'AAB', 'AABB'].map((order) => (i) => order[i % order.length]),
  ...Array.from({ length: 100 }, (_, n) => (i) => (i === n ? 'B' : 'A')),
  ...Array.from({ length: 50 }, (_, n) => (i) => 'AB'[createHash('sha256').update(`${n} ${i}`).digest()[0] % 2]),
];

test('a page that changes by itself gives no finding and no doubt about a fix', async () => {
  const kinds = [SQL, XSS, 'Path Traversal', 'Server-Side Template', 'OS Command', 'LDAP', 'CRLF'];
  const titles = {};
  for (const [, , check, title, before] of cases) {
    if (check === PROBE && !titles[title]) titles[title] = (await scan(PROBE, before)).findings.find((f) => f.title.startsWith(title)).title;
  }
  assert.deepEqual(Object.keys(titles).sort(), [...kinds].sort());
  const revisit = Object.values(titles).map((title) => ({ check: PROBE, title, param: 'x', url: `${ORIGIN}/page?x=7`, status: 200 }));

  for (const [change, isCached] of CHANGES.flatMap((one) => [[one, false], [one, true]])) {
    const versions = [];
    const cached = {};
    const site = field((x, address) => {
      const version = (isCached && cached[x]) || change(versions.length);
      versions.push(version);
      cached[x] = version;
      const banner = version === 'A' ? 'Summer sale: garden lamps' : 'Free delivery with every order';
      return page(`${banner}. Never tell your passwd. No item is called ${encode(x)}. <input name="csrf" value="${crypto.randomUUID()}"> <a href="/share?page=${encode(address)}">Share</a>`);
    }, 7);
    for (const places of [[], revisit]) {
      const { findings, state, detail } = await scan(PROBE, site, places);
      assert.equal(findings.map((f) => f.evidence).length, 0, `${isCached ? 'cached ' : ''}${versions.join('')}, ${places.length} earlier findings: ${detail}`);
      if (isCached) {
        assert.equal(state, 'ok', `${versions.join('')}, ${places.length} earlier findings: ${detail}`);
      } else {
        assert.ok(state === 'ok' || state === 'incomplete', `${versions.join('')}, ${places.length} earlier findings: state=${state} detail=${detail}`);
      }
    }
  }
});

for (const [name, expected, check, title, before, after] of cases) {
  test(`${title}: ${name}`, async () => {
    const outcome = await outcomeOf(check, title, before, after);
    if (expected instanceof RegExp) assert.match(outcome, expected);
    else assert.equal(outcome, expected);
  });
}
