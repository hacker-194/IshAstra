import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import { createTokenRenewer } from '../public/auth.js';
import { checkResult, createApiClient } from '../public/js/api.js';
import { html as markup } from '../public/js/dom.js';
import { I18N } from '../public/js/i18n.js';
import { setupSteps } from '../public/js/setup.js';
import { PROFILE_TIME_BUDGETS } from '../lib/adapters.js';
import { COMPLIANCE_FRAMEWORKS } from '../lib/compliance.js';
import { boot } from './helpers/server.js';

const read = (file) => fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const html = read('public/index.html');
const script = read('public/app.js');
const matches = (text, pattern) => [...text.matchAll(pattern)].map((m) => m[1]);

function clientFor(t, answers, { codes = [], getIdToken = () => null, apiKey = null } = {}) {
  t.mock.restoreAll();
  const requests = [];
  const questions = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    requests.push({ url, ...options });
    const [status, body] = answers.shift();
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  });
  const client = createApiClient({
    getFreshIdToken: async () => getIdToken(),
    getApiKey: () => apiKey,
    requestMfaCode: async (problem) => {
      questions.push(problem);
      return codes.shift() ?? null;
    },
  });
  return { ...client, requests, questions };
}

const CODE_NEEDED = [403, { code: 'mfa_code_required', detail: 'provide X-MFA-Code header' }];

test('an action that needs a second factor asks for the code and is sent again', async (t) => {
  const { apiFetch, requests, questions } = clientFor(t, [
    CODE_NEEDED,
    [403, { code: 'mfa_code_required', detail: 'That MFA code is not valid.' }],
    [200, { reset: true }],
  ], { codes: ['000000', '123456'], apiKey: 'ishastra_key' });

  assert.deepEqual(await apiFetch('/api/workspace/reset', { method: 'POST', body: '{"a":1}' }), { reset: true });
  assert.deepEqual(questions, ['', 'That MFA code is not valid.'], 'only a refused code is an error');
  assert.deepEqual(requests.map((r) => r.headers['X-MFA-Code']), [undefined, '000000', '123456']);
  assert.ok(requests.every((r) => r.method === 'POST' && r.body === '{"a":1}' && r.headers.Authorization === 'Bearer ishastra_key'));
});

test('a Google token is renewed after some time, once for all requests and also while a code is asked', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  let count = 0;
  const signIn = () => ({
    getIdToken: async (isNew) => {
      assert.equal(isNew, true, 'Firebase keeps a token for an hour');
      count += 1;
      if (count === 3) throw new Error('the account is disabled');
      return `token ${count}`;
    },
  });
  const getToken = createTokenRenewer(1000);
  const user = signIn();
  assert.deepEqual(await Promise.all([getToken(user), getToken(user)]), ['token 1', 'token 1']);
  t.mock.timers.tick(1000);
  assert.equal(await getToken(user), 'token 1');
  t.mock.timers.tick(1);
  assert.equal(await getToken(user), 'token 2');
  t.mock.timers.tick(1001);
  await assert.rejects(getToken(user), /disabled/);
  assert.equal(await getToken(user), 'token 4', 'a failed renewal is tried again');
  assert.equal(await getToken(signIn()), 'token 5', 'a new sign-in never uses the token of the one before');

  const { apiFetch, requests } = clientFor(t, [CODE_NEEDED, [200, {}]], { codes: ['123456'], getIdToken: () => `token ${requests.length}` });
  await apiFetch('/api/x', { method: 'POST' });
  assert.deepEqual(requests.map((r) => r.headers.Authorization), ['Bearer token 0', 'Bearer token 1']);
});

test('without a code the action is not repeated, and a locked second factor is reported', async (t) => {
  const cancelled = clientFor(t, [CODE_NEEDED]);
  await assert.rejects(cancelled.apiFetch('/api/x', { method: 'POST' }), /Cancelled/);
  assert.equal(cancelled.requests.length, 1);

  const locked = clientFor(t, [CODE_NEEDED, [429, { code: 'mfa_locked', detail: 'Too many wrong MFA codes.' }]], { codes: ['1'] });
  await assert.rejects(locked.apiFetch('/api/x', { method: 'POST' }), /Too many wrong MFA codes/);
});

test('the guide to the first scan names what is missing, in order', () => {
  const now = Date.parse('2026-12-25T00:00:00Z');
  const approval = { tenant_id: 'admin', status: 'approved', scope_matches_current: true, expired: false };
  const ready = {
    mfa: { required: true, enabled: true },
    scope: { workspace_id: 'admin', configured: true, expires_at: '2026-12-26T00:00:00Z' },
    approvals: { enforcement_enabled: true, items: [approval] },
    scans: 1,
  };
  const open = (change) => setupSteps({ ...ready, ...change }, now).filter((step) => !step.done).map((step) => step.name);
  const withApproval = (change) => ({ approvals: { enforcement_enabled: true, items: [{ ...approval, ...change }] } });

  assert.deepEqual(open({}), []);
  assert.deepEqual(open({ scope: { ...ready.scope, expires_at: null } }), [], 'a scope without an end date');
  assert.deepEqual(open({ mfa: { required: true, enabled: false }, scope: { configured: false }, approvals: { enforcement_enabled: true, items: [] }, scans: 0 }), ['mfa', 'scope', 'approval', 'scan']);
  assert.deepEqual(open({ scope: { ...ready.scope, expires_at: '2026-12-23T07:53:13.661Z' } }), ['scopeEnded']);
  assert.deepEqual(open(withApproval({ status: 'pending' })), ['approvalWaiting']);
  for (const unusable of [{ expired: true }, { scope_matches_current: false }, { status: 'revoked' }, { tenant_id: 'other' }]) {
    assert.deepEqual(open(withApproval(unusable)), ['approval'], JSON.stringify(unusable));
  }
  const optional = setupSteps({ ...ready, mfa: { required: false, enabled: false }, approvals: { enforcement_enabled: false, items: [] } }, now);
  assert.deepEqual(optional.map((step) => step.name), ['scope', 'scan'], 'what this server does not ask for is no step');
});

test('every refused request becomes an error in the words of the server', async (t) => {
  const { apiFetch } = clientFor(t, [
    [403, { detail: 'Your account is not on the list of allowed users.' }],
    [400, { valid: false, reason: 'This passport was removed' }],
    [502, '<html>Bad gateway</html>'],
  ]);
  await assert.rejects(apiFetch('/api/overview'), /not on the list of allowed users/);
  await assert.rejects(apiFetch('/api/passports/verify'), /This passport was removed/);
  await assert.rejects(apiFetch('/api/overview'), /Request failed \(502\)/);
  t.mock.restoreAll();
  t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('Failed to fetch'); });
  await assert.rejects(apiFetch('/api/overview'), /server cannot be reached/);
});

test('a check that the server refuses is not valid, and a check that did not happen is an error', async (t) => {
  const { send } = clientFor(t, [
    [200, { valid: true, reason: 'Verified' }],
    [200, { valid: false, detail: 'The digest does not match' }],
    [400, { valid: false, reason: 'This passport was removed' }],
    [429, { detail: 'Rate limit exceeded. Retry shortly.' }],
    [503, { valid: false, detail: 'Audit verification temporarily unavailable' }],
  ]);
  const check = () => checkResult(send('POST', '/api/passports/verify', { token: 'x' }));
  assert.deepEqual(await check(), { valid: true, detail: 'Verified' });
  assert.deepEqual(await check(), { valid: false, detail: 'The digest does not match' });
  assert.deepEqual(await check(), { valid: false, detail: 'This passport was removed' });
  await assert.rejects(check(), /Rate limit exceeded/);
  await assert.rejects(check(), /temporarily unavailable/);
});

test('fetchAll reads every page of a list', async (t) => {
  const { fetchAll, requests } = clientFor(t, [
    [200, { items: [1, 2], has_next: true }],
    [200, { items: [3], has_next: false }],
  ]);
  assert.deepEqual(await fetchAll('/api/findings'), [1, 2, 3]);
  assert.deepEqual(requests.map((r) => r.url), ['/api/findings?page_size=200&page=1', '/api/findings?page_size=200&page=2']);
});

test('the dashboard script and page name the same elements', () => {
  const ids = matches(html, /\sid="([^"]+)"/g);
  assert.equal(new Set(ids).size, ids.length, 'every id occurs once');
  const used = matches(script, /\b(?:byId|on|onSubmit|onRowButton|askInDialog|openModal|closeModal|setText|fieldValue|isChecked|fillTable|textLines|showCheck|showCheckOf)\(\s*'([^']+)'/g);
  assert.ok(used.length > 100, 'the helpers were renamed; update this test');
  assert.deepEqual(used.filter((id) => !ids.includes(id)), [], 'ids that the script expects');

  const named = new Set([
    ...used,
    ...matches(html, /\s(?:for|aria-labelledby|aria-describedby|aria-controls)="([^"]+)"/g),
    ...matches(html, /href="#([^"]+)"/g).flatMap((view) => [view, `view-${view}`]),
    ...matches(read('public/js/dom.js'), /getElementById\('([^']+)'/g),
  ]);
  assert.deepEqual(ids.filter((id) => !named.has(id)), [], 'ids that nothing uses');
});

test('the dashboard calls only routes that exist', () => {
  const sources = ['server.js', ...fs.readdirSync(new URL('../routes', import.meta.url)).map((f) => `routes/${f}`), 'ee/routes.js'].map(read).join('\n');
  const routes = [...sources.matchAll(/app\.(get|post|patch|put|delete)\('([^']+)'/g)]
    .map(([, method, path]) => ({ method, pattern: new RegExp(`^${path.replace(/:[a-zA-Z]+/g, '[^/]+')}$`) }));
  const calls = [...script.matchAll(/(?:apiFetch|apiRequest|fetchAll|fetch|send)\(\s*(?:'(GET|POST|PATCH|PUT|DELETE)',\s*)?[`'](\/[^`']+)[`']/g)]
    .map(([, method = 'GET', url]) => ({ method: method.toLowerCase(), path: url.split('?')[0].replace(/\$\{[^}]+\}/g, 'x') }));
  assert.ok(calls.length > 40);
  assert.deepEqual(calls.filter((c) => !routes.some((r) => r.method === c.method && r.pattern.test(c.path))), []);
});

test('both languages have the same texts, and the page uses all of them', () => {
  const paths = (value, prefix = '') => (typeof value === 'string' || Array.isArray(value) ? [prefix]
    : Object.entries(value).flatMap(([key, child]) => paths(child, `${prefix}.${key}`)));
  assert.deepEqual(paths(I18N.ne), paths(I18N.en));
  const views = matches(html, /data-view="([^"]+)"/g);
  assert.deepEqual(Object.keys(I18N.en.nav), views);
  assert.deepEqual(Object.keys(I18N.en.pages), views);
  assert.deepEqual(Object.keys(I18N.en.ui).sort(), [...new Set(matches(html, /data-i18n="([^"]+)"/g))].sort());
});

test('Enter in a dialog submits it and never closes it', () => {
  const forms = [...html.matchAll(/<form\b[\s\S]*?<\/form>/g)].map((m) => m[0]);
  assert.ok(forms.length > 8);
  for (const form of forms) {
    const buttons = form.match(/<button\b[^>]*>/g);
    assert.ok(buttons.every((b) => /type="(?:button|submit)"/.test(b)), form.slice(0, 80));
    assert.equal(buttons.filter((b) => b.includes('type="submit"')).length, 1, form.slice(0, 80));
  }
});

test('every field has a visible label or a name for screen readers', () => {
  const labels = new Set(matches(html, /<label[^>]*\sfor="([^"]+)"/g));
  const fields = html.match(/<(?:input|select|textarea)\b[^>]*>/g);
  assert.deepEqual(fields.filter((f) => !labels.has(f.match(/\sid="([^"]+)"/)?.[1]) && !f.includes('aria-label=')
    && !html.includes(`<label class="check-label">${f} `)), []);
});

test('markup escapes every value that it did not build itself', () => {
  const name = '<img src=x onerror=1>';
  const rows = ['a&b', name].map((value) => markup`<li title="${value}">${value}</li>`);
  assert.equal(String(markup`<ul>${rows}</ul>${null}${0}`),
    '<ul><li title="a&amp;b">a&amp;b</li><li title="&lt;img src=x onerror=1&gt;">&lt;img src=x onerror=1&gt;</li></ul>0');
});

test('the page offers the profiles, time limits and frameworks of the server', () => {
  const options = (id) => [...html.match(new RegExp(`<select[^>]*id="${id}"[\\s\\S]*?</select>`))[0]
    .matchAll(/<option value="([^"]*)"[^>]*>([^<]*)/g)].map(([, value, text]) => [value, Number(text.match(/up to (\d+) s/)?.[1])]);
  for (const id of ['assess-profile', 'sched-profile']) {
    for (const [profile, seconds] of options(id)) assert.equal(seconds, PROFILE_TIME_BUDGETS[profile], `${id}: ${profile}`);
  }
  assert.deepEqual(options('evidence-framework').map(([id]) => id), COMPLIANCE_FRAMEWORKS.map((f) => f.id));
});

test('the server gives the dashboard only what the user can do, the worst findings first', async (t) => {
  const { api, baseUrl, createKey } = await boot(t);
  const approver = await createKey('approver');
  assert.deepEqual((await api('GET', '/api/auth/api-keys', undefined, approver)).json.available_roles,
    ['viewer', 'operator', 'policy_manager', 'approver']);
  assert.ok((await api('GET', '/api/auth/api-keys')).json.available_roles.includes('admin'));
  assert.deepEqual((await api('GET', '/api/auth/api-keys', undefined, await createKey('viewer'))).json.available_roles, [], 'the page offers no key actions then');

  const finding = (severity) => JSON.stringify({ 'template-id': severity, info: { name: severity, severity }, host: 'https://a.example.test' });
  const imported = await api('POST', '/api/imports/findings', { format: 'nuclei', content: ['low', 'critical', 'info', 'high'].map(finding).join('\n') });
  assert.equal(imported.status, 201);
  assert.deepEqual((await api('GET', '/api/findings')).json.items.map((f) => f.severity), ['critical', 'high', 'low', 'info']);

  const [unproven] = (await api('GET', '/api/controls/status')).json.controls;
  assert.ok(unproven.needs.length && unproven.needs.every((need) => /^\w+ .* ?\w+/.test(need)), 'in words');

  const { headers } = await fetch(`${baseUrl}/static/app.js`);
  assert.match(headers.get('cache-control'), /max-age=0/, 'after an update no browser keeps the old script');
});

test('a page shows itself without waiting for another server', () => {
  for (const file of ['public/index.html', 'public/verify.html', 'public/partials/head.html']) {
    const tags = fs.readFileSync(file, 'utf8').match(/<(?:link|script)\b[^>]*>/gi);
    assert.deepEqual(tags.filter((tag) => /https?:/.test(tag) && !tag.includes('rel="preconnect"')), [], file);
  }
});
