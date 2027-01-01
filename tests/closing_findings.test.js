import test from 'node:test';
import assert from 'node:assert/strict';
import { boot } from './helpers/server.js';

async function start(t, env) {
  const server = await boot(t, env);
  const content = ['a', 'b', 'c', 'd'].map((id) => JSON.stringify({ 'template-id': id, info: { name: `Panel ${id}`, severity: 'high' }, 'matched-at': `https://${id}.example.test/` })).join('\n');
  const { json } = await server.api('POST', '/api/imports/findings', { format: 'nuclei', content });
  const ids = json.items.map((f) => f.fingerprint);
  const mark = async (id, status, as) => (await server.api('PATCH', `/api/findings/${id}`, { status }, as)).json;
  return { ...server, ids, mark };
}

test('One person proposes to close a finding, and an approver who is somebody else confirms it', async (t) => {
  const { api, createKey, ids: [a, b, c, d], mark } = await start(t, { ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1' });
  const [operator, asha, bina] = [await createKey('operator'), await createKey('approver'), await createKey('approver')];

  const proposed = await mark(a, 'false_positive', operator);
  assert.deepEqual([proposed.status, proposed.closing.status, proposed.closing.requested_by], ['open', 'false_positive', 'operator-key']);
  assert.equal((await mark(a, 'false_positive', operator)).status, 'open', 'nobody confirms alone');
  assert.equal((await mark(a, 'risk_accepted', asha)).status, 'open', 'another reason is a new proposal');
  assert.equal((await mark(a, 'risk_accepted', asha)).status, 'open');
  assert.equal((await mark(a, 'risk_accepted', operator)).status, 'open', 'an operator cannot confirm');
  const closed = await mark(a, 'risk_accepted', asha);
  assert.deepEqual([closed.status, closed.closing], ['risk_accepted', null]);
  assert.equal((await mark(a, 'open', operator)).status, 'open', 'opening it again needs nobody else');

  await mark(b, 'false_positive', asha);
  await mark(b, 'in_progress', operator);
  assert.equal((await mark(b, 'false_positive', bina)).status, 'in_progress', 'a proposal that was taken back is gone');

  const bulk = async (as) => (await api('POST', '/api/findings/bulk', { fingerprints: [b, c], status: 'false_positive' }, as)).json;
  assert.deepEqual(await bulk(asha), { updated: 1, waiting: 1, status: 'false_positive' });
  assert.deepEqual(await bulk(bina), { updated: 2, waiting: 0, status: 'false_positive' });

  const say = async (as) => (await api('POST', `/api/findings/${d}/retest`, { outcome: 'false_positive' }, as)).json.finding;
  assert.deepEqual([(await say(asha)).status, (await say(asha)).verification], ['open', 'imported']);
  assert.deepEqual([(await say(bina)).status, (await say(bina)).verification], ['false_positive', 'retest_false_positive']);

  const log = JSON.stringify((await api('GET', '/api/audit?page_size=100')).json);
  assert.match(log, /"waiting":/, 'the audit log tells a proposal from a decision');
});

test('The review of an expert is a proposal too', async (t) => {
  const { api, createKey, ids: [a] } = await start(t, { ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1' });
  const [asha, bina] = [await createKey('approver'), await createKey('approver')];
  const review = (await api('POST', '/api/ptaas/reviews', { finding_fingerprint: a, reviewer: 'A. Auditor' }, asha)).json;
  const sign = async (body, as) => {
    assert.equal((await api('PATCH', `/api/ptaas/reviews/${review.id}`, body, as)).status, 200);
    const { status, closing } = (await api('GET', `/api/findings/${a}`)).json;
    return [status, closing?.status];
  };
  const signOff = { status: 'false_positive', exploitability_notes: 'Not reachable.' };
  assert.deepEqual(await sign(signOff, asha), ['open', 'false_positive']);
  assert.deepEqual(await sign({ status: 'retest_requested' }, asha), ['open', undefined]);
  await sign(signOff, asha);
  assert.deepEqual(await sign(signOff, bina), ['false_positive', undefined]);
});

test('Without the rule of two people a finding is closed at once', async (t) => {
  const { ids: [a], mark } = await start(t);
  const closed = await mark(a, 'false_positive');
  assert.deepEqual([closed.status, closed.closing ?? null], ['false_positive', null]);
});
