import test from 'node:test';
import assert from 'node:assert/strict';
import { findOldAssessments } from '../lib/job_queue.js';

const scan = (id, finished_at, more = {}) => [id, {
  id, tenant_id: 'a', target: 'https://a.test/', profile: 'web-full', state: 'completed', created_at: finished_at, finished_at, coverage: { ok: 1 }, ...more,
}];
const old = (jobs, { findings = [], bundles = [] } = {}) => findOldAssessments({
  jobs: new Map(jobs), findings: new Map(findings.entries()), evidenceBundles: new Map(bundles.entries()), before: 100,
}).map((job) => job.id);

test('Only finished assessments from before the date are removed, oldest first', () => {
  assert.deepEqual(old([scan('b', 20), scan('a', 10), scan('recent', 150), scan('waiting', undefined, { state: 'queued', created_at: 1 }), scan('active', undefined, { state: 'running', created_at: 1 })]), ['a', 'b']);
});

test('An assessment stays while something refers to it', () => {
  const jobs = [scan('found', 1), scan('fixed', 2), scan('exported', 3), scan('free', 4), scan('newest', 150)];
  assert.deepEqual(old(jobs, { findings: [{ job_id: 'found', fix: { job_id: 'fixed' } }, { source_tool: 'zap' }], bundles: [{ manifest: { job_id: 'exported' } }] }), ['free']);
});

test('The newest usable assessment of each workspace, target and profile stays, because reports and plan limits use it', () => {
  const jobs = [
    scan('usable', 10), scan('later but failed', 20, { state: 'failed' }), scan('later but empty', 30, { coverage: { ok: 0 } }),
    scan('other workspace', 1, { tenant_id: 'b' }), scan('other target', 1, { target: 'https://b.test/' }), scan('other profile', 1, { profile: 'ports' }),
  ];
  assert.deepEqual(old(jobs), ['later but failed', 'later but empty']);
});
