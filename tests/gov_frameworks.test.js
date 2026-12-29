import test from 'node:test';
import assert from 'node:assert/strict';
import { COMPLIANCE_FRAMEWORKS, evaluateFrameworkCoverage } from '../lib/compliance.js';

test('Nepal government frameworks map assessment evidence and show what IshAstra cannot see', () => {
  const policy = COMPLIANCE_FRAMEWORKS.find((f) => f.id === 'nepal-ncsp-2080');
  const advisory = COMPLIANCE_FRAMEWORKS.find((f) => f.id === 'ncsc-gov-advisory-2081');
  assert.ok(policy && advisory);
  for (const framework of [policy, advisory]) {
    assert.equal(framework.jurisdiction, 'Nepal');
    assert.ok(framework.sources.every((s) => s.url.startsWith('https://') && s.title), framework.id);
    assert.ok(framework.regulator_note.includes('IshAstra sends no report'), framework.id);
  }
  const now = Math.floor(Date.now() / 1000);
  const records = {
    auditValid: true,
    jobs: [{
      id: 'j1', state: 'completed', finished_at: now, findings: [],
      coverage: { ok: 1, total: 1, adapters: [{ adapter: 'ishastra-http', state: 'ok' }] },
    }],
    findings: [], reviews: [], bundles: [],
  };
  const statusOf = (framework) => Object.fromEntries(
    evaluateFrameworkCoverage(framework, records).control_details.map((c) => [c.id, c.status]),
  );
  const policyStatus = statusOf(policy);
  assert.equal(policyStatus['NCSP-11-18'], 'passing');
  assert.equal(policyStatus['NCSP-11-31'], 'passing');
  assert.equal(policyStatus['NCSP-11-33'], 'not_assessed', 'reporting to the NCSC needs evidence from outside IshAstra');
  const advisoryStatus = statusOf(advisory);
  assert.equal(advisoryStatus['NCSC-GOV-A18'], 'passing');
  assert.equal(advisoryStatus['NCSC-GOV-A10'], 'not_assessed', 'system MFA needs a review of the target systems');
});
