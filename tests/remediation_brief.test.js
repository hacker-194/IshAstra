import test from 'node:test';
import assert from 'node:assert/strict';
import { buildRemediationBrief, renderRemediationBriefMarkdown, correlateFindings } from '../lib/findings.js';
import { buildSarifReport } from '../lib/adapters.js';

test('remediation brief lists open findings, worst first, with fixes and authorization details', () => {
  const findings = [
    { fingerprint: 'a', title: 'Low thing', severity: 'low', status: 'open', asset: 'https://a.test', remediation: 'Do the low fix.', owner: 'ops', due_at: 1700000000, first_seen: 1600000000, last_seen: 1600000100, cwe: 'CWE-1' },
    { fingerprint: 'b', title: 'High thing', severity: 'high', status: 'open', asset: 'https://b.test', first_seen: 1600000000, last_seen: 1600000100 },
    { fingerprint: 'c', title: 'Resolved thing', severity: 'critical', status: 'resolved', asset: 'https://c.test' },
    { fingerprint: 'd', title: 'Accepted thing', severity: 'medium', status: 'risk_accepted', asset: 'https://d.test', remediation: 'Compensating control.', first_seen: 1600000000, last_seen: 1600000100 },
  ];
  const brief = buildRemediationBrief(findings, {
    workspaceName: 'Sample Bank',
    scope: { include: ['b.test', 'a.test'], authorization_ref: 'AUTH-9', authorized_by: 'CISO', allowed_ports: [443] },
    generatedAt: new Date('2026-01-01T00:00:00Z'),
  });

  assert.deepEqual(brief.items.map((i) => i.fingerprint), ['b', 'd', 'a']);
  assert.equal(brief.items[0].remediation, 'No written fix guidance is stored for this finding. Review the evidence for the check that found it.');
  assert.equal(brief.items[1].remediation, 'Compensating control.');
  assert.equal(brief.items[2].remediation, 'Do the low fix.');
  assert.deepEqual(brief.summary.by_severity, { critical: 0, high: 1, medium: 1, low: 1, info: 0 });
  assert.equal(brief.summary.open_findings, 3);
  assert.equal(brief.scope.authorization_ref, 'AUTH-9');
  assert.equal(brief.generated_at, '2026-01-01T00:00:00.000Z');

  const md = renderRemediationBriefMarkdown(brief);
  assert.match(md, /# IshAstra Remediation Brief/);
  assert.match(md, /AUTH-9/);
  assert.match(md, /High thing/);
  assert.match(md, /Do the low fix\./);
  assert.doesNotMatch(md, /Resolved thing/, 'closed findings stay out of the brief');
  assert.ok(brief.patterns, 'brief carries a patterns block');
  assert.match(md, /## Patterns/);
});

test('correlateFindings surfaces systemic patterns: CWE spread, noisy assets, recurrence', () => {
  const items = [
    { fingerprint: 'a', title: 'XSS', severity: 'high', cwe: 'CWE-79', asset: 'x.test', occurrence_count: 3 },
    { fingerprint: 'b', title: 'XSS', severity: 'medium', cwe: 'CWE-79', asset: 'y.test', occurrence_count: 1 },
    { fingerprint: 'c', title: 'Open redirect', severity: 'low', cwe: 'CWE-601', asset: 'x.test', occurrence_count: 1 },
  ];
  const c = correlateFindings(items);
  assert.equal(c.by_cwe[0].cwe, 'CWE-79'); // spans the most assets
  assert.equal(c.by_cwe[0].asset_count, 2);
  assert.equal(c.by_cwe[0].top_severity, 'high');
  assert.equal(c.by_asset[0].asset, 'x.test'); // noisiest asset
  assert.equal(c.by_asset[0].finding_count, 2);
  assert.deepEqual(c.recurring.map((r) => r.fingerprint), ['a']); // only occurrence_count >= 2
});

test('SARIF results carry remediation help and properties', () => {
  const job = {
    id: 'job_test',
    target: 'https://x.test',
    profile: 'web',
    state: 'completed',
    coverage: { ok: 1, total: 1 },
    findings: [
      { title: 'Missing CSP', severity: 'medium', category: 'headers', evidence: 'Header absent', remediation: 'Set a Content-Security-Policy.' },
      { title: 'No remediation', severity: 'low', category: 'info', evidence: 'Note only' },
    ],
  };
  const sarif = buildSarifReport(job, '4.0.2');
  const [run] = sarif.runs;
  assert.equal(run.results.length, 2);
  assert.equal(run.rules.length, 2);
  const cspRule = run.rules.find((r) => r.id === 'headers');
  assert.equal(cspRule.help.text, 'Set a Content-Security-Policy.');
  assert.equal(run.results[0].properties.remediation, 'Set a Content-Security-Policy.');
  assert.equal(run.results[1].properties, undefined);
});
