import assert from 'node:assert/strict';
import test from 'node:test';
import { boot } from './helpers/server.js';

test('Regulatory controls: registry, attestation bundles, auditor portal, drift, posture, incidents, crosswalk', async (t) => {
  const server = await boot(t, { ISHASTRA_REQUIRE_APPROVAL: '0', ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const api = (method, route, body, key) => server.api(method, route, body, { key });

  const list = await api('GET', '/api/controls');
  assert.equal(list.status, 200);
  assert.equal(list.json.total, 12);
  assert.equal(list.json.frameworks['nrb-crg-2023'], 6);
  assert.equal(list.json.frameworks['nta-2077'], 6);
  assert.ok(list.json.items.some((c) => c.id === 'NRB-CRG-145' && c.clause.includes('145')));
  assert.ok(list.json.items.every((c) => /^[a-f0-9]{64}$/.test(c.definition_hash)));

  const status = await api('GET', '/api/controls/status');
  assert.equal(status.status, 200);
  assert.equal(status.json.summary.total, 12);
  assert.ok(status.json.summary.posture_score >= 0 && status.json.summary.posture_score <= 100);
  assert.equal(status.json.summary.attested + status.json.summary.unproven, 12);

  const att = await api('POST', '/api/controls/attest', {});
  assert.equal(att.status, 201);
  assert.equal(att.json.summary.total, 12);
  assert.ok(att.json.bundle.token.startsWith('ISHASTRA-CONTROL-BUNDLE-V1.'));
  assert.match(att.json.bundle.digest, /^[a-f0-9]{64}$/);
  const attested145 = att.json.controls.find((c) => c.control_id === 'NRB-CRG-145');
  assert.equal(typeof attested145.digest, 'string');
  assert.ok(attested145.summary_line.includes('Control NRB-CRG-145'));

  const single = await api('GET', '/api/controls/NRB-CRG-145');
  assert.equal(single.status, 200);
  assert.equal(single.json.control_id, 'NRB-CRG-145');

  assert.equal((await api('POST', '/api/controls/auditor/link', { control_ids: ['UNKNOWN-CONTROL'] })).status, 400);
  const link = await api('POST', '/api/controls/auditor/link', { org_name: 'Another Bank', valid_hours: 8 });
  assert.equal(link.status, 201);
  assert.ok(link.json.link.includes('/api/controls/auditor/'));
  const portal = await api('GET', `/api/controls/auditor/${link.json.token}`, undefined, null);
  assert.equal(portal.status, 200);
  assert.equal(portal.json.portal, 'read-only auditor verification');
  assert.equal(portal.json.summary.total, 12);
  assert.doesNotMatch(JSON.stringify(portal.json), /Another Bank/, 'the link shows the name of the workspace, not one that somebody typed');
  const [prefix, encoded, signature] = link.json.token.split('.');
  const longer = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(encoded, 'base64url')), expires_at: 9_999_999_999 })).toString('base64url');
  for (const forged of [`${prefix}.${longer}.${signature}`, `PASSPORT.${encoded}.${signature}`]) {
    assert.equal((await api('GET', `/api/controls/auditor/${forged}`, undefined, null)).status, 403, 'a changed link shows nothing');
  }
  const { key: operator } = await server.createKey('operator');
  assert.equal((await api('POST', '/api/controls/auditor/link', {}, operator)).status, 403);
  assert.equal((await api('DELETE', '/api/controls/auditor/links')).status, 200);
  assert.equal((await api('GET', `/api/controls/auditor/${link.json.token}`, undefined, null)).status, 403, 'a revoked link shows nothing');

  const verify = await api('POST', '/api/controls/auditor/verify', { token: att.json.bundle.token });
  assert.equal(verify.status, 200);
  assert.equal(verify.json.valid, true);
  assert.ok(verify.json.controls.every((c) => c.digest_matches));

  const parts = att.json.bundle.token.split('.');
  parts[2] = 'A'.repeat(parts[2].length);
  const tamper = await api('POST', '/api/controls/auditor/verify', { token: parts.join('.') });
  assert.notEqual(tamper.status, 200);
  assert.equal(tamper.json.valid, false);

  const xw = await api('GET', '/api/controls/crosswalk?type=live_scanner');
  assert.equal(xw.status, 200);
  assert.ok(xw.json.matched_controls > 0);
  assert.ok(xw.json.frameworks.includes('nrb-crg-2023'));
  assert.ok(xw.json.frameworks.includes('nta-2077'));

  const posture = await api('GET', '/api/posture');
  assert.equal(posture.status, 200);
  assert.ok(posture.json.posture_score >= 0 && posture.json.posture_score <= 100);
  const drift = await api('GET', '/api/drift');
  assert.equal(drift.status, 200);
  assert.ok(Array.isArray(drift.json.alerts));

  const inc = await api('POST', '/api/incidents', {
    title: 'Unauthorized access to core banking',
    severity: 'critical',
    routing: 'immediate',
    affected_assets: ['bank-core', 'atm-gateway'],
    evidence: ['forensics-image', 'auth-logs'],
  });
  assert.equal(inc.status, 201);
  assert.equal(inc.json.report.report_id, `DRAFT-${inc.json.incident.id}`);
  assert.equal(inc.json.report.routing, 'immediate');
  assert.match(inc.json.report.integrity.hash, /^[a-f0-9]{64}$/);
  assert.ok(inc.json.report.required_fields.affected_assets.length === 2);

  const autoHigh = await api('POST', '/api/incidents', { title: 'High severity, no routing given', severity: 'high' });
  assert.equal(autoHigh.json.report.routing, 'immediate');
  const autoLow = await api('POST', '/api/incidents', { title: 'Low severity, no routing given', severity: 'low' });
  assert.equal(autoLow.json.report.routing, 'monthly');

  assert.equal((await api('POST', '/api/workspace/reset')).status, 200);
  assert.equal((await api('GET', '/api/incidents')).json.total, 0, 'a workspace reset clears incident drafts');
});
