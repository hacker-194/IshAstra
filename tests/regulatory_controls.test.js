import assert from 'node:assert/strict';
import test from 'node:test';
import { boot } from './helpers/server.js';

test('Regulatory controls: registry, attestation bundles, auditor portal, drift, posture, incidents, crosswalk', async (t) => {
  const server = await boot(t, { ISHASTRA_REQUIRE_APPROVAL: '0', ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const api = (method, route, body, key) => server.api(method, route, body, { key });

  // 1. Registry lists NRB + NTA clause-level controls.
  const list = await api('GET', '/api/controls');
  assert.equal(list.status, 200);
  assert.equal(list.json.total, 12);
  assert.equal(list.json.frameworks['nrb-crg-2023'], 6);
  assert.equal(list.json.frameworks['nta-2077'], 6);
  assert.ok(list.json.items.some((c) => c.id === 'NRB-CRG-145' && c.clause.includes('145')));
  assert.ok(list.json.items.every((c) => /^[a-f0-9]{64}$/.test(c.definition_hash)));

  // 2. Initial status: some unproven, posture score in range.
  const status = await api('GET', '/api/controls/status');
  assert.equal(status.status, 200);
  assert.equal(status.json.summary.total, 12);
  assert.ok(status.json.summary.posture_score >= 0 && status.json.summary.posture_score <= 100);
  assert.equal(status.json.summary.attested + status.json.summary.unproven, 12);

  // 3. Attest produces a signed bundle and per-control output lines.
  const att = await api('POST', '/api/controls/attest', {});
  assert.equal(att.status, 201);
  assert.equal(att.json.summary.total, 12);
  assert.ok(att.json.bundle.token.startsWith('ISHASTRA-CONTROL-BUNDLE-V1.'));
  assert.match(att.json.bundle.digest, /^[a-f0-9]{64}$/);
  const attested145 = att.json.controls.find((c) => c.control_id === 'NRB-CRG-145');
  assert.equal(typeof attested145.digest, 'string');
  assert.ok(attested145.summary_line.includes('Control NRB-CRG-145'));

  // 4. Single control lookup works and is not swallowed by crosswalk.
  const single = await api('GET', '/api/controls/NRB-CRG-145');
  assert.equal(single.status, 200);
  assert.equal(single.json.control_id, 'NRB-CRG-145');

  // 5. Auditor link issues a read-only, expiring token; portal works unauthenticated.
  const link = await api('POST', '/api/controls/auditor/link', { org_name: 'NTA Auditor LLP', valid_hours: 8 });
  assert.equal(link.status, 201);
  assert.ok(link.json.link.includes('/api/controls/auditor/'));
  const portal = await api('GET', `/api/controls/auditor/${link.json.token}`, undefined, null);
  assert.equal(portal.status, 200);
  assert.equal(portal.json.portal, 'read-only auditor verification');
  assert.equal(portal.json.summary.total, 12);

  // 6. Independent verification of the signed bundle succeeds and digests match.
  const verify = await api('POST', '/api/controls/auditor/verify', { token: att.json.bundle.token });
  assert.equal(verify.status, 200);
  assert.equal(verify.json.valid, true);
  assert.ok(verify.json.controls.every((c) => c.digest_matches));

  // 7. Tampering with a bundle is rejected.
  const parts = att.json.bundle.token.split('.');
  parts[2] = 'A'.repeat(parts[2].length);
  const tamper = await api('POST', '/api/controls/auditor/verify', { token: parts.join('.') });
  assert.notEqual(tamper.status, 200);
  assert.equal(tamper.json.valid, false);

  // 8. Crosswalk maps one evidence artifact to multiple frameworks.
  const xw = await api('GET', '/api/controls/crosswalk?type=live_scanner');
  assert.equal(xw.status, 200);
  assert.ok(xw.json.matched_controls > 0);
  assert.ok(xw.json.frameworks.includes('nrb-crg-2023'));
  assert.ok(xw.json.frameworks.includes('nta-2077'));

  // 9. Posture score and drift endpoint respond.
  const posture = await api('GET', '/api/posture');
  assert.equal(posture.status, 200);
  assert.ok(posture.json.posture_score >= 0 && posture.json.posture_score <= 100);
  assert.ok(['Strong', 'Developing', 'At Risk', 'Evidence missing'].includes(posture.json.rating));
  const drift = await api('GET', '/api/drift');
  assert.equal(drift.status, 200);
  assert.ok(Array.isArray(drift.json.alerts));

  // 10. Incident creates a signed, NRB-ready report with routing.
  const inc = await api('POST', '/api/incidents', {
    title: 'Unauthorized access to core banking',
    severity: 'critical',
    routing: 'immediate',
    affected_assets: ['bank-core', 'atm-gateway'],
    evidence: ['forensics-image', 'auth-logs'],
  });
  assert.equal(inc.status, 201);
  assert.ok(inc.json.report.report_id.startsWith('NRB-INC-'));
  assert.equal(inc.json.report.routing, 'immediate');
  assert.match(inc.json.report.integrity.hash, /^[a-f0-9]{64}$/);
  assert.ok(inc.json.report.required_fields.affected_assets.length === 2);
});
