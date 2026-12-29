import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { canonicalJson } from '../lib/audit_chain.js';
import { COMPLIANCE_FRAMEWORKS, evaluateFrameworkCoverage } from '../lib/compliance.js';
import { buildExecutiveReportData, renderExecutiveReportHtml } from '../lib/executive_report.js';
import { ALL_CONTROLS, CONTROL_REGISTRY_VERSION, controlNeeds, evaluateControl, getControlById } from '../lib/regulatory_controls.js';
import { compliancePackCatalogue, loadCompliancePack } from '../lib/compliance_packs.js';
import { boot, startTarget } from './helpers/server.js';

const DAY = 86400;
const now = Math.floor(Date.now() / 1000);
const scan = (ageDays, extra = {}) => ({
  id: 'asm_1', target: 'https://app.example.test/', state: 'completed', finished_at: now - ageDays * DAY, findings: [],
  coverage: { ok: 2, total: 2, adapters: ['ishastra-http', 'ishastra-git-exposure'].map((adapter) => ({ adapter, state: 'ok' })) },
  ...extra,
});
const evaluate = (records) => COMPLIANCE_FRAMEWORKS
  .map((framework) => evaluateFrameworkCoverage(framework, { auditValid: true, scopeAuthorized: true, ...records }));
const passing = (records) => evaluate(records).flatMap((f) => f.control_details).filter((c) => c.status === 'passing');

test('a control passes only with evidence that is current and complete', () => {
  assert.deepEqual(passing({}), [], 'nothing was assessed');
  assert.deepEqual(passing({ jobs: [scan(0, { state: 'partial', coverage: { ok: 0, total: 2, adapters: [] } })] }), [], 'no check reached the target');
  assert.deepEqual(passing({ jobs: [scan(0, { state: 'cancelled' })] }), []);
  assert.deepEqual(passing({ jobs: [scan(730)] }), [], 'too old for every control');

  const quarterly = ({ frequency }) => /quarterly/i.test(frequency);
  assert.ok(passing({ jobs: [scan(80)] }).some(quarterly));
  assert.ok(!passing({ jobs: [scan(100)] }).some(quarterly));

  const good = passing({ jobs: [scan(1)] }).map((c) => c.id);
  assert.ok(good.includes('NRB-CRG-145'));
  for (const id of ['NRB-CRG-155-156', 'NTA-2077-C53', 'NTA-2077-C54', 'NTA-2077-C55', 'CERTIN-6H', 'BNM-ILPT-A', 'BNM-RT-3Y', 'PCI-11-3-2']) {
    assert.ok(!good.includes(id), `${id} needs more than a scan`);
  }
  const open = [{ severity: 'critical', status: 'open' }];
  assert.ok(!passing({ jobs: [scan(1)], findings: open }).some((c) => /assessment_job|findings/.test(c.evidence_type)));
  assert.ok(evaluate({ jobs: [scan(1)], auditValid: false }).flatMap((f) => f.control_details).every((c) => c.status === 'failing'), 'no record counts when the log was changed');

  for (const f of evaluate({ jobs: [scan(1)], findings: open })) {
    assert.equal(f.passing + f.failing + f.pending + f.not_assessed, f.controls, f.id);
  }
});

test('a control about fixes counts only what a new check confirmed', () => {
  const closed = (fix) => ({ jobs: [scan(1)], findings: [{ severity: 'high', status: 'resolved', fix }] });
  const confirmed = closed({ check: 'ishastra-http', job_id: 'asm_1' });
  const ids = ['NRB-CRG-143', 'NTA-2077-C56', 'PCI-11-4-4', 'SEBI-CSCRF'];
  const details = (records) => evaluate(records).flatMap((f) => f.control_details).filter((c) => ids.includes(c.id));
  assert.deepEqual(details(confirmed).map((c) => c.status), ids.map(() => 'passing'));
  for (const c of details(closed(null))) {
    assert.deepEqual([c.status, c.rationale], ['not_assessed', '1 finding(s) were reported as fixed, but no new check confirmed it.'], c.id);
  }
  const attested = (records) => evaluateControl(getControlById('NRB-CRG-143'), records, true);
  assert.equal(attested(confirmed).status, 'Attested');
  const mixed = { ...confirmed, findings: [...confirmed.findings, ...closed(null).findings] };
  assert.match(controlNeeds(attested(mixed)).join(), /reported as fixed/);
});

test('nothing counts as complete that IshAstra cannot see', () => {
  const everything = {
    jobs: [scan(1, { coverage: { ok: 3, total: 3, adapters: ['ishastra-http', 'ishastra-mobile', 'ishastra-openapi'].map((adapter) => ({ adapter, state: 'ok' })) } })],
    findings: [{ severity: 'high', status: 'resolved', fix: { check: 'ishastra-http', job_id: 'asm_1' } }],
    reviews: [{ status: 'verified', exploitability_notes: 'Checked.', updated_at: now }],
    bundles: [{ manifest: { job_id: 'asm_1', generated_at: new Date().toISOString() } }],
  };
  const outside = ['NTA-2077-C53', 'NTA-2077-C55'];
  const unproven = ALL_CONTROLS.map((c) => evaluateControl(c, everything, true)).filter((r) => r.status !== 'Attested');
  assert.deepEqual(unproven.map((r) => r.control_id), outside);
  for (const result of unproven) assert.match(controlNeeds(result).join(), /which IshAstra cannot see/);
  const open = evaluate(everything).flatMap((f) => f.control_details).filter((c) => c.status !== 'passing');
  assert.deepEqual(open.map((c) => c.id), [
    ...outside,
    'NCSP-11-9', 'NCSP-11-29', 'NCSP-11-33',
    'NCSC-GOV-A8', 'NCSC-GOV-A10', 'NCSC-GOV-A14', 'NCSC-GOV-C4', 'NCSC-GOV-C6',
    'BNM-RT-3Y', 'OJK-15D', 'OJK-10D', 'CERTIN-6H', 'PCI-11-3-2',
  ]);
  assert.ok(open.every((c) => c.rationale.startsWith('Needs evidence from outside IshAstra')));
});

test('every clause names the text it was read in, and has the same wording everywhere', () => {
  const clauses = new Map();
  for (const framework of COMPLIANCE_FRAMEWORKS) {
    assert.ok(framework.sources.length && framework.sources.every((s) => s.title && s.url.startsWith('https://')), framework.id);
    assert.ok(framework.controls.length, framework.id);
    for (const control of framework.controls) {
      assert.ok(!clauses.has(control.id), `${control.id} exists once`);
      clauses.set(control.id, control);
    }
  }
  for (const { id, clause, title, frequency } of ALL_CONTROLS) {
    assert.deepEqual({ clause, title, frequency }, (({ clause: c, title: t, frequency: f }) => ({ clause: c, title: t, frequency: f }))(clauses.get(id)), id);
  }
  const { packs, errors } = compliancePackCatalogue();
  assert.deepEqual([packs.map((p) => p.pack_id), errors], [['np_nrb_crg_2023', 'np_nta_byelaw_2077'], []]);
  for (const { pack_id } of packs) {
    const { pack } = loadCompliancePack(pack_id);
    for (const row of pack.clause_mapping) {
      assert.equal(row.clause, getControlById(row.id)?.clause, row.id);
      assert.equal(row.required_artifacts.join(', '), clauses.get(row.id).evidence_type, row.id);
    }
    assert.doesNotMatch(JSON.stringify(pack), /not read|fill in/i, pack_id);
  }
  assert.ok(!fs.existsSync('compliance_packs/np_nrb_sandbox'));
});

test('an unproven control always says what it still needs', () => {
  const workspaces = [{}, { jobs: [scan(1)] }, { jobs: [scan(1)], mfaEnabled: true, scopeAuthorized: true }];
  for (const auditValid of [true, false]) for (const records of workspaces) for (const control of ALL_CONTROLS) {
    const result = evaluateControl(control, records, auditValid);
    assert.equal(controlNeeds(result).length > 0, result.status === 'Unproven', control.id);
  }
});

const report = (overrides = {}) => buildExecutiveReportData({
  tenantId: 'acme', tenantTier: 'pro', jobsList: [], findingsList: [], assetsList: [], activeScope: null,
  platformSettings: { residency_region: 'nepal-onprem' }, scheduleSettings: null, dbActive: false,
  auditCheck: { valid: true, length: 4 }, lastAuditHash: 'abc', evaluatedFrameworks: [], mfaEnabled: false, version: '4.0.2',
  ...overrides,
});
const finding = (severity, title = severity) => ({ title, severity, status: 'open', asset: 'https://app.example.test/' });

test('the rating of a report follows from what was assessed and found', () => {
  const rating = (findingsList, jobsList = [scan(1)]) => report({ findingsList, jobsList }).posture.rating;
  assert.equal(rating([], []), 'Not assessed');
  assert.equal(rating([], [scan(1, { coverage: { ok: 0, total: 2, adapters: [] } })]), 'Not assessed');
  assert.equal(rating([]), 'Low risk');
  assert.equal(rating([finding('high')]), 'Elevated risk');
  assert.equal(rating([finding('critical')]), 'High risk');
  assert.equal(rating([finding('critical')], []), 'High risk', 'imported findings count');
  const closed = (extra) => ({ ...finding('critical'), status: 'resolved', ...extra });
  assert.equal(rating([closed({ fix: { check: 'ishastra-http' } })]), 'Low risk');
  assert.equal(rating([closed()]), 'High risk', 'nobody can improve the rating by writing "resolved"');
  assert.equal(rating([closed({ source_tool: 'nuclei' })]), 'Low risk', 'no check of IshAstra can confirm an imported finding');

  const narrow = scan(1, { target: 'https://b.example.test/', coverage: { ok: 1, total: 1, adapters: [{ adapter: 'ishastra-tcp', state: 'ok' }] } });
  assert.deepEqual([rating([], [narrow]), report({ jobsList: [narrow] }).posture.score], ['Not assessed', null], 'one open port says nothing about the website');
  const { posture, monitored_assets: [asset] } = report({
    jobsList: [narrow, scan(1)], assetsList: [{ asset: 'app.example.test' }, { asset: 'https://c.example.test' }],
    findingsList: [closed(), closed({ fix: {} }), { ...finding('low'), status: 'false_positive' }],
  });
  assert.deepEqual([posture.targets_assessed, posture.targets_total], [1, 3]);
  assert.deepEqual([posture.only_reported_fixed_count, posture.fixes_confirmed_count, posture.closed_by_hand_count], [1, 1, 1]);
  assert.deepEqual(asset.checks.map((c) => c.check), ['HTTP & Security Headers', 'Git & Config Exposure']);
});

test('the page, the report and the evidence bundle judge a control in the same way', () => {
  const checks = (...ids) => ({ ok: ids.length, total: ids.length, adapters: ids.map((adapter) => ({ adapter, state: 'ok' })) });
  const choices = {
    jobs: [[], [scan(1)], [scan(100)], [scan(1, { coverage: checks('ishastra-http', 'ishastra-mobile') })], [scan(1, { coverage: checks('ishastra-mobile', 'ishastra-openapi') })]],
    findings: [[], [finding('high')], [finding('low')], [{ ...finding('high'), status: 'resolved', fix: {} }], [{ ...finding('high'), status: 'resolved' }]],
    reviews: [[], [{ status: 'verified', exploitability_notes: 'Checked.', updated_at: now }]],
    bundles: [[], [{ manifest: { job_id: 'asm_1', generated_at: new Date().toISOString() } }]],
    auditValid: [true, false],
  };
  let workspaces = [{}];
  for (const [key, values] of Object.entries(choices)) workspaces = workspaces.flatMap((records) => values.map((value) => ({ ...records, [key]: value })));
  let complete = 0;
  for (const records of workspaces) {
    const passed = new Set(passing(records).map((c) => c.id));
    for (const control of ALL_CONTROLS) {
      const result = evaluateControl(control, records, records.auditValid);
      assert.equal(result.status === 'Attested', passed.has(control.id), `${control.id} ${JSON.stringify(records)}`);
      assert.equal(controlNeeds(result).length > 0, result.status === 'Unproven', control.id);
      complete += result.status === 'Attested';
    }
  }
  assert.ok(complete > 0);
});

test('the report shows the worst findings first and claims nothing it does not know', () => {
  const many = [...Array.from({ length: 30 }, () => finding('low')), finding('odd'), finding('critical', 'The worst')];
  const full = report({ findingsList: many, jobsList: [scan(1)] });
  assert.equal(full.top_findings[0].title, 'The worst');
  assert.equal(full.top_findings.length, 25);
  const [html, data] = renderExecutiveReportHtml(full).split('<script type="application/json" id="report-data">');
  assert.deepEqual(JSON.parse(data.split('</script>')[0]), JSON.parse(JSON.stringify(full)), 'the page carries the report that is on it');
  assert.match(html, /Showing 25 of 32 open findings/);
  assert.match(html, /Not signed/);
  assert.match(html, /not an audit opinion/);
  assert.doesNotMatch(html, /Lead Auditor|Certified Security Authority|SOV-AUDIT|certifies|AUTHENTICATED|CI\/CD Gate|Every scan|Sovereign|DOSSIER/i);

  const empty = renderExecutiveReportHtml(report());
  assert.match(empty, /No assessment has been completed yet\./);
  assert.doesNotMatch(empty, /class="score-num"/, 'no score without an assessment');
  assert.match(renderExecutiveReportHtml(report({ auditCheck: { valid: false, length: 3 } })), /audit log failed its integrity check/i);
});

test('a count in the summary of a report is not split over two lines', () => {
  assert.match(renderExecutiveReportHtml(report()), /\.summary dd \{[^}]*overflow-wrap: normal/);
});

async function addWorkspace(api, tenantId) {
  assert.equal((await api('POST', '/api/tenants', { tenant_id: tenantId, display_name: tenantId, tier: 'pro' })).status, 201);
  return { key: (await api('POST', '/api/auth/api-keys', { name: 'key', tenant_id: tenantId, role: 'approver' })).json.api_key };
}

test('statements of a workspace rest on its own records, also for the administrator', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const target = await startTarget(t);
  const acme = await addWorkspace(api, 'acme');
  const scope = { include: ['127.0.0.1'], allowed_ports: [target.port] };
  assert.equal((await api('POST', '/api/scope', scope, acme)).status, 200);
  const control = async (as) => (await api('GET', '/api/controls/NRB-CRG-145', undefined, as)).json.status;
  const passingCount = async (as) => (await api('GET', '/api/compliance/overview', undefined, as)).json.passing_count;
  assert.equal(await control(acme), 'Unproven');

  await api('POST', '/api/controls/attest', {}, acme);
  const { json: { token } } = await api('POST', '/api/controls/auditor/link', {}, acme);
  const job = (await api('POST', '/api/assess', { target: target.url }, acme)).json;
  const severe = job.findings.filter((f) => ['critical', 'high'].includes(f.severity)).map((f) => f.fingerprint);
  assert.ok(severe.length, 'the test server has no HTTPS');
  assert.equal(await control(acme), 'Unproven', 'the scan found something severe');
  await api('POST', '/api/findings/bulk', { fingerprints: severe, status: 'false_positive' }, acme);
  assert.equal(await control(acme), 'Attested');
  assert.equal(await control(), 'Unproven', 'the scan belongs to acme');
  assert.equal(await passingCount(), 0);
  assert.equal((await api('GET', `/api/controls/auditor/${token}`)).json.controls.find((c) => c.control_id === 'NRB-CRG-145').status, 'Attested');

  const drift = (await api('GET', '/api/drift', undefined, acme)).json;
  assert.ok(drift.alerts.some((a) => a.control_id === 'NRB-CRG-145' && a.type === 'drift_improved'), 'compared with the latest attestation');
  const { bundle: attested } = (await api('POST', '/api/controls/attest', {}, acme)).json;
  assert.deepEqual((await api('GET', '/api/drift', undefined, acme)).json.alerts, []);

  const [format, encoded] = attested.token.split('.');
  const { digest: _digest, ...payload } = JSON.parse(Buffer.from(encoded, 'base64url'));
  Object.assign(payload, { registry_version: 'nrbnta-2026.1' });
  Object.assign(payload.controls[0], { control_id: 'NRB-DIR-7-8-11', control_hash: '0'.repeat(64) });
  payload.controls[1].control_hash = '0'.repeat(64);
  const signedBy = (body) => {
    const text = Buffer.from(canonicalJson({ ...body, digest: crypto.createHash('sha256').update(canonicalJson(body)).digest('hex') })).toString('base64url');
    return `${format}.${text}.${crypto.createHmac('sha256', 'ishastra_hardening_bundle_key_2026').update(`${format}.${text}`).digest('base64url')}`;
  };
  const older = (await api('POST', '/api/controls/auditor/verify', { token: signedBy(payload) }, { key: null })).json;
  assert.equal(older.valid, true);
  assert.match(older.detail, /nrbnta-2026\.1.*wording has changed since/);
  const { json: newer } = await api('POST', '/api/controls/auditor/verify', { token: signedBy({ ...payload, registry_version: CONTROL_REGISTRY_VERSION }) }, { key: null });
  assert.equal(newer.valid, false, 'the definitions of this version are compared');

  assert.equal((await api('POST', '/api/evidence/generate', {})).status, 404, 'no assessment of the admin workspace');
  const bundle = (await api('POST', '/api/evidence/generate', { job_id: job.job_id ?? job.id })).json;
  assert.equal(bundle.tenant_id, 'acme');
  assert.deepEqual(JSON.parse(bundle.members['scope.json']).include, scope.include);

  await api('PATCH', '/api/tenants/acme', { status: 'suspended' });
  assert.equal((await api('GET', `/api/controls/auditor/${token}`, undefined, { key: null })).status, 403, 'a suspended workspace shows nothing');
});

test('the evidence check refuses everything that the signature does not cover', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] });
  await api('POST', '/api/assess', { target: 'https://app.example.test/' });
  const singapore = (await api('POST', '/api/evidence/generate', { framework_id: 'mas-trm' })).json.manifest;
  assert.deepEqual([singapore.framework_id, singapore.jurisdiction, singapore.regulator], ['mas-trm', 'Singapore', null]);
  assert.equal((await api('POST', '/api/evidence/generate', { framework_id: 'no-such-law' })).status, 404);
  const bundle = (await api('POST', '/api/evidence/generate', {})).json;
  const valid = async (candidate) => (await api('POST', '/api/evidence/verify', { bundle: candidate })).json.valid;
  assert.equal(await valid(bundle), true);
  assert.equal(await valid({ ...bundle, tenant_id: 'somebody-else' }), false);
  assert.equal(await valid({ ...bundle, members: { ...bundle.members, 'extra.json': '{}' } }), false);

  const { tenant_id: _tenant, ...oldManifest } = bundle.manifest;
  const sign = (manifest) => crypto.createHmac('sha256', 'ishastra_hardening_bundle_key_2026').update(canonicalJson(manifest)).digest('hex');
  assert.equal(await valid({ ...bundle, manifest: oldManifest, signature: sign(oldManifest) }), true);

  const { json: { id } } = await api('POST', '/api/ptaas/reviews', { reviewer: 'Asha' });
  const review = (await api('PATCH', `/api/ptaas/reviews/${id}`, { status: 'verified', exploitability_notes: 'Confirmed by hand.' })).json;
  const { reviewer, reviewer_credentials: credentials, status, exploitability_notes: notes, updated_at } = review;
  for (const members of [{}, { 'findings.json': '[]' }]) {
    const forged = { manifest: { id, reviewer, credentials, status, notes, updated_at }, members, signature: review.attestation_hash };
    assert.equal(await valid(forged), false, 'a review signature is not a bundle signature');
  }
});

test('a review is signed off with a result and can be reopened', async (t) => {
  const { api } = await boot(t);
  const review = (await api('POST', '/api/ptaas/reviews', { reviewer: 'Asha', status: 'verified' })).json;
  assert.equal(review.status, 'pending_review', 'a new review is never signed off');
  const patch = (body) => api('PATCH', `/api/ptaas/reviews/${review.id}`, body);
  assert.equal((await patch({ status: 'verified' })).status, 400);
  assert.equal((await patch({ status: 'done' })).status, 400);
  assert.equal((await patch({ status: 'verified', exploitability_notes: 'Confirmed by hand.' })).status, 200);
  for (let i = 0; i < 7; i += 1) {
    const reopened = await patch({ status: 'retest_requested' });
    assert.deepEqual([reopened.status, reopened.json.attestation_hash], [200, null]);
  }
});

test('incident drafts, passports and permits say what they are', async (t) => {
  const { api, baseUrl } = await boot(t);
  const { incident, report: draft } = (await api('POST', '/api/incidents', { title: 'Outage', regulator: 'NTA' })).json;
  const html = await (await fetch(`${baseUrl}/api/incidents/${incident.id}/report?format=html`, { headers: { Authorization: 'Bearer ishastra_hardening_admin_key_2026' } })).text();
  assert.match(html, /<h1>Incident report draft/);
  assert.match(html, /IshAstra does not send this/);
  assert.doesNotMatch(JSON.stringify(draft) + html, /NRB/);

  const signals = Object.fromEntries(['scope_authorized', 'recent_assessment', 'backup_dr_tested', 'patch_sla_ready', 'mfa_enabled', 'independent_review'].map((k) => [k, true]));
  const passport = (await api('POST', '/api/passports', { org_name: 'Vendor', domain: 'v.example.test', signals })).json;
  const shown = await (await fetch(`${baseUrl}/api/public/passport/${passport.id}`)).json();
  const met = (p) => Object.fromEntries(p.breakdown.map((b) => [b.checked_by, p.breakdown.filter((x) => x.checked_by === b.checked_by && x.met).length]));
  assert.deepEqual(met(shown), { IshAstra: 0, organization: 4 }, 'nobody can tick what IshAstra has to see itself');
  assert.equal(shown.tier, 'Partial');
  assert.match(shown.disclaimer, /the organization reported the others itself/);

  await api('POST', '/api/scope', { include: ['v.example.test'], allowed_ports: [443] });
  const refreshed = (await api('POST', `/api/passports/${passport.id}/refresh`, { signals: { recent_assessment: true } })).json;
  assert.deepEqual([refreshed.signals.scope_authorized, refreshed.signals.recent_assessment], [true, false]);
  const permit = (await api('POST', '/api/permits', { tester_name: 'Asha', hosts: ['v.example.test'], emergency_contact: 'soc@example.test' })).json;
  await api('POST', `/api/permits/${permit.id}/revoke`, {});
  assert.match((await api('POST', '/api/permits/verify', { token: permit.token })).json.reason, /^REVOKED: This permit was revoked by the organization that issued it/);
});

test('a finding follows its review when the review is signed off and reopened', async (t) => {
  const { api } = await boot(t);
  const content = { 'template-id': 'panel', info: { name: 'Exposed panel', severity: 'high' }, 'matched-at': 'https://p.example.test/' };
  const [{ fingerprint }] = (await api('POST', '/api/imports/findings', { format: 'nuclei', content })).json.items;
  const review = (await api('POST', '/api/ptaas/reviews', { finding_fingerprint: fingerprint, reviewer: 'A. Auditor' })).json;
  const finding = async () => (await api('GET', `/api/findings/${fingerprint}`)).json;
  const update = (body) => api('PATCH', `/api/ptaas/reviews/${review.id}`, body);

  assert.equal((await update({ status: 'false_positive', exploitability_notes: 'Not reachable.' })).status, 200);
  assert.equal((await finding()).status, 'false_positive');
  assert.equal((await update({ status: 'retest_requested' })).status, 200);
  assert.deepEqual([(await finding()).status, (await finding()).verification], ['open', 'human_retest_requested']);
});
