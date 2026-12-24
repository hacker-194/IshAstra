// What reports, controls and evidence checks say must follow from the records of that workspace.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalJson } from '../lib/audit_chain.js';
import { COMPLIANCE_FRAMEWORKS, evaluateFrameworkCoverage } from '../lib/compliance.js';
import { buildExecutiveReportData, renderExecutiveReportHtml } from '../lib/executive_report.js';
import { ALL_CONTROLS, controlNeeds, evaluateControl } from '../lib/regulatory_controls.js';
import { boot, startTarget } from './helpers/server.js';

const DAY = 86400;
const now = Math.floor(Date.now() / 1000);
const scan = (ageDays, extra = {}) => ({
  id: 'asm_1', target: 'https://app.example.test/', state: 'completed', finished_at: now - ageDays * DAY, findings: [],
  coverage: { ok: 2, total: 2, adapters: [{ adapter: 'ishastra-http', state: 'ok' }] },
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
  for (const id of ['NTA-2077-C53', 'NTA-2077-C55', 'OJK-RES', 'CERTIN-6H', 'BNM-RT-3Y', 'VN-116-AUTH', 'SOC2-CC6-1']) {
    assert.ok(!good.includes(id), `${id} needs more than a scan`);
  }
  const open = [{ severity: 'critical', status: 'open' }];
  assert.ok(!passing({ jobs: [scan(1)], findings: open }).some((c) => /assessment_job|sarif|retest|findings/.test(c.evidence_type)));
  assert.ok(evaluate({ jobs: [scan(1)], auditValid: false }).flatMap((f) => f.control_details).every((c) => !c.evidence_type.includes('audit_chain') || c.status === 'failing'));

  for (const f of evaluate({ jobs: [scan(1)], findings: open })) {
    assert.equal(f.passing + f.failing + f.pending + f.not_assessed, f.controls, f.id);
  }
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
  assert.equal(rating([{ ...finding('critical'), status: 'resolved' }]), 'Low risk');
});

test('the report shows the worst findings first and claims nothing it does not know', () => {
  const many = [...Array.from({ length: 30 }, () => finding('low')), finding('odd'), finding('critical', 'The worst')];
  const full = report({ findingsList: many, jobsList: [scan(1)] });
  assert.equal(full.top_findings[0].title, 'The worst');
  assert.equal(full.top_findings.length, 25);
  const html = renderExecutiveReportHtml(full);
  assert.match(html, /Showing 25 of 32 open findings/);
  assert.match(html, /Not signed/);
  assert.match(html, /not an audit opinion/);
  assert.doesNotMatch(html, /Lead Auditor|Certified Security Authority|SOV-AUDIT|certifies|AUTHENTICATED|CI\/CD Gate|Every scan|Sovereign|DOSSIER/i);

  const empty = renderExecutiveReportHtml(report());
  assert.match(empty, /No assessment has been completed yet\./);
  assert.doesNotMatch(empty, /class="score-num"/, 'no score without an assessment');
  assert.match(renderExecutiveReportHtml(report({ auditCheck: { valid: false, length: 3 } })), /audit log failed its integrity check/i);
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
  assert.equal(await control(acme), 'Attested');
  assert.equal(await control(), 'Unproven', 'the scan belongs to acme');
  assert.equal(await passingCount(), 0);
  assert.equal((await api('GET', `/api/controls/auditor/${token}`)).json.controls.find((c) => c.control_id === 'NRB-CRG-145').status, 'Attested');

  const drift = (await api('GET', '/api/drift', undefined, acme)).json;
  assert.ok(drift.alerts.some((a) => a.control_id === 'NRB-CRG-145' && a.type === 'drift_improved'), 'compared with the latest attestation');
  await api('POST', '/api/controls/attest', {}, acme);
  assert.deepEqual((await api('GET', '/api/drift', undefined, acme)).json.alerts, []);

  assert.equal((await api('POST', '/api/evidence/generate', {})).status, 404, 'no assessment of the admin workspace');
  const bundle = (await api('POST', '/api/evidence/generate', { job_id: job.job_id ?? job.id })).json;
  assert.equal(bundle.tenant_id, 'acme');
  assert.deepEqual(JSON.parse(bundle.members['scope.json']).include, scope.include);
});

test('the evidence check refuses everything that the signature does not cover', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] });
  await api('POST', '/api/assess', { target: 'https://app.example.test/' });
  const bundle = (await api('POST', '/api/evidence/generate', {})).json;
  const valid = async (candidate) => (await api('POST', '/api/evidence/verify', { bundle: candidate })).json.valid;
  assert.equal(await valid(bundle), true);
  assert.equal(await valid({ ...bundle, tenant_id: 'somebody-else' }), false);
  assert.equal(await valid({ ...bundle, members: { ...bundle.members, 'extra.json': '{}' } }), false);

  const { tenant_id: _tenant, ...oldManifest } = bundle.manifest; // as written before the workspace was signed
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
  assert.doesNotMatch(JSON.stringify(draft.routing_reason) + html.replaceAll(draft.report_id, ''), /NRB/);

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
