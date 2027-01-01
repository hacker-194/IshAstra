import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ADAPTER_LIST,
  DEFAULT_PROFILE,
  PROFILE_TIME_BUDGETS,
  PROFILES,
  buildCiSummary,
  buildSarifReport,
  checksOf,
  describeUntested,
  evaluateAdapterRuns,
  evaluateCiGate,
  findingsFromProbe,
} from '../lib/adapters.js';

test('Every declared profile maps strictly to registered adapters with explicit time budgets', () => {
  const registered = new Set(ADAPTER_LIST.map((a) => a.id));
  for (const [profile, adapters] of Object.entries(PROFILES)) {
    assert.ok(Array.isArray(adapters) && adapters.length > 0, `Profile ${profile} must include adapters`);
    assert.ok(Number(PROFILE_TIME_BUDGETS[profile]) > 0, `Profile ${profile} must define positive time_budget_s`);
    for (const adapterId of adapters) {
      assert.ok(registered.has(adapterId), `Profile ${profile} references unknown adapter ${adapterId}`);
    }
  }
});

test('The default profile runs every built-in web and API check, and a smaller one says what it leaves out', () => {
  const builtIn = ADAPTER_LIST.filter((a) => a.kind === 'builtin').map((a) => a.id);
  const onlyElsewhere = ['ishastra-mobile', 'ishastra-tcp', 'ishastra-account-access'];
  assert.deepEqual(PROFILES[DEFAULT_PROFILE].toSorted(), builtIn.filter((id) => !onlyElsewhere.includes(id)).sort());
  for (const id of ['ishastra-authz', 'ishastra-account-access']) {
    const order = checksOf(DEFAULT_PROFILE, true);
    assert.ok(order.indexOf(id) > order.indexOf('ishastra-crawl') && order.indexOf(id) > order.indexOf('ishastra-openapi'), `${id} uses the addresses that both find`);
  }
  assert.ok(['api-deep', 'api-full'].every((profile) => PROFILES[profile].includes('ishastra-secrets')));

  assert.equal(describeUntested(DEFAULT_PROFILE), '');
  assert.match(describeUntested('quick-evidence'), /Not tested .*XSS and SQL injection.*access control/);
  const passed = { state: 'completed', findings: [], coverage: { ok: 2, total: 2, adapters: [] }, profile: 'quick-evidence' };
  assert.match(evaluateCiGate(passed).reason, /Not tested .*injection/);
});

test('evaluateAdapterRuns reports unavailable adapters honestly and never fakes clean runs or timings', () => {
  const quick = evaluateAdapterRuns('quick-evidence');
  assert.equal(quick.okCount, 0);
  assert.equal(quick.totalCount, 2);
  assert.equal(quick.hasUnavailable, true);
  const http = quick.runs.find((r) => r.adapter === 'ishastra-http');
  assert.equal(http?.state, 'not_run');
  assert.equal(http?.elapsed_ms, 0);
  const challenge = evaluateAdapterRuns('quick-evidence', {
    mode: 'challenge_blocked',
    status_code: 403,
    elapsed_ms: 42,
    challenge: { provider: 'Vercel' },
  });
  const challengeHttp = challenge.runs.find((r) => r.adapter === 'ishastra-http');
  assert.equal(challengeHttp?.state, 'blocked');
  assert.match(challengeHttp?.detail || '', /Anti-bot challenge/);
  const gitExposure = quick.runs.find((r) => r.adapter === 'ishastra-git-exposure');
  assert.equal(gitExposure?.state, 'not_run');
  assert.equal(gitExposure?.elapsed_ms, 0);

  const withProbe = evaluateAdapterRuns('quick-evidence', {
    mode: 'live_checked',
    status_code: 200,
    elapsed_ms: 123,
    headers_score: 75,
  });
  assert.equal(withProbe.okCount, 1);
  assert.equal(withProbe.hasUnavailable, true);

  const deep = evaluateAdapterRuns('web-full');
  assert.equal(deep.hasUnavailable, true);
  assert.ok(deep.okCount < deep.totalCount);
  const nuclei = deep.runs.find((r) => r.adapter === 'nuclei');
  assert.equal(nuclei?.state, 'unavailable');
  assert.equal(nuclei?.elapsed_ms, 0);

  const withScan = evaluateAdapterRuns('web-full', null, ADAPTER_LIST, {
    nuclei: { state: 'ok', elapsed_ms: 1234, detail: 'nuclei completed with 1 match.' },
  });
  const nucleiScanned = withScan.runs.find((r) => r.adapter === 'nuclei');
  assert.equal(nucleiScanned?.state, 'ok');
  assert.equal(nucleiScanned?.elapsed_ms, 1234);

  assert.throws(() => evaluateAdapterRuns('does-not-exist'), /Unknown assessment profile/);
});

test('findingsFromProbe reports what the probe saw and nothing else', () => {
  const insecureProbe = {
    mode: 'live_checked',
    target: 'http://portal.example.com',
    https_ok: false,
    status_code: 200,
    headers_score: 0,
    headers: {},
  };
  const insecureFindings = findingsFromProbe(insecureProbe);
  assert.ok(insecureFindings.some((f) => f.severity === 'high' && f.cwe === 'CWE-319'));
  assert.ok(insecureFindings.some((f) => f.title.includes('Content-Security-Policy')));

  const hardenedProbe = {
    mode: 'live_checked',
    target: 'https://portal.example.com',
    https_ok: true,
    status_code: 200,
    headers_score: 100,
    headers: {
      strict_transport_security: 'max-age=31536000',
      content_security_policy: "default-src 'self'",
      x_frame_options: 'DENY',
      x_content_type_options: 'nosniff',
      referrer_policy: 'strict-origin-when-cross-origin',
    },
  };
  assert.deepEqual(findingsFromProbe(hardenedProbe), [], 'a good result is no finding');
  assert.deepEqual(findingsFromProbe({ mode: 'challenge_blocked', reason: 'Vercel anti-bot challenge detected (HTTP 403).' }), []);
  assert.deepEqual(findingsFromProbe({ mode: 'unreachable', reason: 'No answer.' }), [], 'what was not checked is no finding');
  assert.deepEqual(findingsFromProbe(null), []);
});

test('findingsFromProbe reports weak CSP and HSTS policies, not only missing headers', () => {
  const weakProbe = {
    mode: 'live_checked',
    target: 'https://portal.example.com',
    https_ok: true,
    status_code: 200,
    headers_score: 100,
    headers: {
      strict_transport_security: 'max-age=300',
      content_security_policy: "default-src 'self'; script-src 'unsafe-inline'",
      x_frame_options: 'SAMEORIGIN',
      x_content_type_options: 'nosniff',
      referrer_policy: 'unsafe-url',
      hsts_max_age: 300,
      hsts_include_subdomains: false,
      content_security_policy_report_only_value: '',
      csp_has_script_src: true,
      csp_has_default_src: true,
      csp_has_frame_ancestors: false,
      csp_allows_unsafe_inline: true,
      csp_allows_unsafe_eval: false,
      csp_allows_wildcard: false,
      referrer_policy_value: 'unsafe-url',
      x_frame_options_value: 'SAMEORIGIN',
    },
  };
  const findings = findingsFromProbe(weakProbe);
  assert.ok(findings.some((f) => f.title.includes('HSTS max-age Is Too Short')));
  assert.ok(findings.some((f) => f.title.includes('CSP Allows Unsafe Inline Scripts')));
  assert.ok(findings.some((f) => f.title.includes('Weak Referrer-Policy')));
  assert.ok(findings.some((f) => f.title.includes('CSP Allows Unsafe Inline Scripts')));
  assert.ok(findings.every((f) => f.verification === 'live_http_probe'));
});

test('SARIF 2.1.0 builder and CI gate summary align with finding severity levels', () => {
  const job = {
    id: 'job_test123',
    target: 'https://app.example.com',
    profile: 'api',
    sarif_url: '/api/assess/job_test123/sarif',
    state: 'completed',
    coverage: { ok: 3, total: 3 },
    findings: [
      { title: 'TLS Weak Cipher', severity: 'high', cwe: 'CWE-326', evidence: 'TLS 1.0 accepted' },
      { title: 'Missing CSP', severity: 'medium', cwe: 'CWE-693', evidence: 'Header absent' },
    ],
  };

  const sarif = buildSarifReport(job, '4.0.2');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'IshAstra');
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].level, 'error');
  assert.equal(sarif.runs[0].results[1].level, 'warning');

  const failSummary = buildCiSummary(job);
  assert.equal(failSummary.ci_gate, 'fail');
  assert.equal(failSummary.counts.high, 1);

  const passSummary = buildCiSummary({ ...job, findings: [job.findings[1]] });
  assert.equal(passSummary.ci_gate, 'pass');
  for (const change of [{ state: 'running' }, { state: 'cancelled' }, { coverage: { ok: 0, total: 3 } }]) {
    assert.equal(buildCiSummary({ ...job, findings: [], ...change }).ci_gate, 'inconclusive', JSON.stringify(change));
  }
});

test('the CI gate passes only when every check that could run gave a full result', () => {
  const gate = (runs, findings = []) => {
    const adapters = Object.entries(runs).map(([adapter, run]) => ({ adapter, ...(typeof run === 'string' ? { state: run } : run) }));
    const ok = adapters.filter((run) => run.state === 'ok').length;
    return evaluateCiGate({ state: 'partial', findings, coverage: { ok, total: adapters.length, adapters } });
  };
  for (const state of ['unreachable', 'incomplete', 'timeout', 'error', 'blocked', 'not_run']) {
    const { verdict, reason } = gate({ 'ishastra-http': 'ok', 'ishastra-crawl': state });
    assert.equal(verdict, 'inconclusive', state);
    assert.match(reason, new RegExp(`ishastra-crawl \\(${state}\\)`), 'the reason names the check');
  }
  assert.equal(gate({ 'ishastra-http': 'ok', nikto: 'unavailable', sqlmap: 'skipped' }).verdict, 'pass', 'not installed, or nothing to test');
  assert.equal(gate({ 'ishastra-http': 'ok', 'ishastra-active-probe': { state: 'incomplete', capped: true } }).verdict, 'pass', 'everything within the limit of the check was tested');
  assert.equal(gate({ 'ishastra-http': 'ok', 'ishastra-crawl': 'error' }, [{ severity: 'high' }]).verdict, 'fail', 'a finding still fails the gate');
});
