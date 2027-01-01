import crypto from 'node:crypto';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';
import { escapeHtml } from '../public/js/dom.js';
import { ADAPTER_LIST, DEFAULT_PROFILE } from './adapters.js';
import { isUsableAssessment } from './compliance.js';
import { canonicalTarget, isOpenFinding } from './findings.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const LISTED_FINDINGS = 25;
const BASELINE = ['ishastra-http', 'ishastra-git-exposure'];
const CHECK_NAMES = new Map(ADAPTER_LIST.map((adapter) => [adapter.id, adapter.name]));

const severityOf = (finding) => {
  const severity = String(finding.severity || '').toLowerCase();
  return SEVERITIES.includes(severity) ? severity : 'info';
};
const toIso = (epoch) => (epoch ? new Date(epoch * 1000).toISOString() : null);

const isOnlyReportedFixed = (f) => f.status === 'resolved' && !f.fix && !f.source_tool;

export function computeExecutiveScore(findingsList) {
  const penalty = { critical: 15, high: 8, medium: 4, low: 1, info: 0 };
  const open = findingsList.filter((f) => isOpenFinding(f) || isOnlyReportedFixed(f)).map(severityOf);
  const score = 100 - open.reduce((sum, severity) => sum + penalty[severity], 0);
  const limit = open.includes('critical') ? 49 : open.includes('high') ? 69 : 100;
  return Math.max(10, Math.min(limit, score));
}

function rate(score, assessed) {
  if (score < 50) return ['High risk', '#dc2626'];
  if (score < 70) return ['Elevated risk', '#c2410c'];
  if (!assessed) return ['Not assessed', '#64748b'];
  if (score < 85) return ['Moderate risk', '#1d4ed8'];
  return ['Low risk', '#15803d'];
}

const finishedAt = (job) => job.finished_at ?? job.created_at;

function lastChecks(assessments) {
  const byTarget = new Map();
  for (const job of assessments.toSorted((a, b) => finishedAt(a) - finishedAt(b))) {
    const place = canonicalTarget(job.target);
    const checks = byTarget.get(place) ?? byTarget.set(place, new Map()).get(place);
    for (const run of job.coverage.adapters ?? []) if (run.state === 'ok') checks.set(run.adapter, finishedAt(job));
  }
  return byTarget;
}

export function buildExecutiveReportData({
  tenantId,
  workspaceName = tenantId,
  tenantTier,
  jobsList,
  findingsList,
  assetsList,
  activeScope,
  platformSettings,
  scheduleSettings,
  dbActive,
  auditCheck,
  lastAuditHash,
  evaluatedFrameworks,
  mfaEnabled,
  version,
  signFn,
}) {
  const generatedIso = new Date().toISOString();
  const openFindings = findingsList.filter(isOpenFinding)
    .sort((a, b) => SEVERITIES.indexOf(severityOf(a)) - SEVERITIES.indexOf(severityOf(b)));
  const severityCounts = Object.fromEntries(SEVERITIES.map((s) => [s, openFindings.filter((f) => severityOf(f) === s).length]));

  const assessments = jobsList.filter(isUsableAssessment);
  const lastAssessment = Math.max(0, ...assessments.map(finishedAt));
  const checksByTarget = lastChecks(assessments);
  const targets = new Set([...checksByTarget.keys(), ...assetsList.map((a) => canonicalTarget(a.asset))]);
  const testedFor = (id) => [...checksByTarget.values()].filter((checks) => checks.has(id)).length;
  const targetsAssessed = [...checksByTarget.values()].filter((checks) => BASELINE.every((id) => checks.has(id))).length;
  const score = computeExecutiveScore(findingsList);
  const [rating, ratingColor] = rate(score, targetsAssessed > 0);
  const resolved = findingsList.filter((f) => f.status === 'resolved');

  const reportPayload = {
    report_id: `ISHASTRA-AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    generated_at: generatedIso,
    bs_date_en: formatBikramSambat(new Date(generatedIso), 'en'),
    bs_date_ne: formatBikramSambat(new Date(generatedIso), 'ne'),
    version,
    tenant_id: tenantId,
    workspace: workspaceName,
    tenant_tier: tenantTier,
    classification: 'Confidential',
    posture: {
      score: rating === 'Not assessed' ? null : score,
      rating,
      rating_color: ratingColor,
      last_assessment_at: toIso(lastAssessment),
      open_findings_count: openFindings.length,
      resolved_findings_count: resolved.length,
      fixes_confirmed_count: resolved.filter((f) => f.fix).length,
      only_reported_fixed_count: resolved.filter(isOnlyReportedFixed).length,
      closed_by_hand_count: findingsList.filter((f) => f.status === 'false_positive' || (f.status === 'resolved' && !f.fix && f.source_tool)).length,
      targets_assessed: targetsAssessed,
      targets_tested_for_injection: testedFor('ishastra-active-probe'),
      targets_tested_for_open_access: testedFor('ishastra-authz'),
      targets_compared_with_two_accounts: testedFor('ishastra-account-access'),
      targets_total: targets.size,
      total_findings_evaluated: findingsList.length,
      severities: severityCounts,
    },
    cryptographic_integrity: {
      valid: auditCheck.valid,
      checked_at: auditCheck.checked_at ?? generatedIso,
      chain_length: auditCheck.length || 0,
      head_hash: lastAuditHash || 'genesis',
      genesis_algorithm: 'Hash chain (SHA-256, or HMAC-SHA256 when a key is set)',
      tamper_evident: true,
      verdict: auditCheck.valid
        ? 'Every entry matches the hash chain.'
        : 'The audit log failed its integrity check. Do not rely on this report before the cause is known.',
    },
    sovereign_infrastructure: {
      storage_engine: dbActive ? 'PostgreSQL' : 'In-memory (development only)',
      residency_region: platformSettings?.residency_region || 'nepal-onprem',
      cloud_persistence_active: Boolean(dbActive),
      mfa_enabled: Boolean(mfaEnabled),
    },
    continuous_posture: {
      schedule_enabled: Boolean(scheduleSettings?.enabled),
      frequency: scheduleSettings?.frequency || 'daily',
      profile: scheduleSettings?.profile || DEFAULT_PROFILE,
      last_run_at: toIso(scheduleSettings?.last_run_at),
      next_run_at: toIso(scheduleSettings?.next_run_at),
    },
    scope: {
      include: activeScope?.include || [],
      exclude: activeScope?.exclude || [],
      allowed_ports: activeScope?.allowed_ports || [80, 443],
      program: activeScope?.program || null,
      authorized_by: activeScope?.authorized_by || null,
      authorization_ref: activeScope?.authorization_ref || null,
      expires_at: activeScope?.expires_at || null,
    },
    monitored_assets: assetsList.map((a) => ({
      asset: a.asset,
      asset_type: a.asset_type || 'web',
      criticality: a.criticality || 'medium',
      finding_count: a.finding_count || 0,
      open_finding_count: a.open_finding_count || 0,
      last_seen: toIso(a.last_seen),
      checks: [...checksByTarget.get(canonicalTarget(a.asset)) ?? []].map(([id, at]) => ({ check: CHECK_NAMES.get(id) ?? id, completed_at: toIso(at) })),
    })),
    recent_jobs: jobsList.slice(-10).reverse().map((j) => ({
      id: j.id,
      target: j.target,
      profile: j.profile,
      state: j.state,
      trigger: j.trigger || 'manual',
      findings_count: (j.findings || []).length,
      created_at: toIso(j.created_at),
    })),
    top_findings: openFindings.slice(0, LISTED_FINDINGS).map((f) => ({
      fingerprint: f.fingerprint,
      title: f.title,
      severity: f.severity,
      category: f.category,
      cwe: f.cwe,
      asset: f.asset,
      status: f.status,
      remediation: f.remediation || null,
    })),
    framework_compliance: (evaluatedFrameworks || []).map((fw) => ({
      id: fw.id,
      name: fw.name,
      jurisdiction: fw.jurisdiction,
      sources: fw.sources,
      controls: fw.controls,
      passing: fw.passing,
      failing: fw.failing,
      pending: fw.pending,
      not_assessed: fw.not_assessed,
      compliance_percentage: fw.controls ? Math.round((fw.passing / fw.controls) * 100) : 0,
    })),
  };

  const signature = typeof signFn === 'function' ? signFn(reportPayload) : null;
  return {
    ...reportPayload,
    signature: signature ? { hmac_sha256: signature, algorithm: 'HMAC-SHA256' } : null,
    signature_algorithm: 'HMAC-SHA256',
  };
}

const STYLE = `
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.5; color: #0f172a; background: #f1f5f9; padding: 24px 16px; }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }
    .sheet { max-width: 960px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: clamp(20px, 5vw, 48px); }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 24px; border-bottom: 2px solid #0f172a; padding-bottom: 20px; }
    .title { display: flex; gap: 12px; align-items: flex-start; }
    .title svg { flex: none; }
    h1 { font-size: 24px; line-height: 1.25; }
    h2 { font-size: 16px; }
    h3 { font-size: 14px; margin-bottom: 8px; }
    .muted { color: #475569; }
    dl { display: grid; grid-template-columns: auto 1fr; gap: 2px 12px; font-size: 13px; }
    dt { color: #475569; }
    dd { overflow-wrap: anywhere; }
    .warning { margin-top: 20px; padding: 12px 16px; border: 1px solid #dc2626; border-radius: 6px; background: #fef2f2; color: #991b1b; font-weight: 600; }
    .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 24px; margin-top: 24px; padding: 20px; border: 1px solid #e2e8f0; border-radius: 8px; background: #f8fafc; }
    .summary dd { overflow-wrap: normal; }
    .score-num { font-size: 48px; font-weight: 800; line-height: 1; }
    .rating { font-size: 18px; font-weight: 700; margin-top: 4px; }
    .counts { display: flex; flex-wrap: wrap; gap: 16px; list-style: none; margin-bottom: 8px; }
    .counts strong { display: block; font-size: 18px; }
    .section-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 16px; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #cbd5e1; }
    .table { overflow-x: auto; }
    dl + .table { margin-top: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 8px 10px; text-align: left; vertical-align: top; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; color: #475569; font-size: 12px; }
    .number { text-align: right; font-variant-numeric: tabular-nums; }
    .severity { display: inline-block; padding: 1px 8px; border: 1px solid; border-radius: 4px; font-size: 12px; font-weight: 700; text-transform: capitalize; }
    .critical { color: #991b1b; background: #fee2e2; } .high { color: #9a3412; background: #ffedd5; } .medium { color: #92400e; background: #fef3c7; }
    .low { color: #166534; background: #dcfce7; } .info { color: #075985; background: #e0f2fe; }
    footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #cbd5e1; font-size: 12px; }
    footer p + p { margin-top: 8px; }
    @media print {
      body { background: #fff; padding: 0; }
      .sheet { border: 0; padding: 0; max-width: none; }
      .table { overflow: visible; }
      tr, .summary { break-inside: avoid; }
      thead { display: table-header-group; }
      * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
      .pdf-hint { display: none; }
    }
    @page { margin: 16mm; }
    .pdf-hint { margin: 0 0 20px; padding: 8px 12px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; color: #475569; }`;

export function renderExecutiveReportHtml(report) {
  const { posture, cryptographic_integrity: integrity, sovereign_infrastructure: infrastructure, continuous_posture: schedule, scope } = report;
  const assessed = posture.rating !== 'Not assessed';
  const count = (value) => Number(value) || 0;
  const list = (values, empty) => (values.length ? escapeHtml(values.join(', ')) : empty);
  const day = (iso) => escapeHtml(String(iso).slice(0, 10));

  const findingRows = report.top_findings.map((f, i) => `
          <tr>
            <td class="number">${i + 1}</td>
            <td>${escapeHtml(f.title)}</td>
            <td><span class="severity ${severityOf(f)}">${escapeHtml(f.severity || 'info')}</span></td>
            <td><code>${escapeHtml(f.asset)}</code></td>
            <td><code>${escapeHtml(f.cwe) || '—'}</code></td>
            <td>${escapeHtml(f.remediation || '—')}</td>
          </tr>`).join('');
  const frameworkRows = report.framework_compliance.map((fw) => `
          <tr>
            <td>${escapeHtml(fw.name)}${fw.sources.map((s) => `<br><a href="${escapeHtml(s.url)}">${escapeHtml(s.title)}</a>`).join('')}</td>
            <td>${escapeHtml(fw.jurisdiction)}</td>
            ${[fw.controls, fw.passing, fw.failing, fw.pending, fw.not_assessed].map((n) => `<td class="number">${count(n)}</td>`).join('')}
          </tr>`).join('');
  const assetRows = report.monitored_assets.map((a) => `
          <tr>
            <td><code>${escapeHtml(a.asset)}</code></td>
            <td>${a.checks.map((c) => `${escapeHtml(c.check)}, ${day(c.completed_at)}`).join('<br>') || 'Not checked yet'}</td>
            <td class="number">${count(a.open_finding_count)}</td>
          </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Executive Security Report ${escapeHtml(report.report_id)}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>${STYLE}
  </style>
</head>
<body>
  <main class="sheet">
    <p class="pdf-hint">To save as PDF, open your browser's print dialog (Ctrl/Cmd-P) and choose "Save as PDF".</p>
    <header>
      <div class="title">
        <svg viewBox="0 0 64 64" role="img" aria-label="IshAstra" width="44" height="44"><path fill="#1A1714" d="M30.1 2.7Q32 1.9 33.9 2.7L54.9 11.2Q58 12.5 58 15.8V31C58 46 47.5 56.4 33.8 61.7Q32 62.4 30.2 61.7C16.5 56.4 6 46 6 31V15.8Q6 12.5 9.1 11.2Z"/><path fill="#FFFDF9" d="M31.11 11.51Q32 9.5 32.89 11.51L48.11 45.79Q49 47.8 46.89 47.18L33.53 43.25Q32 42.8 30.47 43.25L17.11 47.18Q15 47.8 15.89 45.79Z"/><path fill="#B45309" d="M24.58 26.23L28 29.65L36.96 20.69L40.01 27.54L28 39.55L21.53 33.08Z"/></svg>
        <div>
          <h1>Executive Security Report</h1>
          <p class="muted">Assessment findings, scope and control mapping</p>
        </div>
      </div>
      <dl>
        <dt>Report</dt><dd class="mono">${escapeHtml(report.report_id)}</dd>
        <dt>Date</dt><dd>${day(report.generated_at)}${report.bs_date_en ? ` (${escapeHtml(report.bs_date_en)})` : ''}</dd>
        <dt>Workspace</dt><dd>${escapeHtml(report.workspace)}</dd>
        <dt>Classification</dt><dd>${escapeHtml(report.classification)}</dd>
      </dl>
    </header>
    ${integrity.valid ? '' : `<p class="warning">${escapeHtml(integrity.verdict)}</p>`}

    <section class="summary" aria-label="Summary">
      <div>
        ${assessed ? `<div class="score-num" style="color:${escapeHtml(posture.rating_color)}">${count(posture.score)}</div>
        <div class="muted">Posture Index, out of 100</div>` : ''}
        <div class="rating" style="color:${escapeHtml(posture.rating_color)}">${escapeHtml(posture.rating)}</div>
        <p class="muted">${posture.last_assessment_at ? `Last assessment: ${day(posture.last_assessment_at)}.
          Security headers and exposed files were checked on ${count(posture.targets_assessed)} of ${count(posture.targets_total)} target(s).${assessed ? '' : ' That is too little for a rating.'}
          Tested for injection: ${count(posture.targets_tested_for_injection)}, for admin pages and APIs open without a sign-in: ${count(posture.targets_tested_for_open_access)}, for access from one account to another: ${count(posture.targets_compared_with_two_accounts)}. The rating says nothing about what was not tested.` : 'No assessment has been completed yet.'}</p>
      </div>
      <div>
        <h3>Open findings</h3>
        <ul class="counts">${SEVERITIES.map((s) => `<li><strong>${count(posture.severities[s])}</strong> ${s[0].toUpperCase()}${s.slice(1)}</li>`).join('')}</ul>
        <dl>
          <dt>Open</dt><dd>${count(posture.open_findings_count)}</dd>
          <dt>Fixed, confirmed by a new check</dt><dd>${count(posture.fixes_confirmed_count)}</dd>
          <dt>Only reported as fixed (counts as open in the index)</dt><dd>${count(posture.only_reported_fixed_count)}</dd>
          <dt>Closed by a person (false positive or imported)</dt><dd>${count(posture.closed_by_hand_count)}</dd>
        </dl>
      </div>
      <div>
        <h3>Environment</h3>
        <dl>
          <dt>Storage</dt><dd>${escapeHtml(infrastructure.storage_engine)}</dd>
          <dt>Declared data region</dt><dd>${escapeHtml(infrastructure.residency_region)}</dd>
          <dt>Scheduled scans</dt><dd>${schedule.schedule_enabled ? escapeHtml(schedule.frequency) : 'off'}</dd>
          <dt>Workspace MFA</dt><dd>${infrastructure.mfa_enabled ? 'on' : 'off'}</dd>
        </dl>
      </div>
    </section>

    <div class="section-head">
      <h2>1. Open findings</h2>
      <span class="muted">${posture.open_findings_count ? `Showing ${report.top_findings.length} of ${count(posture.open_findings_count)} open findings` : ''}</span>
    </div>
    ${findingRows ? `<div class="table"><table>
        <thead><tr><th class="number">#</th><th>Finding</th><th>Severity</th><th>Target</th><th>CWE</th><th>Recommended fix</th></tr></thead>
        <tbody>${findingRows}
        </tbody>
      </table></div>` : `<p>${posture.last_assessment_at ? 'No open findings are recorded for this workspace.' : 'No assessment has been completed yet.'}</p>`}

    <div class="section-head">
      <h2>2. Scope and registered targets</h2>
      <span class="muted">${report.monitored_assets.length} target(s)</span>
    </div>
    <dl>
      <dt>Authorized</dt><dd class="mono">${list(scope.include, 'nothing')}</dd>
      <dt>Excluded</dt><dd class="mono">${list(scope.exclude, 'nothing')}</dd>
      <dt>Ports</dt><dd class="mono">${list(scope.allowed_ports, 'none')}</dd>
      <dt>Authorized by</dt><dd>${escapeHtml(scope.authorized_by || '—')}</dd>
      <dt>Authorization reference</dt><dd>${escapeHtml(scope.authorization_ref || '—')}</dd>
      <dt>Valid until</dt><dd>${scope.expires_at ? day(scope.expires_at) : 'No end date'}</dd>
    </dl>
    ${assetRows ? `<div class="table"><table>
        <thead><tr><th>Target</th><th>Checks that ran in full</th><th class="number">Open findings</th></tr></thead>
        <tbody>${assetRows}
        </tbody>
      </table></div>` : '<p>No targets are registered.</p>'}

    <div class="section-head">
      <h2>3. Informational control mapping</h2>
      <span class="muted">Not a compliance result</span>
    </div>
    <div class="table"><table>
        <thead><tr><th>Framework</th><th>Jurisdiction</th><th class="number">Controls</th><th class="number">Evidence complete</th><th class="number">Failing</th><th class="number">Waiting for sign-off</th><th class="number">Not assessed</th></tr></thead>
        <tbody>${frameworkRows}
        </tbody>
      </table></div>

    <div class="section-head">
      <h2>4. Audit log integrity</h2>
      <span>${integrity.valid ? 'Verified' : 'Failed'}</span>
    </div>
    <p>${escapeHtml(integrity.verdict)} Assessments and configuration changes are recorded in the audit log.</p>
    <dl>
      <dt>Entries checked</dt><dd>${count(integrity.chain_length)}, at ${escapeHtml(integrity.checked_at)}</dd>
      <dt>Method</dt><dd>${escapeHtml(integrity.genesis_algorithm)}</dd>
      <dt>Latest hash</dt><dd class="mono">${escapeHtml(integrity.head_hash)}</dd>
    </dl>

    <footer class="muted">
      <p>Generated automatically from records in this IshAstra workspace. It is not an audit opinion, a certification or a regulatory filing. Control mappings are informational and need review by a qualified auditor.</p>
      <p>Anybody can check the signed JSON file of this report on the page /verify of the installation that issued it.</p>
      <p>IshAstra ${escapeHtml(report.version)}, ${escapeHtml(report.generated_at)}. Signature (HMAC-SHA256): <span class="mono">${report.signature ? escapeHtml(report.signature.hmac_sha256) : 'Not signed'}</span></p>
    </footer>
  </main>
  <script type="application/json" id="report-data">${JSON.stringify(report).replaceAll('<', '\\u003c')}</script>
</body>
</html>`;
}
