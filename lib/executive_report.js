import crypto from 'node:crypto';
import { formatBikramSambat, isUsableAssessment } from './compliance.js';
import { isOpenFinding } from './findings.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const LISTED_FINDINGS = 25;

const severityOf = (finding) => {
  const severity = String(finding.severity || '').toLowerCase();
  return SEVERITIES.includes(severity) ? severity : 'info';
};
const toIso = (epoch) => (epoch ? new Date(epoch * 1000).toISOString() : null);

export function computeExecutiveScore(findingsList, mfaEnabled, auditValid) {
  const penalty = { critical: 15, high: 8, medium: 4, low: 1, info: 0 };
  let score = 100 - findingsList.filter(isOpenFinding).reduce((sum, f) => sum + penalty[severityOf(f)], 0);
  if (mfaEnabled) score += 3;
  if (auditValid) score += 2;
  return Math.max(10, Math.min(100, score));
}

function rate(score, counts, assessed) {
  if (!assessed) return ['Not assessed', '#64748b'];
  if (counts.critical || score < 50) return ['High risk', '#dc2626'];
  if (counts.high || score < 70) return ['Elevated risk', '#c2410c'];
  if (score < 85) return ['Moderate risk', '#1d4ed8'];
  return ['Low risk', '#15803d'];
}

export function buildExecutiveReportData({
  tenantId,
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
  const lastAssessment = Math.max(0, ...assessments.map((j) => j.finished_at ?? j.created_at));
  const score = computeExecutiveScore(findingsList, mfaEnabled, auditCheck.valid);
  const [rating, ratingColor] = rate(score, severityCounts, assessments.length > 0 || findingsList.length > 0);

  const reportPayload = {
    report_id: `ISHASTRA-AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    generated_at: generatedIso,
    bs_date_en: formatBikramSambat(generatedIso, 'en'),
    bs_date_ne: formatBikramSambat(generatedIso, 'ne'),
    version,
    tenant_id: tenantId,
    tenant_tier: tenantTier,
    classification: 'Confidential',
    posture: {
      score,
      rating,
      rating_color: ratingColor,
      last_assessment_at: toIso(lastAssessment),
      open_findings_count: openFindings.length,
      resolved_findings_count: findingsList.filter((f) => f.status === 'resolved').length,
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
      profile: scheduleSettings?.profile || 'quick-evidence',
      last_run_at: toIso(scheduleSettings?.last_run_at),
      next_run_at: toIso(scheduleSettings?.next_run_at),
    },
    scope: {
      include: activeScope?.include || [],
      exclude: activeScope?.exclude || [],
      allowed_ports: activeScope?.allowed_ports || [80, 443],
    },
    monitored_assets: assetsList.map((a) => ({
      asset: a.asset,
      asset_type: a.asset_type || 'web',
      criticality: a.criticality || 'medium',
      finding_count: a.finding_count || 0,
      open_finding_count: a.open_finding_count || 0,
      last_seen: toIso(a.last_seen),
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
    })),
    framework_compliance: (evaluatedFrameworks || []).map((fw) => ({
      id: fw.id,
      name: fw.name,
      jurisdiction: fw.jurisdiction,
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
    a, button { font: inherit; }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }
    .toolbar, .sheet { max-width: 960px; margin: 0 auto; }
    .toolbar { display: flex; justify-content: flex-end; gap: 12px; margin-bottom: 16px; }
    .button { display: inline-flex; align-items: center; min-height: 44px; padding: 0 16px; border: 1px solid #94a3b8; border-radius: 6px; background: #fff; color: #0f172a; font-weight: 600; text-decoration: none; cursor: pointer; }
    .button.primary { background: #0f172a; border-color: #0f172a; color: #fff; }
    .button:focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
    .sheet { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: clamp(20px, 5vw, 48px); }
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
    .score-num { font-size: 48px; font-weight: 800; line-height: 1; }
    .rating { font-size: 18px; font-weight: 700; margin-top: 4px; }
    .counts { display: flex; flex-wrap: wrap; gap: 16px; list-style: none; margin-bottom: 8px; }
    .counts strong { display: block; font-size: 18px; }
    .section-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 16px; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #cbd5e1; }
    .table { overflow-x: auto; }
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
      .toolbar { display: none; }
      .sheet { border: 0; padding: 0; max-width: none; }
      .table { overflow: visible; }
      tr, .summary { break-inside: avoid; }
      thead { display: table-header-group; }
      * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
    }`;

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
          </tr>`).join('');
  const frameworkRows = report.framework_compliance.map((fw) => `
          <tr>
            <td>${escapeHtml(fw.name)}</td>
            <td>${escapeHtml(fw.jurisdiction)}</td>
            ${[fw.controls, fw.passing, fw.failing, fw.pending, fw.not_assessed].map((n) => `<td class="number">${count(n)}</td>`).join('')}
          </tr>`).join('');
  const assetRows = report.monitored_assets.map((a) => `
          <tr>
            <td><code>${escapeHtml(a.asset)}</code></td>
            <td>${escapeHtml(a.asset_type)}</td>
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
  <div class="toolbar">
    <a href="/" class="button">Back to the dashboard</a>
    <button id="btn-exec-print" type="button" class="button primary">Print or save as PDF</button>
  </div>

  <main class="sheet">
    <header>
      <div class="title">
        <svg viewBox="0 0 28 28" fill="none" aria-hidden="true" width="40" height="40"><rect width="28" height="28" rx="6" fill="#0f172a"/><path d="M8.5 14.5L12.5 18.5L20 10" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <div>
          <h1>Executive Security Report</h1>
          <p class="muted">Assessment findings, scope and control mapping</p>
        </div>
      </div>
      <dl>
        <dt>Report</dt><dd class="mono">${escapeHtml(report.report_id)}</dd>
        <dt>Date</dt><dd>${day(report.generated_at)} (${escapeHtml(report.bs_date_en)}, approx.)</dd>
        <dt>Workspace</dt><dd>${escapeHtml(report.tenant_id)}</dd>
        <dt>Classification</dt><dd>${escapeHtml(report.classification)}</dd>
      </dl>
    </header>
    ${integrity.valid ? '' : `<p class="warning">${escapeHtml(integrity.verdict)}</p>`}

    <section class="summary" aria-label="Summary">
      <div>
        ${assessed ? `<div class="score-num" style="color:${escapeHtml(posture.rating_color)}">${count(posture.score)}</div>
        <div class="muted">Posture Index, out of 100</div>` : ''}
        <div class="rating" style="color:${escapeHtml(posture.rating_color)}">${escapeHtml(posture.rating)}</div>
        <p class="muted">${posture.last_assessment_at ? `Last assessment: ${day(posture.last_assessment_at)}` : 'No assessment has been completed yet.'}</p>
      </div>
      <div>
        <h3>Open findings</h3>
        <ul class="counts">${SEVERITIES.map((s) => `<li><strong>${count(posture.severities[s])}</strong> ${s[0].toUpperCase()}${s.slice(1)}</li>`).join('')}</ul>
        <p class="muted">${count(posture.open_findings_count)} open, ${count(posture.resolved_findings_count)} resolved</p>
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
        <thead><tr><th class="number">#</th><th>Finding</th><th>Severity</th><th>Target</th><th>CWE</th></tr></thead>
        <tbody>${findingRows}
        </tbody>
      </table></div>` : `<p>${assessed ? 'No open findings are recorded for this workspace.' : 'No assessment has been completed yet.'}</p>`}

    <div class="section-head">
      <h2>2. Scope and registered targets</h2>
      <span class="muted">${report.monitored_assets.length} target(s)</span>
    </div>
    <dl>
      <dt>Authorized</dt><dd class="mono">${list(scope.include, 'nothing')}</dd>
      <dt>Excluded</dt><dd class="mono">${list(scope.exclude, 'nothing')}</dd>
      <dt>Ports</dt><dd class="mono">${list(scope.allowed_ports, 'none')}</dd>
    </dl>
    ${assetRows ? `<div class="table"><table>
        <thead><tr><th>Target</th><th>Type</th><th class="number">Open findings</th></tr></thead>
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
      <p>IshAstra ${escapeHtml(report.version)}, ${escapeHtml(report.generated_at)}. Signature (HMAC-SHA256): <span class="mono">${report.signature ? escapeHtml(report.signature.hmac_sha256) : 'Not signed'}</span></p>
    </footer>
  </main>

  <script src="/static/executive-report.js"></script>
</body>
</html>`;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
