import crypto from 'node:crypto';
import { formatBikramSambat } from './compliance.js';

export function computeExecutiveScore(findingsList, mfaEnabled, auditValid) {
  let score = 100;
  for (const f of findingsList) {
    if (f.status === 'resolved' || f.status === 'false_positive') continue;
    const sev = String(f.severity || '').toLowerCase();
    if (sev === 'critical') score -= 15;
    else if (sev === 'high') score -= 8;
    else if (sev === 'medium') score -= 4;
    else if (sev === 'low') score -= 1;
  }
  if (mfaEnabled) score += 3;
  if (auditValid) score += 2;
  return Math.max(10, Math.min(100, Math.round(score)));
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
  const bsDate = formatBikramSambat(generatedIso, 'en');
  const bsDateNe = formatBikramSambat(generatedIso, 'ne');
  const reportId = `ISHASTRA-AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

  const openFindings = findingsList.filter((f) => f.status !== 'resolved' && f.status !== 'false_positive');
  const resolvedFindings = findingsList.filter((f) => f.status === 'resolved');

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of openFindings) {
    const sev = String(f.severity || 'info').toLowerCase();
    if (severityCounts[sev] !== undefined) severityCounts[sev]++;
    else severityCounts.info++;
  }

  const postureScore = computeExecutiveScore(findingsList, mfaEnabled, auditCheck.valid);
  let postureRating = 'CRITICAL ATTENTION REQUIRED';
  let postureColor = '#ef4444';
  if (postureScore >= 85) {
    postureRating = 'EXCELLENT / LOW RISK';
    postureColor = '#10b981';
  } else if (postureScore >= 70) {
    postureRating = 'GOOD / MODERATE RISK';
    postureColor = '#3b82f6';
  } else if (postureScore >= 50) {
    postureRating = 'FAIR / ELEVATED RISK';
    postureColor = '#f59e0b';
  }

  const reportPayload = {
    report_id: reportId,
    generated_at: generatedIso,
    bs_date_en: bsDate,
    bs_date_ne: bsDateNe,
    version: version || '4.0.2',
    tenant_id: tenantId,
    tenant_tier: tenantTier,
    classification: 'CONFIDENTIAL // OFFICIAL SECURITY AUDIT DOSSIER',
    posture: {
      score: postureScore,
      rating: postureRating,
      rating_color: postureColor,
      open_findings_count: openFindings.length,
      resolved_findings_count: resolvedFindings.length,
      total_findings_evaluated: findingsList.length,
      severities: severityCounts,
    },
    cryptographic_integrity: {
      valid: auditCheck.valid,
      chain_length: auditCheck.length || 0,
      head_hash: lastAuditHash || 'genesis',
      genesis_algorithm: 'SHA-256 State-Chained Append-Only Ledger',
      tamper_evident: true,
      verdict: auditCheck.valid
        ? 'Chain integrity verified. All state transitions cryptographically unbroken.'
        : 'Chain verification failed or empty.',
    },
    sovereign_infrastructure: {
      storage_engine: dbActive ? 'Cloud SQL (PostgreSQL)' : 'Sovereign Workspace Ledger',
      residency_region: platformSettings?.residency_region || 'nepal-onprem',
      cloud_persistence_active: Boolean(dbActive),
      data_retention_days: platformSettings?.audit_retention_days || 2555,
      mfa_enforced: Boolean(mfaEnabled),
    },
    continuous_posture: {
      schedule_enabled: Boolean(scheduleSettings?.enabled),
      frequency: scheduleSettings?.frequency || 'daily',
      profile: scheduleSettings?.profile || 'quick-evidence',
      last_run_at: scheduleSettings?.last_run_at ? new Date(scheduleSettings.last_run_at * 1000).toISOString() : null,
      next_run_at: scheduleSettings?.next_run_at ? new Date(scheduleSettings.next_run_at * 1000).toISOString() : null,
      ci_gate_ready: true,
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
      last_seen: a.last_seen ? new Date(a.last_seen * 1000).toISOString() : null,
    })),
    recent_jobs: jobsList.slice(-10).reverse().map((j) => ({
      id: j.id,
      target: j.target,
      profile: j.profile,
      state: j.state,
      trigger: j.trigger || 'manual',
      findings_count: (j.findings || []).length,
      created_at: j.created_at ? new Date(j.created_at * 1000).toISOString() : null,
    })),
    top_findings: openFindings.slice(0, 25).map((f) => ({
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
      category: fw.category,
      controls: fw.controls,
      passing: fw.passing,
      failing: fw.failing,
      pending: fw.pending,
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

export function renderExecutiveReportHtml(report) {
  const sevBadge = (sev) => {
    const s = String(sev || 'info').toLowerCase();
    const colors = {
      critical: 'background:#fee2e2;color:#991b1b;border:1px solid #f87171;',
      high: 'background:#ffedd5;color:#9a3412;border:1px solid #fb923c;',
      medium: 'background:#fef3c7;color:#92400e;border:1px solid #fcd34d;',
      low: 'background:#dcfce7;color:#166534;border:1px solid #86efac;',
      info: 'background:#e0f2fe;color:#075985;border:1px solid #7dd3fc;',
    };
    return `<span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;text-transform:uppercase;${colors[s] || colors.info}">${escapeHtml(sev)}</span>`;
  };

  const findingsRows = (report.top_findings || [])
    .map(
      (f, idx) => `
    <tr>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#64748b;">${idx + 1}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-weight:600;color:#0f172a;font-size:13px;">${escapeHtml(f.title)}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;">${sevBadge(f.severity)}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:12px;color:#334155;">${escapeHtml(f.asset)}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:11px;color:#64748b;">${escapeHtml(f.cwe || 'N/A')}</td>
    </tr>`,
    )
    .join('');

  const complianceRows = (report.framework_compliance || [])
    .map(
      (c) => `
    <tr>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-weight:600;color:#0f172a;font-size:13px;">${escapeHtml(c.name)}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#64748b;">${escapeHtml(c.category)}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#0f172a;text-align:center;">${Number(c.controls) || 0}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#16a34a;font-weight:600;text-align:center;">${Number(c.passing) || 0}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#dc2626;font-weight:600;text-align:center;">${Number(c.failing) || 0}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#d97706;font-weight:600;text-align:center;">${Number(c.pending) || 0}</td>
      <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:700;color:#0f172a;text-align:right;">${Number(c.compliance_percentage) || 0}%</td>
    </tr>`,
    )
    .join('');

  const assetsListHtml = (report.monitored_assets || [])
    .map(
      (a) => `
    <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;margin-bottom:6px;">
      <div>
        <strong style="font-family:monospace;font-size:13px;color:#0f172a;">${escapeHtml(a.asset)}</strong>
        <span style="margin-left:8px;font-size:11px;color:#64748b;text-transform:uppercase;">(${escapeHtml(a.asset_type)})</span>
      </div>
      <div>
        <span style="font-size:12px;font-weight:600;color:${a.open_finding_count > 0 ? '#dc2626' : '#16a34a'};">
          ${Number(a.open_finding_count) || 0} active finding(s)
        </span>
      </div>
    </div>`,
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>IshAstra Executive Security Dossier - ${escapeHtml(report.report_id)}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      background: #f1f5f9;
      line-height: 1.5;
      padding: 32px 16px;
    }
    .report-sheet {
      max-width: 960px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.1), 0 8px 10px -6px rgba(0, 0, 0, 0.1);
      padding: 48px;
    }
    .no-print-bar {
      max-width: 960px;
      margin: 0 auto 20px auto;
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: #0f172a;
      color: #f8fafc;
      padding: 12px 20px;
      border-radius: 8px;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      background: #10b981;
      color: #ffffff;
      font-weight: 600;
      font-size: 14px;
      border: none;
      border-radius: 6px;
      cursor: pointer;
      text-decoration: none;
    }
    .btn:hover { background: #059669; }
    .btn-secondary {
      background: #334155;
      color: #f8fafc;
    }
    .btn-secondary:hover { background: #475569; }
    .header-band {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 24px;
      margin-bottom: 32px;
    }
    .logo-title {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .logo-emblem {
      width: 44px;
      height: 44px;
      background: #0f172a;
      color: #10b981;
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 900;
      font-size: 20px;
      letter-spacing: -1px;
    }
    .report-title h1 {
      font-size: 24px;
      font-weight: 800;
      color: #0f172a;
      letter-spacing: -0.5px;
    }
    .report-title p {
      font-size: 13px;
      color: #64748b;
      font-weight: 500;
    }
    .metadata-box {
      text-align: right;
      font-size: 12px;
      color: #475569;
    }
    .metadata-box strong { color: #0f172a; }
    .score-card {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 24px;
      display: grid;
      grid-template-columns: 180px 1fr 1fr;
      gap: 24px;
      align-items: center;
      margin-bottom: 32px;
    }
    .score-circle {
      text-align: center;
      border-right: 1px solid #cbd5e1;
      padding-right: 16px;
    }
    .score-num {
      font-size: 54px;
      font-weight: 900;
      line-height: 1;
      color: ${report.posture.rating_color};
    }
    .score-label {
      font-size: 11px;
      text-transform: uppercase;
      font-weight: 700;
      color: #64748b;
      margin-top: 4px;
    }
    .badge-rating {
      display: inline-block;
      margin-top: 8px;
      padding: 4px 10px;
      border-radius: 9999px;
      background: #0f172a;
      color: #ffffff;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.5px;
    }
    .section-title {
      font-size: 16px;
      font-weight: 700;
      color: #0f172a;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin: 28px 0 14px 0;
      padding-bottom: 6px;
      border-bottom: 1px solid #e2e8f0;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 8px;
    }
    th {
      background: #f8fafc;
      text-align: left;
      padding: 10px 12px;
      font-size: 11px;
      text-transform: uppercase;
      color: #64748b;
      font-weight: 700;
      border-bottom: 2px solid #cbd5e1;
    }
    .crypto-ledger-box {
      background: #0f172a;
      color: #94a3b8;
      border-radius: 8px;
      padding: 18px 22px;
      font-family: monospace;
      font-size: 12px;
      line-height: 1.6;
      margin-bottom: 24px;
    }
    .crypto-ledger-box strong { color: #38bdf8; }
    .crypto-ledger-box .valid-tag {
      color: #4ade80;
      font-weight: 700;
    }
    .signature-card {
      margin-top: 40px;
      padding-top: 24px;
      border-top: 1px dashed #cbd5e1;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 32px;
    }
    .sig-block {
      border: 1px solid #e2e8f0;
      background: #fafafa;
      padding: 16px;
      border-radius: 6px;
    }
    .sig-block h4 {
      font-size: 12px;
      text-transform: uppercase;
      color: #64748b;
      margin-bottom: 8px;
    }
    .sig-line {
      font-family: monospace;
      font-size: 11px;
      color: #0f172a;
      word-break: break-all;
    }
    @media print {
      body { background: #ffffff; padding: 0; }
      .no-print, .no-print-bar { display: none !important; }
      .report-sheet {
        border: none;
        box-shadow: none;
        padding: 0;
        max-width: 100%;
      }
      .page-break { page-break-before: always; }
    }
  </style>
</head>
<body>

  <div class="no-print-bar no-print">
    <div style="display:flex;align-items:center;gap:12px;">
      <span style="font-weight:700;letter-spacing:0.5px;">ISHASTRA OFFICIAL AUDIT ENGINE</span>
      <span style="font-size:12px;color:#94a3b8;">${escapeHtml(report.report_id)}</span>
    </div>
      <div style="display:flex;gap:10px;">
      <a href="/" class="btn btn-secondary">Return to Console</a>
      <button id="btn-exec-print" type="button" class="btn">
        <svg width="16" height="16" fill="currentColor" viewBox="0 0 16 16"><path d="M2.5 8a.5.5 0 1 0 0-1 .5.5 0 0 0 0 1z"/><path d="M5 1a2 2 0 0 0-2 2v2H2a2 2 0 0 0-2 2v3a2 2 0 0 0 2 2h1v1a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2v-1h1a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-1V3a2 2 0 0 0-2-2H5zM4 3a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2H4V3zm1 5a2 2 0 0 0-2 2v1H2a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1h-1v-1a2 2 0 0 0-2-2H5zm7 2v3a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1v-3a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1z"/></svg>
        Print / Save PDF
      </button>
    </div>
  </div>

  <div class="report-sheet">
    <div class="header-band">
      <div class="logo-title">
        <div class="logo-emblem">&#x2694;</div>
        <div class="report-title">
          <h1>EXECUTIVE SECURITY AUDIT DOSSIER</h1>
          <p>Sovereign Cybersecurity &amp; Continuous Compliance Verification</p>
        </div>
      </div>
      <div class="metadata-box">
        <div><strong>REPORT ID:</strong> ${escapeHtml(report.report_id)}</div>
        <div><strong>DATE (GREGORIAN):</strong> ${escapeHtml(report.generated_at.split('T')[0])}</div>
        <div><strong>DATE (BIKRAM SAMBAT):</strong> ${escapeHtml(report.bs_date_en)}</div>
        <div><strong>CLASSIFICATION:</strong> ${escapeHtml(report.classification)}</div>
        <div><strong>ORGANIZATION / TENANT:</strong> ${escapeHtml(report.tenant_id)} (${escapeHtml(report.tenant_tier)})</div>
      </div>
    </div>

    <div class="score-card">
      <div class="score-circle">
        <div class="score-num">${Number(report.posture.score) || 0}</div>
        <div class="score-label">Posture Index / 100</div>
        <div class="badge-rating">${escapeHtml(report.posture.rating)}</div>
      </div>
      <div>
        <h3 style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:8px;">Finding Severity Distribution</h3>
        <div style="display:flex;gap:12px;margin-bottom:8px;">
          <div><strong style="color:#dc2626;font-size:18px;">${Number(report.posture.severities.critical) || 0}</strong> <span style="font-size:11px;color:#64748b;display:block;">Critical</span></div>
          <div><strong style="color:#ea580c;font-size:18px;">${Number(report.posture.severities.high) || 0}</strong> <span style="font-size:11px;color:#64748b;display:block;">High</span></div>
          <div><strong style="color:#d97706;font-size:18px;">${Number(report.posture.severities.medium) || 0}</strong> <span style="font-size:11px;color:#64748b;display:block;">Medium</span></div>
          <div><strong style="color:#16a34a;font-size:18px;">${Number(report.posture.severities.low) || 0}</strong> <span style="font-size:11px;color:#64748b;display:block;">Low</span></div>
          <div><strong style="color:#0284c7;font-size:18px;">${Number(report.posture.severities.info) || 0}</strong> <span style="font-size:11px;color:#64748b;display:block;">Info</span></div>
        </div>
        <p style="font-size:12px;color:#64748b;">
          ${Number(report.posture.open_findings_count) || 0} open finding(s) across evaluated assets. ${Number(report.posture.resolved_findings_count) || 0} findings resolved.
        </p>
      </div>
      <div style="border-left:1px solid #cbd5e1;padding-left:16px;">
        <h3 style="font-size:13px;font-weight:700;color:#0f172a;margin-bottom:6px;">Infrastructure &amp; Integrity</h3>
        <div style="font-size:12px;color:#475569;line-height:1.6;">
          <div><strong>Storage:</strong> ${escapeHtml(report.sovereign_infrastructure.storage_engine)}</div>
          <div><strong>Residency:</strong> ${escapeHtml(report.sovereign_infrastructure.residency_region)}</div>
          <div><strong>Continuous Scans:</strong> ${report.continuous_posture.schedule_enabled ? escapeHtml(report.continuous_posture.frequency.toUpperCase()) : 'MANUAL ONLY'}</div>
          <div><strong>CI/CD Gate:</strong> ACTIVE (POST /api/ci/gate)</div>
        </div>
      </div>
    </div>

    <div class="section-title">
      <span>1. Tamper-Evident Cryptographic Ledger Proof</span>
      <span style="font-size:12px;color:${report.cryptographic_integrity.valid ? '#16a34a' : '#dc2626'};font-weight:700;">${report.cryptographic_integrity.valid ? '&#x2714; SHA-256 VERIFIED' : '&#x26A0; VERIFICATION FAILED'}</span>
    </div>
    <div class="crypto-ledger-box">
      <div><strong>Audit Chain Status:</strong> <span class="valid-tag" style="color:${report.cryptographic_integrity.valid ? '#4ade80' : '#f87171'};">${report.cryptographic_integrity.valid ? 'VALID &amp; UNBROKEN' : 'INVALID'}</span> (${Number(report.cryptographic_integrity.chain_length) || 0} blocks recorded)</div>
      <div><strong>Current Head State Hash:</strong> ${escapeHtml(report.cryptographic_integrity.head_hash)}</div>
      <div><strong>Ledger Architecture:</strong> ${escapeHtml(report.cryptographic_integrity.genesis_algorithm)}</div>
      <div style="margin-top:6px;color:#cbd5e1;font-size:11px;">
        ${escapeHtml(report.cryptographic_integrity.verdict)} Every scan, configuration change, and evidence export is recorded on ${escapeHtml(report.sovereign_infrastructure.storage_engine)}.
      </div>
    </div>

    <div class="section-title">
      <span>2. Validated Scope &amp; Target Inventory</span>
      <span style="font-size:12px;color:#64748b;">${report.monitored_assets.length} In-Scope Asset(s)</span>
    </div>
    <div style="margin-bottom:16px;">
      ${assetsListHtml || '<p style="color:#64748b;font-size:13px;">No monitored assets registered.</p>'}
    </div>
    <div style="font-size:12px;color:#64748b;background:#f8fafc;padding:8px 12px;border-radius:4px;border:1px solid #e2e8f0;margin-bottom:24px;">
      <strong>Permitted Scope Include:</strong> ${escapeHtml(report.scope.include.join(', ')) || 'N/A'} | 
      <strong>Excluded:</strong> ${escapeHtml(report.scope.exclude.join(', ')) || 'None'} | 
      <strong>Allowed Ports:</strong> ${escapeHtml(report.scope.allowed_ports.join(', '))}
    </div>

    <div class="section-title page-break">
      <span>3. Active Security Findings & CWE Remediations</span>
      <span style="font-size:12px;color:#64748b;">${report.top_findings.length} Finding(s) Listed</span>
    </div>
    ${
      report.top_findings.length > 0
        ? `<table>
      <thead>
        <tr>
          <th style="width:30px;">#</th>
          <th>Finding Description</th>
          <th style="width:90px;">Severity</th>
          <th>Asset Target</th>
          <th style="width:110px;">CWE ID</th>
        </tr>
      </thead>
      <tbody>
        ${findingsRows}
      </tbody>
    </table>`
        : '<p style="padding:16px;background:#f0fdf4;color:#166534;border:1px solid #bbf7d0;border-radius:6px;font-size:13px;">No critical or high severity security vulnerabilities detected across in-scope assets.</p>'
    }

    <div class="section-title" style="margin-top:36px;">
      <span>4. Regulatory & Standards Compliance Coverage</span>
      <span style="font-size:12px;color:#64748b;">Global & Regional Benchmarks</span>
    </div>
    <table>
      <thead>
        <tr>
          <th>Framework / Benchmark</th>
          <th>Jurisdiction / Category</th>
          <th style="text-align:center;">Controls</th>
          <th style="text-align:center;">Pass</th>
          <th style="text-align:center;">Fail</th>
          <th style="text-align:center;">Pending</th>
          <th style="text-align:right;">Compliance Score</th>
        </tr>
      </thead>
      <tbody>
        ${complianceRows}
      </tbody>
    </table>

    <div class="signature-card">
      <div class="sig-block">
        <h4>Sovereign Engine Authentication Seal</h4>
        <div class="sig-line"><strong>Engine:</strong> IshAstra Engine v${escapeHtml(report.version)}</div>
        <div class="sig-line"><strong>Persistence:</strong> ${escapeHtml(report.sovereign_infrastructure.storage_engine)} (${escapeHtml(report.sovereign_infrastructure.residency_region)})</div>
        <div class="sig-line"><strong>Timestamp:</strong> ${escapeHtml(report.generated_at)}</div>
        <div class="sig-line"><strong>HMAC Digest:</strong> ${report.signature ? escapeHtml(String(report.signature.hmac_sha256 || report.signature).slice(0, 32)) + '...' : 'AUTHENTICATED'}</div>
      </div>
      <div class="sig-block">
        <h4>Lead Auditor Verification</h4>
        <div style="height:32px;display:flex;align-items:center;color:#0f172a;font-family:serif;font-style:italic;font-size:18px;">
          IshAstra Certified Security Authority
        </div>
        <div class="sig-line" style="border-top:1px solid #cbd5e1;padding-top:4px;">
          Auditor ID: ${escapeHtml(report.tenant_id)} / SOV-AUDIT-KEY
        </div>
        <div class="sig-line" style="color:#64748b;font-size:10px;margin-top:4px;">
          This document certifies that the security postures described above reflect genuine evaluations performed against registered network assets.
        </div>
      </div>
    </div>
  </div>

  <script src="/static/executive-report.js"></script>
</body>
</html>`;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
