import { formatDate, html } from '/static/js/dom.js';

const result = document.getElementById('verify-result');
const show = (style, label, detail, facts = '') => {
  result.innerHTML = html`<p><span class="badge ${style}">${label}</span> ${detail}</p>${facts}`;
};

function showReport({ report_id: id, generated_at: at, workspace, tenant_id: tenant, posture }, detail) {
  show('severity-low', 'Valid', detail, html`
    <dl class="facts">
      <dt>Report</dt><dd class="cell-wrap">${id}</dd>
      <dt>Date</dt><dd>${formatDate(Date.parse(at) / 1000)}</dd>
      <dt>Workspace</dt><dd>${workspace ?? tenant}</dd>
      <dt>Rating</dt><dd>${posture.rating}${posture.rating === 'Not assessed' ? '' : ` (${posture.score} of 100)`}</dd>
      <dt>Open findings</dt><dd>${posture.open_findings_count}</dd>
    </dl>
    <p class="cell-note">The report describes the day it was made. It is not a certificate.</p>`);
}

document.getElementById('verify-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  result.textContent = 'Checking…';
  try {
    const text = await document.getElementById('proof-file').files[0].text();
    let file;
    try {
      file = JSON.parse(text);
    } catch {
      return show('severity-medium', 'Not checked', 'This is not a JSON file. Choose the file that IshAstra saved, not a PDF of it.');
    }
    const report = file?.report_id ? file : null;
    const body = report ? text : `{"proof":${text}}`;
    const res = await fetch(report ? '/api/reports/executive/verify' : '/api/public/proofs/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    const { valid, still_fixed: stillFixed, detail, proof } = await res.json();
    if (valid === undefined) return show('severity-medium', 'Not checked', detail);
    if (!valid) return show('severity-high', 'Not valid', detail);
    if (report) return showReport(report, detail);
    const accepted = proof.accepted_by;
    return show(stillFixed ? 'severity-low' : 'severity-medium', stillFixed ? 'Valid' : 'Valid, but outdated', detail, html`
      <dl class="facts">
        <dt>Problem</dt><dd>${proof.title} (${proof.severity})</dd>
        <dt>Target</dt><dd class="cell-wrap">${proof.target}</dd>
        <dt>First seen</dt><dd>${formatDate(proof.first_seen)}</dd>
        <dt>Fix confirmed</dt><dd>${formatDate(proof.fix.verified_at)}</dd>
        <dt>By check</dt><dd>${proof.fix.check}</dd>
        <dt>Scope</dt><dd>${proof.scope.program ?? '—'}</dd>
        <dt>Accepted by</dt><dd>${accepted ? `${accepted.reviewer}, ${accepted.credentials}, ${formatDate(accepted.at)}. Named by the workspace.` : 'No reviewer yet'}</dd>
        <dt>Workspace</dt><dd>${proof.workspace}</dd>
      </dl>
      <p class="cell-note">${proof.statement}</p>`);
  } catch {
    return show('severity-high', 'Not checked', 'The server could not be reached. Try again.');
  }
});
