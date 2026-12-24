import { formatDate, html } from '/static/js/dom.js';

const result = document.getElementById('verify-result');
const show = (style, label, detail, facts = '') => {
  result.innerHTML = html`<p><span class="badge ${style}">${label}</span> ${detail}</p>${facts}`;
};

document.getElementById('verify-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  result.textContent = 'Checking…';
  try {
    const text = await document.getElementById('proof-file').files[0].text();
    const res = await fetch('/api/public/proofs/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: `{"proof":${text}}` });
    const { valid, still_fixed: stillFixed, detail, proof } = await res.json();
    if (!valid) return show('severity-high', 'Not valid', detail);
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
