import {
  getCurrentUser,
  getFreshIdToken,
  initAuth,
  isAuthRequired,
  onAuthChange,
  signInWithGoogle,
  signOutUser,
} from '/static/auth.js';
import { I18N } from '/static/js/i18n.js';
import {
  debounce,
  downloadJsonFile,
  escapeHtml,
  formatDate,
  formatRelativeTime,
  safeNum,
  setElementText,
  showToast,
} from '/static/js/dom.js';
import { createApiClient } from '/static/js/api.js';
import { renderTrendsSvg as renderTrendsChartSvg } from '/static/js/charts.js';

const state = {
  apiKey: null,
  currentView: 'dashboard',
  theme: 'light',
  lang: localStorage.getItem('ishastra_lang') === 'ne' ? 'ne' : 'en',
  activeModal: null,
  bulkFindings: new Set(),
  orgState: { orgs: [], activeOrg: null, role: null, teams: [], members: [] },
  latestExecutiveReport: null,
};


function t() {
  return I18N[state.lang] || I18N.en;
}

function isSignedOutGate() {
  return isAuthRequired() && !getCurrentUser() && !state.apiKey;
}

const { getAuthHeaders, apiFetch } = createApiClient({
  getFreshIdToken,
  getApiKey: () => state.apiKey,
  isSignedOutGate,
  openSignInModal: () => openModal('modal-signin'),
  showToast,
});

function openModal(id) {
  const modal = document.getElementById(id);
  if (!modal) return;
  state.activeModal = id;
  if (typeof modal.showModal === 'function' && !modal.open) modal.showModal();
}

function closeModal(id) {
  const modal = document.getElementById(id);
  if (!modal) return;
  if (typeof modal.close === 'function' && modal.open) modal.close();
  if (state.activeModal === id) state.activeModal = null;
}

function showConfirmModal({ title = 'Confirm Action', message, confirmLabel = 'Confirm', onConfirm }) {
  const modal = document.getElementById('modal-confirm');
  if (!modal) return;
  setElementText('modal-confirm-title', title);
  setElementText('modal-confirm-message', message);
  const okBtn = document.getElementById('modal-confirm-ok');
  const cancelBtn = modal.querySelector('button[value="cancel"]');
  if (okBtn) {
    okBtn.textContent = confirmLabel;
    const newOk = okBtn.cloneNode(true);
    okBtn.parentNode.replaceChild(newOk, okBtn);
    newOk.addEventListener('click', async () => {
      closeModal('modal-confirm');
      try {
        await onConfirm?.();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }
  if (cancelBtn) {
    const newCancel = cancelBtn.cloneNode(true);
    cancelBtn.parentNode.replaceChild(newCancel, cancelBtn);
    newCancel.addEventListener('click', () => closeModal('modal-confirm'));
  }
  openModal('modal-confirm');
}


function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  document.body.setAttribute('data-theme', state.theme);
  document.body.classList.toggle('theme-dark', state.theme === 'dark');
  document.body.classList.toggle('theme-light', state.theme !== 'dark');
  localStorage.setItem('ishastra_theme', state.theme);
}

function applyLanguage() {
  const dict = t();
  document.querySelectorAll('.brand-name').forEach((el) => { el.textContent = dict.brand; });
  const langBtn = document.getElementById('lang-toggle');
  if (langBtn) langBtn.textContent = dict.langSwitch;
  const mobileLangBtn = document.getElementById('mobile-lang-toggle');
  if (mobileLangBtn) mobileLangBtn.textContent = dict.langSwitch;
  document.documentElement.setAttribute('lang', state.lang === 'ne' ? 'ne' : 'en');
  document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
    const label = btn.querySelector('.nav-label');
    if (label && dict.nav[btn.dataset.view]) label.textContent = dict.nav[btn.dataset.view];
  });
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    if (dict.ui && dict.ui[key]) el.textContent = dict.ui[key];
  });
  updatePageHeader(state.currentView);
  if (isSignedOutGate() && state.currentView === 'dashboard') {
    renderSignedOutDashboardPreview();
  }
}

function toggleLanguage() {
  state.lang = state.lang === 'en' ? 'ne' : 'en';
  localStorage.setItem('ishastra_lang', state.lang);
  applyLanguage();
  updateApiStatus();
  showToast(state.lang === 'ne' ? 'भाषा नेपालीमा परिवर्तन गरियो' : 'Language switched to English', 'info');
}


function updatePageHeader(viewId) {
  const pair = t().pages[viewId] || t().pages.dashboard;
  setElementText('page-title', pair[0]);
  setElementText('page-description', pair[1]);
}

function setSidebarOpen(open) {
  document.getElementById('sidebar')?.classList.toggle('open', open);
  const overlay = document.getElementById('sidebar-overlay');
  overlay?.classList.toggle('visible', open);
  overlay?.setAttribute('aria-hidden', String(!open));
  document.getElementById('mobile-menu-btn')?.setAttribute('aria-expanded', String(open));
}

function switchView(viewId) {
  state.currentView = viewId;
  document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
    const active = btn.dataset.view === viewId;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-current', active ? 'page' : 'false');
  });
  document.querySelectorAll('.view-panel').forEach((panel) => {
    const active = panel.id === `view-${viewId}`;
    panel.classList.toggle('active', active);
    panel.hidden = !active;
  });
  setSidebarOpen(false);
  updatePageHeader(viewId);
  loadViewData(viewId);
}

async function loadViewData(viewId) {
  if (isSignedOutGate() && viewId !== 'dashboard') {
    if (viewId === 'settings') {
      renderApiKeys([]);
      return;
    }
    showToast(
      state.lang === 'ne'
        ? 'प्रत्यक्ष कार्यक्षेत्र रेकर्ड हेर्न Google बाट साइन इन गर्नुहोस् वा API कुञ्जी प्रयोग गर्नुहोस्।'
        : 'Sign in with Google or enter an API key in Settings to view live workspace records.',
      'info'
    );
    return;
  }
  try {
    switch (viewId) {
      case 'dashboard': await loadDashboard(); break;
      case 'assessments': await loadAssessments(); break;
      case 'targets': await loadTargets(); break;
      case 'findings': await loadFindings(); break;
      case 'passports': await loadPassports(); break;
      case 'permits': await loadPermits(); break;
      case 'policies': await loadPolicies(); break;
      case 'scopes': await loadScopes(); break;
      case 'organizations': await loadOrganizations(); break;
      case 'tenants': await loadTenants(); break;
      case 'audit': await loadAudit(); break;
      case 'compliance': await loadCompliance(); break;
      case 'controls': await loadControls(); break;
      case 'evidence': await loadEvidence(); break;
      case 'ptaas': await loadPtaas(); break;
      case 'settings': await loadSettings(); break;
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}


function renderSignedOutDashboardPreview() {
  const banner = document.getElementById('auth-banner');
  if (banner) banner.hidden = false;
  const isNe = state.lang === 'ne';
  setElementText('kpi-assessments', '0');
  setElementText('kpi-assessments-trend', isNe ? 'साइन इन आवश्यक' : 'Sign in to view runs');
  setElementText('kpi-findings', '0');
  setElementText('kpi-findings-trend', isNe ? 'रिटेस्ट क्रेडिट सक्रिय' : 'Retest credits active');
  setElementText('kpi-targets', '0');
  setElementText('kpi-targets-trend', isNe ? 'नेपाल अन-प्रिम' : 'nepal-onprem');
  setElementText('kpi-compliance', '—');
  setElementText('kpi-compliance-trend', 'NTA · NRB · NCSP');
  renderTrendsChartSvg([
    { bucket: isNe ? 'दिन १' : 'Day 1', observations: 0 },
    { bucket: isNe ? 'दिन १५' : 'Day 15', observations: 0 },
    { bucket: isNe ? 'आज' : 'Today', observations: 0 },
  ]);
  const trustEl = document.getElementById('dashboard-trust-panel');
  if (trustEl) {
    renderTrustMatrixContent(trustEl, {
      proves: [
        'Default-deny Scope Gate blocks unauthorized hosts and private/loopback SSRF ranges.',
        'Tamper-evident SHA-256 hash-chained audit trail with PostgreSQL advisory lock serialization.',
        'HMAC-SHA256 signed evidence packs, offline Trust Passports, and time-boxed Safe-Harbor Permits.',
      ],
      does_not_prove: [
        'Does not replace independent manual penetration testing for regulated sign-offs.',
        'Outbound live header checks require explicit authorization and non-airgapped egress.',
        'Zero-day business logic vulnerabilities require human validation in PTaaS Reviews.',
      ],
    });
  }
}

function renderTrustMatrixContent(el, data) {
  el.innerHTML = `
    <div class="trust-matrix-grid">
      <div>
        <h3 class="trust-col-title proves">What IshAstra Proves</h3>
        <ul class="trust-list">
          ${(data.proves || []).map((p) => `<li><span class="trust-list-marker" aria-hidden="true">+</span><span>${escapeHtml(p)}</span></li>`).join('')}
        </ul>
      </div>
      <div>
        <h3 class="trust-col-title limits">Scope Boundaries</h3>
        <ul class="trust-list">
          ${(data.does_not_prove || []).map((p) => `<li><span class="trust-list-marker" aria-hidden="true">–</span><span>${escapeHtml(p)}</span></li>`).join('')}
        </ul>
      </div>
    </div>
  `;
}

async function loadDashboard() {
  if (isSignedOutGate()) {
    renderSignedOutDashboardPreview();
    return;
  }
  const banner = document.getElementById('auth-banner');
  if (banner) banner.hidden = true;
  await Promise.all([loadDashboardKPIs(), loadRecentActivity(), loadTrendsChart(), loadTrustPanel()]);
}

async function loadDashboardKPIs() {
  const data = await apiFetch('/api/overview');
  setElementText('kpi-assessments', data.total_jobs ?? 0);
  setElementText('kpi-assessments-trend', state.lang === 'ne' ? data.bs_date_ne : data.bs_date_en);
  setElementText('kpi-findings', data.total_findings ?? 0);
  setElementText('kpi-findings-trend', `${data.retest_credits ?? 0} retest credits`);
  setElementText('kpi-targets', data.total_targets ?? 0);
  setElementText('kpi-targets-trend', data.residency_region || 'nepal-onprem');
  setElementText('kpi-compliance', `${data.compliance_score ?? 0}%`);
  setElementText('kpi-compliance-trend', data.mfa_enabled ? 'MFA enabled' : 'MFA recommended');
  setElementText('trust-region-badge', data.residency_region || 'nepal-onprem');
  const dashRcBadge = document.getElementById('dash-rollcall-badge');
  if (dashRcBadge) {
    dashRcBadge.textContent = `${data.passports_verified || 0}/${data.passports_total || 0} passports verified`;
  }
  setElementText(
    'dash-rollcall-summary',
    `${data.passports_verified || 0}/${data.passports_total || 0} vendor passports verified · ${data.active_permits || 0} active testing permit(s).`
  );
}

async function loadRecentActivity() {
  const container = document.getElementById('activity-list');
  if (!container) return;
  const data = await apiFetch('/api/audit?limit=6');
  if (!data.audit_logs?.length) {
    container.innerHTML = '<div class="empty-state"><p>No activity yet.</p></div>';
    return;
  }
  container.innerHTML = data.audit_logs.map((item) => `
    <div class="activity-item">
      <div class="activity-content">
        <div class="activity-title">${escapeHtml(String(item.event || '').replace(/_/g, ' '))}</div>
        <div class="activity-meta">
          <span>${escapeHtml(item.target || 'system')}</span>
          <span>${formatRelativeTime(item.timestamp)}</span>
        </div>
      </div>
    </div>
  `).join('');
}

async function loadTrendsChart() {
  const container = document.getElementById('trends-chart');
  if (!container) return;
  const period = document.getElementById('trends-period')?.value || '30d';
  const days = period === '7d' ? 7 : period === '90d' ? 90 : 30;
  const data = await apiFetch(`/api/findings/trends?days=${days}`);
  renderTrendsChartSvg(data.buckets || [], state.lang);
}

async function loadTrustPanel() {
  const el = document.getElementById('dashboard-trust-panel');
  if (!el) return;
  const data = await apiFetch('/api/trust');
  renderTrustMatrixContent(el, data);
}


async function loadAssessments() {
  const tbody = document.getElementById('assessments-tbody');
  if (!tbody) return;
  const stateFilter = document.getElementById('assessment-status-filter')?.value || 'all';
  const q = document.getElementById('assessment-search')?.value || '';
  const data = await apiFetch(`/api/assess?state=${encodeURIComponent(stateFilter)}&q=${encodeURIComponent(q)}`);
  const jobs = data.jobs || [];
  if (!jobs.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="9" class="table-empty"><h3>No assessments yet</h3><p>Click Run Assessment to execute a fast scope-gated check.</p></td></tr>';
    return;
  }
  tbody.innerHTML = jobs.map((job) => `
    <tr>
      <td><code>${escapeHtml(job.id)}</code></td>
      <td>${escapeHtml(job.target)}</td>
      <td>${escapeHtml(job.policy || 'default')}</td>
      <td><span class="badge tag-neutral">${escapeHtml(job.profile)}</span></td>
      <td><span class="badge ${job.state === 'completed' ? 'severity-low' : 'severity-medium'}">${escapeHtml(job.state)}</span></td>
      <td>${(job.findings || []).length}</td>
      <td>${job.time_budget_s || 30}s budget</td>
      <td>${formatRelativeTime(job.created_at)}</td>
      <td>
        <button class="btn btn-ghost btn-sm" data-open-job="${escapeHtml(job.id)}">Details</button>
      </td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-open-job]').forEach((btn) => {
    btn.addEventListener('click', () => openAssessmentDetail(btn.dataset.openJob));
  });
}

async function openAssessmentModal() {
  if (isSignedOutGate()) {
    openModal('modal-signin');
    return;
  }
  const sel = document.getElementById('assess-policy');
  if (sel) {
    const data = await apiFetch('/api/policies').catch(() => ({ items: [] }));
    sel.innerHTML = '<option value="">Active Scope Document (Default)</option>' +
      (data.items || []).map((p) => `<option value="${escapeHtml(p.policy_id)}">${escapeHtml(p.name)}</option>`).join('');
  }
  openModal('modal-assessment');
}

async function submitAssessment() {
  const target = document.getElementById('assess-target')?.value.trim();
  const profile = document.getElementById('assess-profile')?.value || 'quick-evidence';
  const policyId = document.getElementById('assess-policy')?.value || undefined;
  const priority = document.getElementById('assess-priority')?.value || 'normal';
  if (!target) {
    showToast('Enter a target URL inside the authorized scope.', 'warning');
    return;
  }
  const job = await apiFetch('/api/assess', {
    method: 'POST',
    body: JSON.stringify({ target, profile, policy_id: policyId || undefined, priority }),
  });
  closeModal('modal-assessment');
  showToast(`Assessment ${job.id} finished (${job.state})`, 'success');
  switchView('assessments');
}

async function openAssessmentDetail(jobId) {
  const container = document.getElementById('assessment-detail-content');
  if (!container) return;
  const job = await apiFetch(`/api/assess/${encodeURIComponent(jobId)}`);
  container.innerHTML = `
    <p><strong>Target:</strong> <code>${escapeHtml(job.target)}</code> · <strong>Profile:</strong> ${escapeHtml(job.profile)} (${job.time_budget_s}s budget)</p>
    <p class="section-gap-xs"><strong>Verdict:</strong> ${escapeHtml(job.verdict)}</p>
    <p class="section-gap-xs"><strong>BS Date:</strong> ${escapeHtml(job.bs_date || '--')} · <strong>Residency:</strong> ${escapeHtml(job.residency_region || '--')}</p>
    <h3 class="section-gap-md">Adapter Checks (${job.coverage?.ok || 0}/${job.coverage?.total || 0})</h3>
    <ul class="detail-list">
      ${(job.coverage?.adapters || []).map((a) => `<li><strong>${escapeHtml(a.adapter)}</strong>: ${escapeHtml(a.state.toUpperCase())} (${a.elapsed_ms}ms) — ${escapeHtml(a.detail)}</li>`).join('')}
    </ul>
    <div class="inline-actions section-gap-md">
      <button class="btn btn-secondary btn-sm" id="btn-dl-sarif">Download SARIF</button>
      <button class="btn btn-secondary btn-sm" id="btn-dl-ci">View CI Summary</button>
    </div>
    <pre id="ci-summary-pre" class="ci-summary-pre" hidden></pre>
  `;
  container.querySelector('#btn-dl-sarif')?.addEventListener('click', async () => {
    const sarif = await apiFetch(`/api/assess/${encodeURIComponent(job.id)}/sarif`);
    downloadJsonFile(`ishastra-${job.id}.sarif.json`, sarif);
    showToast('SARIF exported', 'success');
  });
  container.querySelector('#btn-dl-ci')?.addEventListener('click', async () => {
    const summary = await apiFetch(`/api/assess/${encodeURIComponent(job.id)}/ci-summary`);
    const pre = container.querySelector('#ci-summary-pre');
    if (pre) {
      pre.hidden = false;
      pre.textContent = JSON.stringify(summary, null, 2);
    }
  });
  openModal('assessment-detail-modal');
}


async function loadTargets() {
  const tbody = document.getElementById('targets-tbody');
  if (!tbody) return;
  const q = document.getElementById('target-search')?.value || '';
  const type = document.getElementById('target-type-filter')?.value || 'all';
  const data = await apiFetch(`/api/assets?q=${encodeURIComponent(q)}&asset_type=${encodeURIComponent(type)}`);
  const items = data.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="7" class="table-empty"><h3>No targets yet</h3><p>Add a target or run an assessment.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((a) => `
    <tr>
      <td><code>${escapeHtml(a.asset)}</code></td>
      <td>${escapeHtml(a.asset_type)}</td>
      <td><span class="badge tag-neutral">${escapeHtml(a.criticality)}</span></td>
      <td>${formatRelativeTime(a.last_seen)}</td>
      <td>${a.open_finding_count} / ${a.finding_count}</td>
      <td>${escapeHtml(a.owner || 'unassigned')}</td>
      <td><button class="btn btn-ghost btn-sm" data-open-asset="${escapeHtml(a.asset_key)}">Inspect</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-open-asset]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const asset = await apiFetch(`/api/assets/${encodeURIComponent(btn.dataset.openAsset)}`);
      const el = document.getElementById('asset-detail-content');
      if (el) {
        el.innerHTML = `<p><strong>Target:</strong> <code>${escapeHtml(asset.asset)}</code></p><p><strong>Type:</strong> ${escapeHtml(asset.asset_type)} · <strong>Owner:</strong> ${escapeHtml(asset.owner)}</p><p><strong>Findings:</strong> ${asset.open_finding_count} open / ${asset.finding_count} total</p>`;
      }
      openModal('asset-detail-modal');
    });
  });
}

async function submitTarget() {
  const url = document.getElementById('target-url')?.value.trim();
  const assetType = document.getElementById('target-type')?.value || 'web';
  const tags = (document.getElementById('target-tags')?.value || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!url) return showToast('Target URL is required', 'warning');
  await apiFetch('/api/assets', { method: 'POST', body: JSON.stringify({ url, asset_type: assetType, tags }) });
  closeModal('modal-target');
  showToast('Target registered', 'success');
  await loadTargets();
}


async function loadFindings() {
  const tbody = document.getElementById('findings-tbody');
  if (!tbody) return;
  const sev = document.getElementById('finding-severity-filter')?.value || 'all';
  const st = document.getElementById('finding-status-filter')?.value || 'all';
  const q = document.getElementById('finding-search')?.value || '';
  const data = await apiFetch(`/api/findings?severity=${encodeURIComponent(sev)}&status=${encodeURIComponent(st)}&q=${encodeURIComponent(q)}`);
  const items = data.items || [];
  state.bulkFindings.clear();
  updateBulkFindingsBar();
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="9" class="table-empty"><h3>No findings recorded</h3><p>Run an assessment to generate evidence and findings.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((f) => `
    <tr>
      <td><input type="checkbox" class="finding-cb" value="${escapeHtml(f.fingerprint)}"></td>
      <td><strong>${escapeHtml(f.title)}</strong><div class="card-subtitle">${escapeHtml(f.cwe || f.category)}</div></td>
      <td><span class="badge severity-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
      <td><span class="badge tag-neutral" data-status-badge>${escapeHtml(f.status)}</span></td>
      <td><code>${escapeHtml(f.asset)}</code></td>
      <td><code>${escapeHtml(f.job_id || '--')}</code></td>
      <td>${formatRelativeTime(f.first_seen)}</td>
      <td>${formatRelativeTime(f.last_seen)}</td>
      <td><button class="btn btn-ghost btn-sm" data-send-ptaas="${escapeHtml(f.fingerprint)}" data-target="${escapeHtml(f.asset)}">Review</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('.finding-cb').forEach((cb) => {
    cb.addEventListener('change', () => {
      if (cb.checked) state.bulkFindings.add(cb.value);
      else state.bulkFindings.delete(cb.value);
      updateBulkFindingsBar();
    });
  });
  tbody.querySelectorAll('[data-send-ptaas]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById('ptaas-target').value = btn.dataset.target || '';
      switchView('ptaas');
      showToast('Assign an independent reviewer for this finding.', 'info');
    });
  });
}

function updateBulkFindingsBar() {
  const bar = document.getElementById('findings-bulk-actions');
  if (bar) bar.hidden = state.bulkFindings.size === 0;
  setElementText('bulk-selected-count', `${state.bulkFindings.size} selected`);
}

async function bulkUpdateFindings(status) {
  if (!state.bulkFindings.size) return;
  const selected = new Set(state.bulkFindings);
  const count = selected.size;
  const previous = new Map();
  document.querySelectorAll('#findings-tbody tr').forEach((row) => {
    const cb = row.querySelector('.finding-cb');
    const badge = row.querySelector('[data-status-badge]');
    if (!cb || !badge || !selected.has(cb.value)) return;
    previous.set(badge, { text: badge.textContent, className: badge.className });
    badge.textContent = status.toUpperCase();
    badge.className = 'badge tag-neutral';
  });
  state.bulkFindings.clear();
  updateBulkFindingsBar();
  try {
    await apiFetch('/api/findings/bulk', {
      method: 'POST',
      body: JSON.stringify({ fingerprints: Array.from(selected), status }),
    });
  } catch (err) {
    previous.forEach((old, badge) => {
      badge.textContent = old.text;
      badge.className = old.className;
    });
    state.bulkFindings = selected;
    document.querySelectorAll('.finding-cb').forEach((cb) => {
      cb.checked = selected.has(cb.value);
    });
    updateBulkFindingsBar();
    showToast(err.message, 'error');
    return;
  }
  showToast(`Updated ${count} finding(s) to ${status}`, 'success');
  await loadFindings();
}


async function loadPolicies() {
  const tbody = document.getElementById('policies-tbody');
  if (!tbody) return;
  const data = await apiFetch('/api/policies');
  const items = data.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="8" class="table-empty"><h3>No policies defined</h3><p>Create a policy to define assessment scope rules.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((p) => `
    <tr>
      <td><strong>${escapeHtml(p.name)}</strong><div class="card-subtitle"><code>${escapeHtml(p.policy_id)}</code></div></td>
      <td>${escapeHtml(p.tenant_id)}</td>
      <td>v${p.version}</td>
      <td><span class="badge ${p.status === 'active' ? 'severity-low' : 'severity-high'}">${escapeHtml(p.status)}</span></td>
      <td>${escapeHtml((p.include || []).join(', ') || 'none')}</td>
      <td>${escapeHtml((p.allowed_ports || []).join(', '))}</td>
      <td>${formatRelativeTime(p.updated_at)}</td>
      <td><button class="btn btn-ghost btn-sm" data-del-policy="${escapeHtml(p.policy_id)}">Delete</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-del-policy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await apiFetch(`/api/policies/${encodeURIComponent(btn.dataset.delPolicy)}`, { method: 'DELETE' });
      showToast('Policy deleted', 'info');
      await loadPolicies();
    });
  });
}

async function openPolicyModal() {
  if (isSignedOutGate()) {
    openModal('modal-signin');
    return;
  }
  const sel = document.getElementById('policy-tenant');
  if (sel) {
    const data = await apiFetch('/api/tenants').catch(() => ({ items: [] }));
    sel.innerHTML = (data.items || []).map((tn) => `<option value="${escapeHtml(tn.tenant_id)}">${escapeHtml(tn.name)}</option>`).join('');
  }
  openModal('modal-policy');
}

async function submitPolicy() {
  const name = document.getElementById('policy-name')?.value.trim();
  const description = document.getElementById('policy-description')?.value.trim();
  const tenant = document.getElementById('policy-tenant')?.value || 'admin';
  const include = (document.getElementById('policy-include')?.value || '').split('\n').map((s) => s.trim()).filter(Boolean);
  const exclude = (document.getElementById('policy-exclude')?.value || '').split('\n').map((s) => s.trim()).filter(Boolean);
  const ports = (document.getElementById('policy-ports')?.value || '80,443').split(',').map((s) => Number(s.trim())).filter(Boolean);
  if (!name) return showToast('Policy name is required', 'warning');
  await apiFetch('/api/policies', {
    method: 'POST',
    body: JSON.stringify({ name, description, tenant, include, exclude, allowed_ports: ports }),
  });
  closeModal('modal-policy');
  showToast('Policy created', 'success');
  await loadPolicies();
}


async function loadScopes() {
  const container = document.getElementById('scope-content');
  const badge = document.getElementById('scope-status-badge');
  const source = document.getElementById('scope-source');
  if (!container) return;
  const data = await apiFetch('/api/scope');
  if (source) source.textContent = `source: ${data.source || 'none'}`;
  if (!data.configured) {
    if (badge) { badge.textContent = 'NOT CONFIGURED'; badge.className = 'badge severity-high'; }
    container.innerHTML = '<div class="empty-state"><h3>No authorized scope configured</h3><p>Click Edit / Update Scope to register written authorization.</p></div>';
    return;
  }
  if (badge) { badge.textContent = 'AUTHORIZED'; badge.className = 'badge severity-low'; }
  const chips = (arr) => (arr || []).length ? arr.map((h) => `<span class="badge tag-neutral">${escapeHtml(h)}</span>`).join(' ') : '<span class="card-subtitle">none</span>';
  container.innerHTML = `
    <div class="scope-meta-grid">
      <div><div class="scope-meta-label">Program</div><div class="scope-meta-value">${escapeHtml(data.program)}</div></div>
      <div><div class="scope-meta-label">Authorized By</div><div class="scope-meta-value">${escapeHtml(data.authorized_by)}</div></div>
      <div><div class="scope-meta-label">Reference</div><div class="scope-meta-value"><code>${escapeHtml(data.authorization_ref)}</code></div></div>
      <div><div class="scope-meta-label">Residency</div><div class="scope-meta-value"><code>${escapeHtml(data.residency_region)}</code></div></div>
    </div>
    <p class="section-gap-xs"><strong>In Scope:</strong> ${chips(data.include)}</p>
    <p class="section-gap-xs"><strong>Excluded:</strong> ${chips(data.exclude)}</p>
    <p class="section-gap-xs"><strong>Allowed Ports:</strong> <code>${escapeHtml((data.allowed_ports || []).join(', '))}</code></p>
  `;
  const prog = document.getElementById('scope-program');
  if (prog) {
    prog.value = data.program || '';
    document.getElementById('scope-auth-by').value = data.authorized_by || '';
    document.getElementById('scope-auth-ref').value = data.authorization_ref || '';
    document.getElementById('scope-ports').value = (data.allowed_ports || [80, 443]).join(', ');
    document.getElementById('scope-include').value = (data.include || []).join('\n');
    document.getElementById('scope-exclude').value = (data.exclude || []).join('\n');
  }
}

async function testScopeGate() {
  const target = document.getElementById('scope-test-url')?.value.trim();
  const out = document.getElementById('scope-test-result');
  if (!target || !out) return;
  const res = await apiFetch('/api/scope/check', { method: 'POST', body: JSON.stringify({ target }) });
  out.innerHTML = res.allowed
    ? `<span class="badge severity-low">ALLOWED</span> Target <code>${escapeHtml(res.host)}:${res.port}</code> is inside the authorized scope.`
    : `<span class="badge severity-high">DENIED</span> ${escapeHtml(res.reason)}`;
}

async function saveScopeEditor(e) {
  e.preventDefault();
  const include = document.getElementById('scope-include').value.split('\n').map((s) => s.trim()).filter(Boolean);
  const exclude = document.getElementById('scope-exclude').value.split('\n').map((s) => s.trim()).filter(Boolean);
  const allowed_ports = document.getElementById('scope-ports').value.split(',').map((s) => Number(s.trim())).filter(Boolean);
  await apiFetch('/api/scope', {
    method: 'POST',
    body: JSON.stringify({
      program: document.getElementById('scope-program').value.trim(),
      authorized_by: document.getElementById('scope-auth-by').value.trim(),
      authorization_ref: document.getElementById('scope-auth-ref').value.trim(),
      include,
      exclude,
      allowed_ports,
    }),
  });
  document.getElementById('scope-editor-card').hidden = true;
  showToast('Authorized scope updated and logged to audit chain', 'success');
  await loadScopes();
}


async function loadTenants() {
  const tbody = document.getElementById('tenants-tbody');
  if (!tbody) return;
  const data = await apiFetch('/api/tenants');
  const items = data.items || [];
  tbody.innerHTML = items.map((tn) => `
    <tr>
      <td><code>${escapeHtml(tn.tenant_id)}</code></td>
      <td>${escapeHtml(tn.name)}</td>
      <td><span class="badge tag-neutral">${escapeHtml(tn.tier)}</span></td>
      <td><span class="badge severity-low">${escapeHtml(tn.status)}</span></td>
      <td>${tn.assessment_count || 0}</td>
      <td>${tn.user_count || 1}</td>
      <td>${formatDate(tn.created_at)}</td>
      <td><code>${escapeHtml(tn.residency_region || 'nepal-onprem')}</code></td>
    </tr>
  `).join('');
}

async function submitTenant() {
  const tenant_id = document.getElementById('tenant-name')?.value.trim();
  const display_name = document.getElementById('tenant-display')?.value.trim();
  const email = document.getElementById('tenant-email')?.value.trim();
  const tier = document.getElementById('tenant-tier')?.value || 'standard';
  if (!tenant_id || !display_name) return showToast('Tenant ID and display name required', 'warning');
  await apiFetch('/api/tenants', { method: 'POST', body: JSON.stringify({ tenant_id, display_name, email, tier }) });
  closeModal('modal-tenant');
  showToast('Tenant created', 'success');
  await loadTenants();
}

async function loadOrganizations() {
  const tbody = document.getElementById('orgs-tbody');
  if (!tbody) return;
  const data = await apiFetch('/api/v2/orgs?limit=100');
  state.orgState.orgs = data.items || [];
  if (!state.orgState.orgs.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="4" class="table-empty"><h3>No organizations</h3><p>Create an organization to share assessments across your team.</p></td></tr>';
    return;
  }
  tbody.innerHTML = state.orgState.orgs.map((org) => `
    <tr>
      <td>${escapeHtml(org.name)}</td>
      <td><code>${escapeHtml(org.slug)}</code></td>
      <td>${formatDate(org.created_at)}</td>
      <td><button class="btn btn-ghost btn-sm" data-open-org="${escapeHtml(org.org_id)}">Manage</button></td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-open-org]').forEach((btn) => {
    btn.addEventListener('click', () => openOrgDetail(btn.dataset.openOrg));
  });
}

async function openOrgDetail(orgId) {
  const org = state.orgState.orgs.find((o) => o.org_id === orgId);
  if (!org) return;
  state.orgState.activeOrg = org;
  document.getElementById('org-detail').hidden = false;
  setElementText('org-detail-name', org.name);
  setElementText('org-detail-meta', org.slug);
  document.getElementById('btn-create-team').hidden = false;
  document.getElementById('btn-add-member').hidden = false;
  const [teams, members] = await Promise.all([
    apiFetch(`/api/v2/orgs/${encodeURIComponent(orgId)}/teams`),
    apiFetch(`/api/v2/orgs/${encodeURIComponent(orgId)}/members`),
  ]);
  document.getElementById('teams-tbody').innerHTML = (teams.items || []).map((tm) => `<tr><td>${escapeHtml(tm.name)}</td><td><code>${escapeHtml(tm.slug)}</code></td><td>${formatDate(tm.created_at)}</td><td></td></tr>`).join('') || '<tr><td colspan="4" class="table-empty">No teams yet</td></tr>';
  document.getElementById('members-tbody').innerHTML = (members.items || []).map((m) => `<tr><td><code>${escapeHtml(m.user_id)}</code></td><td>${escapeHtml(m.role)}</td><td>${escapeHtml(m.status)}</td><td>${escapeHtml(m.team_id || '—')}</td><td></td></tr>`).join('') || '<tr><td colspan="5" class="table-empty">No members yet</td></tr>';
}


async function loadAudit() {
  const tbody = document.getElementById('audit-tbody');
  if (!tbody) return;
  const q = document.getElementById('audit-search')?.value || '';
  const ev = document.getElementById('audit-event-filter')?.value || 'all';
  const data = await apiFetch(`/api/audit?limit=100&q=${encodeURIComponent(q)}&event=${encodeURIComponent(ev)}`);
  const rows = data.audit_logs || [];
  if (!rows.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="6" class="table-empty"><p>No matching audit events</p></td></tr>';
    return;
  }
  tbody.innerHTML = rows.map((item) => `
    <tr>
      <td>${formatRelativeTime(item.timestamp)}</td>
      <td><span class="badge ${String(item.event || '').includes('denied') ? 'severity-high' : 'tag-info'}">${escapeHtml(item.event)}</span></td>
      <td>${escapeHtml(item.actor || item.tenant_id || 'system')}</td>
      <td><code>${escapeHtml(item.target || '--')}</code></td>
      <td class="audit-detail-cell">${escapeHtml(item.reason || item.profile || item.status || '')}</td>
      <td><code>${escapeHtml(String(item.chain_hash || '').slice(0, 12))}…</code></td>
    </tr>
  `).join('');
}


async function loadCompliance() {
  const container = document.getElementById('compliance-controls');
  if (!container) return;
  const region = document.getElementById('compliance-region-filter')?.value || 'all';
  const data = await apiFetch(`/api/compliance/overview?region=${encodeURIComponent(region)}`);
  const frameworks = data.frameworks || [];
  container.innerHTML = `
    <div class="kpi-row">
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Frameworks</span></div><div class="kpi-value">${data.frameworks_count}</div><div class="kpi-trend">${data.accuracy_verified ? 'Accuracy verified' : 'Check warnings'}</div></article>
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Controls</span></div><div class="kpi-value">${data.controls_count}</div><div class="kpi-trend">${escapeHtml(state.lang === 'ne' ? data.bs_date_ne : data.bs_date_en)}</div></article>
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Passing</span></div><div class="kpi-value">${data.passing_count}</div><div class="kpi-trend">Verified checks</div></article>
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Failing / Pending</span></div><div class="kpi-value">${data.failing_count} / ${data.pending_count || 0}</div><div class="kpi-trend">Requires attention</div></article>
    </div>
    ${frameworks.map((fw) => `
      <section class="card">
        <header class="card-header">
          <div>
            <h2 class="card-title">${escapeHtml(state.lang === 'ne' ? fw.name_ne : fw.name)} <span class="badge tag-neutral">${escapeHtml(fw.jurisdiction)}</span></h2>
            <p class="card-subtitle">${escapeHtml(fw.version)} · ${escapeHtml(fw.cadence)}</p>
          </div>
          <div class="inline-actions">
            <span class="badge ${fw.coverage >= 70 ? 'severity-low' : 'severity-medium'}">${fw.coverage}%</span>
            <button class="btn btn-secondary btn-sm" data-export-fw="${escapeHtml(fw.id)}">Export Evidence Pack</button>
          </div>
        </header>
        <div class="card-body">
          <p class="card-subtitle section-gap-xs"><strong>Regulator / Licensing Note:</strong> ${escapeHtml(fw.provider_licensing)}</p>
          <div class="table-wrapper section-gap-sm">
            <table class="data-table">
              <thead><tr><th>Clause</th><th>Control</th><th>Frequency</th><th>Status</th><th>Rationale</th></tr></thead>
              <tbody>
                ${(fw.control_details || []).map((c) => `
                  <tr>
                    <td><code>${escapeHtml(c.clause)}</code></td>
                    <td>${escapeHtml(c.title)}</td>
                    <td>${escapeHtml(c.frequency)}</td>
                    <td><span class="badge ${c.status === 'passing' ? 'severity-low' : c.status === 'failing' ? 'severity-high' : 'tag-neutral'}">${escapeHtml(c.status)}</span></td>
                    <td>${escapeHtml(c.rationale)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    `).join('')}
  `;
  container.querySelectorAll('[data-export-fw]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const pack = await apiFetch(`/api/compliance/evidence-pack/${encodeURIComponent(btn.dataset.exportFw)}?locale=${state.lang}`);
      downloadJsonFile(`ishastra-compliance-${btn.dataset.exportFw}-${state.lang}.json`, pack);
      showToast('Signed compliance evidence pack exported', 'success');
    });
  });
}


let lastControlBundleToken = null;

async function loadControls() {
  const data = await apiFetch('/api/controls/status');
  renderControls(data);
}

function renderControls(data) {
  const container = document.getElementById('controls-panel');
  if (!container) return;
  const summary = data.summary || {};
  const regBadge = document.getElementById('controls-registry-badge');
  if (regBadge) regBadge.textContent = `Registry ${data.registry_version || ''}`.trim();
  const controls = data.controls || [];
  const rows = controls.map((c) => {
    const attested = c.status === 'Attested';
    return `
      <tr>
        <td><code>${escapeHtml(c.clause)}</code></td>
        <td>${escapeHtml(c.title)}</td>
        <td><span class="badge ${attested ? 'severity-low' : 'severity-high'}">${escapeHtml(c.status)}</span></td>
        <td><code title="${escapeHtml(c.digest)}">${escapeHtml(String(c.digest || '').slice(0, 16))}…</code></td>
        <td>${escapeHtml((c.missing_signals || []).join(', ') || 'none')}</td>
      </tr>`;
  }).join('');
  container.innerHTML = `
    <div class="kpi-row">
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Posture Score</span></div><div class="kpi-value">${escapeHtml(String(summary.posture_score ?? 0))}</div><div class="kpi-trend">${escapeHtml(data.audit_chain_valid ? 'Audit chain valid' : 'Audit chain invalid')}</div></article>
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Attested</span></div><div class="kpi-value">${escapeHtml(String(summary.attested ?? 0))}</div><div class="kpi-trend">Controls with evidence attached</div></article>
      <article class="kpi-card"><div class="kpi-header"><span class="kpi-label">Unproven</span></div><div class="kpi-value">${escapeHtml(String(summary.unproven ?? 0))}</div><div class="kpi-trend">Missing evidence or signals</div></article>
    </div>
    <section class="card">
      <header class="card-header"><h2 class="card-title">NRB CRG 2023 &amp; NTA 2077 Clause Controls</h2></header>
      <div class="card-body p-0">
        <div class="table-wrapper" role="region" aria-label="Regulatory controls table" tabindex="0">
          <table class="data-table">
            <thead><tr><th scope="col">Clause</th><th scope="col">Control</th><th scope="col">Status</th><th scope="col">Evidence Digest</th><th scope="col">Missing Signals</th></tr></thead>
            <tbody>${rows || '<tr class="table-empty-row"><td colspan="5" class="table-empty"><p>No controls registered</p></td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </section>`;
}

async function attestControls() {
  const data = await apiFetch('/api/controls/attest', { method: 'POST', body: JSON.stringify({}) });
  lastControlBundleToken = data.bundle?.token || null;
  const card = document.getElementById('controls-bundle-card');
  if (card) card.hidden = false;
  setElementText('controls-bundle-line', `Bundle ${data.bundle?.bundle_id || ''} · ${data.summary?.attested ?? 0}/${data.summary?.total ?? 0} controls attested`);
  setElementText('controls-bundle-digest', `digest: ${data.bundle?.digest || ''}`);
  const verifyBtn = document.getElementById('btn-verify-control-bundle');
  if (verifyBtn) verifyBtn.disabled = !lastControlBundleToken;
  renderControls({ registry_version: data.registry_version, audit_chain_valid: data.audit_chain_valid, summary: data.summary, controls: data.controls });
  showToast(`${data.summary?.attested ?? 0} of ${data.summary?.total ?? 0} controls attested with a signed bundle`, 'success', 'Controls Attested');
}

async function verifyControlBundle() {
  if (!lastControlBundleToken) {
    showToast('Run an evidence scan first', 'warning');
    return;
  }
  const data = await apiFetch('/api/controls/auditor/verify', { method: 'POST', body: JSON.stringify({ token: lastControlBundleToken }) });
  const badge = document.getElementById('controls-bundle-verified');
  if (badge) {
    badge.textContent = data.valid ? 'VERIFIED' : 'FAILED';
    badge.className = `badge ${data.valid ? 'severity-low' : 'severity-high'}`;
  }
  setElementText('controls-bundle-digest', `digest: ${data.digest || ''}\nrecomputed: ${data.recomputed_digest || ''}\ncontrols checked: ${data.control_count ?? 0}`);
  showToast(data.detail || (data.valid ? 'Bundle verified' : 'Verification failed'), data.valid ? 'success' : 'error', 'Bundle Verifier');
}

async function loadEvidence() {
  const bundlesData = await apiFetch('/api/evidence');
  const tbody = document.getElementById('evidence-tbody');
  if (!tbody) return;
  const items = bundlesData.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="7" class="table-empty"><h3>No evidence bundles yet</h3><p>Run an assessment, then click Generate Signed Bundle.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((b) => `
    <tr>
      <td><code>${escapeHtml(b.bundle_id)}</code></td>
      <td><code>${escapeHtml(b.target)}</code></td>
      <td>${escapeHtml(b.framework_id)}</td>
      <td><code>${escapeHtml(b.residency_region)}</code></td>
      <td>${escapeHtml(b.generated_bs)}</td>
      <td><code>${escapeHtml(b.signature_preview)}…</code></td>
      <td>
        <button class="btn btn-ghost btn-sm" data-load-bundle="${escapeHtml(b.bundle_id)}">Verify</button>
        <button class="btn btn-ghost btn-sm" data-dl-bundle="${escapeHtml(b.bundle_id)}">Download</button>
      </td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-load-bundle]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const full = await apiFetch(`/api/evidence/${encodeURIComponent(btn.dataset.loadBundle)}`);
      document.getElementById('evidence-verify-input').value = JSON.stringify(full, null, 2);
      await verifyEvidenceBundle();
    });
  });
  tbody.querySelectorAll('[data-dl-bundle]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const full = await apiFetch(`/api/evidence/${encodeURIComponent(btn.dataset.dlBundle)}`);
      downloadJsonFile(`ishastra-bundle-${btn.dataset.dlBundle}.json`, full);
      showToast('Bundle downloaded', 'success');
    });
  });
}

async function generateEvidenceBundle() {
  const framework_id = document.getElementById('evidence-framework')?.value || 'nta-2077';
  const locale = document.getElementById('evidence-locale')?.value || state.lang;
  const bundle = await apiFetch('/api/evidence/generate', {
    method: 'POST',
    body: JSON.stringify({ framework_id, locale }),
  });
  document.getElementById('evidence-verify-input').value = JSON.stringify(bundle, null, 2);
  setElementText('evidence-status-badge', 'SIGNED');
  showToast(`Signed bundle ${bundle.manifest.bundle_id} generated`, 'success');
  await loadEvidence();
}

async function verifyEvidenceBundle() {
  const out = document.getElementById('evidence-verify-result');
  let parsed;
  try {
    parsed = JSON.parse(document.getElementById('evidence-verify-input')?.value || '{}');
  } catch {
    if (out) out.innerHTML = '<span class="badge severity-high">INVALID JSON</span>';
    return;
  }
  const res = await apiFetch('/api/evidence/verify', { method: 'POST', body: JSON.stringify({ bundle: parsed }) });
  if (out) {
    out.innerHTML = res.valid
      ? `<span class="badge severity-low">VALID</span> ${escapeHtml(res.detail)}`
      : `<span class="badge severity-high">TAMPERED</span> ${escapeHtml(res.detail)}`;
  }
}


async function loadPtaas() {
  const data = await apiFetch('/api/ptaas/reviews');
  setElementText('ptaas-credits-badge', `Retest Credits: ${data.retest_credits ?? 0}`);
  const tbody = document.getElementById('ptaas-tbody');
  if (!tbody) return;
  const items = data.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="7" class="table-empty"><p>No human validation reviews assigned yet.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((r) => `
    <tr>
      <td><code>${escapeHtml(r.id)}</code></td>
      <td><code>${escapeHtml(r.target)}</code></td>
      <td>${escapeHtml(r.reviewer)}<div class="card-subtitle">${escapeHtml(r.reviewer_credentials)}</div></td>
      <td><span class="badge ${r.status === 'verified' ? 'severity-low' : 'tag-neutral'}">${escapeHtml(r.status)}</span></td>
      <td>${escapeHtml(r.exploitability_notes || 'Pending manual validation')}</td>
      <td><code>${r.attestation_hash ? escapeHtml(r.attestation_hash.slice(0, 14)) + '…' : '—'}</code></td>
      <td class="cell-actions">
        <button class="btn btn-secondary btn-sm" data-rev-status="verified" data-rev-id="${escapeHtml(r.id)}">Sign Off</button>
        <button class="btn btn-ghost btn-sm" data-rev-status="retest_requested" data-rev-id="${escapeHtml(r.id)}">Retest</button>
      </td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-rev-status]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const notes = btn.dataset.revStatus === 'verified'
        ? 'Manually validated by independent reviewer; signed attestation recorded.'
        : 'Retest requested following remediation.';
      await apiFetch(`/api/ptaas/reviews/${encodeURIComponent(btn.dataset.revId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: btn.dataset.revStatus, exploitability_notes: notes }),
      });
      showToast(`Review updated to ${btn.dataset.revStatus}`, 'success');
      await loadPtaas();
    });
  });
}


let activePublicPassportUrl = '';

async function copyTextSafe(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(String(text || ''));
    showToast(label, 'success');
  } catch {
    showToast('Copy manually from the verification field.', 'info');
  }
}

function formatCountdown(seconds) {
  const s = Math.max(0, Number(seconds) || 0);
  if (s === 0) return 'SLA window ended';
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  return `${hrs}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s left`;
}

function tierBadgeClass(tier) {
  if (tier === 'Platinum Verified' || tier === 'Verified') return 'severity-low';
  if (tier === 'Provisional') return 'severity-medium';
  return 'severity-high';
}

async function loadPassports() {
  const data = await apiFetch('/api/passports');
  const sum = data.summary || {};
  setElementText('pst-kpi-verified', sum.verified ?? 0);
  setElementText('pst-kpi-total', `${sum.total ?? 0} total vendors`);
  setElementText('pst-kpi-avg', sum.avg_score ?? 0);
  setElementText('pst-kpi-action', `${sum.action_required ?? 0} action required`);

  const tbody = document.getElementById('passports-tbody');
  if (!tbody) return;
  const items = data.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="8" class="table-empty"><p>No vendor Trust Passports issued yet.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((p) => {
    const probe = p.last_probe;
    let probeHtml = '<span class="card-subtitle">Not run</span>';
    if (probe) {
      if (probe.mode === 'live_checked') {
        probeHtml = `<span class="badge severity-low">LIVE ${safeNum(probe.headers_score)}%</span>`;
      } else if (probe.mode === 'challenge_blocked') {
        probeHtml = '<span class="badge severity-medium" title="Target returned an anti-bot challenge; headers were not scored">Anti-bot Challenge</span>';
      } else {
        probeHtml = '<span class="badge tag-neutral" title="Outbound egress unreachable in sandbox">Sandbox Unreachable</span>';
      }
    }
    return `
      <tr>
        <td>
          <strong>${escapeHtml(p.org_name)}</strong>
          <div class="card-subtitle"><code>${escapeHtml(p.domain)}</code> · ${escapeHtml(p.country)}</div>
        </td>
        <td>${escapeHtml(p.category)}</td>
        <td>
          <span class="badge ${tierBadgeClass(p.tier)}">${safeNum(p.score)}/100 · ${escapeHtml(p.tier)}</span>
        </td>
        <td>${p.signals?.backup_dr_tested ? '<span class="badge severity-low">Tested</span>' : '<span class="badge severity-high">Missing</span>'}</td>
        <td>${p.signals?.patch_sla_ready ? '<span class="badge severity-low">Ready</span>' : '<span class="badge severity-medium">Pending</span>'}</td>
        <td>${probeHtml}</td>
        <td>${escapeHtml(p.expires_bs || '--')}</td>
        <td class="cell-actions">
          <button class="btn btn-secondary btn-sm" type="button" data-open-passport="${escapeHtml(p.id)}">Public Card</button>
          <button class="btn btn-ghost btn-sm" type="button" data-probe-passport="${escapeHtml(p.id)}">Live Probe</button>
          <button class="btn btn-ghost btn-sm" type="button" data-copy-passport-token="${escapeHtml(p.token)}">Copy Token</button>
          <button class="btn btn-ghost btn-sm" type="button" data-del-passport="${escapeHtml(p.id)}">Remove</button>
        </td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('[data-open-passport]').forEach((btn) => {
    btn.addEventListener('click', () => openPublicPassportModal(btn.dataset.openPassport).catch((e) => showToast(e.message, 'error')));
  });
  tbody.querySelectorAll('[data-probe-passport]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      btn.textContent = 'Probing…';
      try {
        const res = await apiFetch(`/api/passports/${encodeURIComponent(btn.dataset.probePassport)}/probe`, { method: 'POST', body: JSON.stringify({}) });
        if (res.probe.mode === 'live_checked') {
          showToast(`Live check complete: HTTP ${res.probe.status_code}, header score ${res.probe.headers_score}%`, 'success', 'Safe Header Probe');
        } else if (res.probe.mode === 'challenge_blocked') {
          showToast(res.probe.reason || 'Target returned an anti-bot challenge.', 'warning', 'Anti-bot Challenge');
        } else {
          showToast(res.probe.reason || 'Outbound probe unreachable in this sandbox.', 'warning', 'Sandbox Network Notice');
        }
        await loadPassports();
      } catch (err) {
        showToast(err.message, 'error', 'Probe Blocked');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Live Probe';
      }
    });
  });
  tbody.querySelectorAll('[data-copy-passport-token]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tok = btn.dataset.copyPassportToken;
      const input = document.getElementById('pst-verify-input');
      if (input) input.value = tok;
      copyTextSafe(tok, 'Passport token copied & loaded into verifier');
    });
  });
  tbody.querySelectorAll('[data-del-passport]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await apiFetch(`/api/passports/${encodeURIComponent(btn.dataset.delPassport)}`, { method: 'DELETE' });
      showToast('Trust Passport removed', 'info');
      await loadPassports();
    });
  });
}

async function openPublicPassportModal(passportId) {
  const res = await fetch(`/api/public/passport/${encodeURIComponent(passportId)}`);
  if (!res.ok) throw new Error('Could not load public Trust Passport');
  const p = await res.json();
  activePublicPassportUrl = `${window.location.origin}/api/public/passport/${encodeURIComponent(passportId)}`;
  const body = document.getElementById('passport-public-content');
  if (!body) return;
  body.innerHTML = `
    <div class="passport-cert">
      <div class="passport-cert-header">
        <div>
          <h3 class="passport-cert-title">${escapeHtml(p.org_name)}</h3>
          <p class="card-subtitle rollcall-meta"><code>${escapeHtml(p.domain)}</code> · ${escapeHtml(p.category)} · ${escapeHtml(p.country)}</p>
        </div>
        <span class="badge ${tierBadgeClass(p.tier)} passport-score-badge">${safeNum(p.score)}/100 · ${escapeHtml(p.tier)}</span>
      </div>
      <div class="passport-meta-grid">
        <div><strong>Issued (BS):</strong> ${escapeHtml(p.issued_bs)}</div>
        <div><strong>Expires (BS):</strong> ${escapeHtml(p.expires_bs)}</div>
        <div><strong>Residency:</strong> <code>${escapeHtml(p.residency_region)}</code></div>
        <div><strong>Frameworks:</strong> ${escapeHtml((p.frameworks || []).join(', '))}</div>
      </div>
      <h4 class="section-gap-md">Control Breakdown</h4>
      <ul class="passport-breakdown section-gap-sm">
        ${(p.breakdown || []).map((b) => `
          <li>
            <span class="breakdown-label"><span class="breakdown-status ${b.met ? 'is-met' : 'is-gap'}">${b.met ? 'Met' : 'Open'}</span>${escapeHtml(b.label)}</span>
            <strong>${safeNum(b.points)}/${safeNum(b.max)}</strong>
          </li>
        `).join('')}
      </ul>
      ${p.last_probe_summary ? `
        <p class="section-gap-sm mono-xs">
          <strong>Last Safe Probe:</strong> ${escapeHtml(p.last_probe_summary.mode)}
          ${p.last_probe_summary.headers_score !== null ? ` · Header Score ${safeNum(p.last_probe_summary.headers_score)}%` : ''}
        </p>
      ` : ''}
      <div class="form-group section-gap-sm">
        <label class="form-label">Signed Verification Token</label>
        <input type="text" class="input input-mono mono-xs" readonly value="${escapeHtml(p.token)}">
      </div>
      <p class="card-subtitle section-gap-sm mono-xs">${escapeHtml(p.disclaimer)}</p>
    </div>
  `;
  openModal('modal-passport-public');
}

async function loadPermits() {
  const data = await apiFetch('/api/permits');
  const tbody = document.getElementById('permits-tbody');
  if (!tbody) return;
  const items = data.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="6" class="table-empty"><p>No Safe-Harbor Permits issued yet.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((p) => `
    <tr>
      <td><code>${escapeHtml(p.id)}</code><div class="card-subtitle">${escapeHtml(p.program)}</div></td>
      <td><strong>${escapeHtml(p.tester_name)}</strong><div class="card-subtitle">${escapeHtml(p.tester_org)}</div></td>
      <td><code>${escapeHtml((p.hosts || []).join(', '))}</code></td>
      <td>${escapeHtml(p.valid_until_bs || '--')}</td>
      <td><span class="badge ${p.status === 'active' ? 'severity-low' : 'severity-high'}">${escapeHtml(p.status.toUpperCase())}</span></td>
      <td class="cell-actions">
        <button class="btn btn-secondary btn-sm" type="button" data-copy-permit="${escapeHtml(p.token)}">Copy Token</button>
        ${p.status === 'active' ? `<button class="btn btn-danger btn-sm" type="button" data-revoke-permit="${escapeHtml(p.id)}">Revoke (Kill-Switch)</button>` : ''}
      </td>
    </tr>
  `).join('');

  tbody.querySelectorAll('[data-copy-permit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tok = btn.dataset.copyPermit;
      const input = document.getElementById('prm-verify-input');
      if (input) input.value = tok;
      copyTextSafe(tok, 'Permit token copied & loaded into verifier');
    });
  });
  tbody.querySelectorAll('[data-revoke-permit]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await apiFetch(`/api/permits/${encodeURIComponent(btn.dataset.revokePermit)}/revoke`, { method: 'POST' });
      showToast('Safe-Harbor Permit instantly revoked via kill-switch', 'warning');
      await loadPermits();
    });
  });
}

function renderExecutiveReportPreview(report) {
  const container = document.getElementById('executive-report-content');
  if (!container) return;
  const sev = report.posture?.severities || {};
  const cryptoInfo = report.cryptographic_integrity || {};
  const infra = report.sovereign_infrastructure || {};
  const posture = report.posture || {};
  const topFindings = report.top_findings || [];
  const frameworks = report.framework_compliance || [];

  container.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;padding:14px;border:1px solid var(--border-subtle);border-radius:8px;background:var(--bg-surface);">
        <div>
          <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.6px;color:var(--text-secondary);">Official Audit Dossier</div>
          <div style="font-family:var(--font-mono);font-size:13px;font-weight:600;margin-top:2px;">${escapeHtml(report.report_id)}</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">
            BS: ${escapeHtml(report.bs_date_en || '--')} · Tenant: <code>${escapeHtml(report.tenant_id)}</code> (${escapeHtml(report.tenant_tier)})
          </div>
        </div>
        <div style="text-align:right;">
          <div style="font-size:32px;font-weight:800;line-height:1;color:${escapeHtml(posture.rating_color || '#10b981')};">${Number(posture.score) || 0}<span style="font-size:14px;color:var(--text-secondary);font-weight:500;">/100</span></div>
          <div style="margin-top:6px;"><span class="badge ${posture.score >= 70 ? 'severity-low' : 'severity-high'}">${escapeHtml(posture.rating || 'EVALUATED')}</span></div>
        </div>
      </div>

      <div class="kpi-row" style="grid-template-columns:repeat(auto-fit, minmax(80px, 1fr));gap:8px;">
        <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Critical</div><div class="kpi-value" style="font-size:20px;color:#dc2626;">${Number(sev.critical) || 0}</div></div>
        <div class="kpi-card" style="padding:10px;"><div class="kpi-label">High</div><div class="kpi-value" style="font-size:20px;color:#ea580c;">${Number(sev.high) || 0}</div></div>
        <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Medium</div><div class="kpi-value" style="font-size:20px;color:#d97706;">${Number(sev.medium) || 0}</div></div>
        <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Low</div><div class="kpi-value" style="font-size:20px;color:#16a34a;">${Number(sev.low) || 0}</div></div>
        <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Info</div><div class="kpi-value" style="font-size:20px;color:#0284c7;">${Number(sev.info) || 0}</div></div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(220px, 1fr));gap:12px;">
        <div style="padding:12px;border:1px solid var(--border-subtle);border-radius:8px;background:var(--bg-surface);font-size:12px;">
          <div style="font-weight:700;margin-bottom:6px;">Cryptographic Audit Chain</div>
          <div>Status: <span class="badge ${cryptoInfo.valid ? 'severity-low' : 'severity-high'}">${cryptoInfo.valid ? 'VERIFIED' : 'INVALID'}</span> (${Number(cryptoInfo.chain_length) || 0} blocks)</div>
          <div style="margin-top:6px;word-break:break-all;font-family:var(--font-mono);font-size:11px;color:var(--text-secondary);">Head: ${escapeHtml(String(cryptoInfo.head_hash || '').slice(0, 32))}…</div>
        </div>
        <div style="padding:12px;border:1px solid var(--border-subtle);border-radius:8px;background:var(--bg-surface);font-size:12px;">
          <div style="font-weight:700;margin-bottom:6px;">Sovereign Infrastructure</div>
          <div>Engine: <strong>${escapeHtml(infra.storage_engine || '--')}</strong></div>
          <div>Residency: <code>${escapeHtml(infra.residency_region || '--')}</code> · MFA: ${infra.mfa_enforced ? 'Enabled' : 'Optional'}</div>
        </div>
      </div>

      <div>
        <h3 style="font-size:13px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;">Top Open Findings (${topFindings.length})</h3>
        ${topFindings.length ? `
          <div class="table-wrapper" style="overflow-x:auto;">
            <table class="data-table" style="width:100%;table-layout:fixed;">
              <thead>
                <tr>
                  <th style="width:36%;">Finding</th>
                  <th style="width:16%;">Severity</th>
                  <th style="width:32%;">Asset</th>
                  <th style="width:16%;">CWE</th>
                </tr>
              </thead>
              <tbody>
                ${topFindings.slice(0, 8).map((f) => `
                  <tr>
                    <td style="word-break:break-word;overflow-wrap:anywhere;">${escapeHtml(f.title)}</td>
                    <td><span class="badge severity-${escapeHtml(f.severity)}">${escapeHtml(String(f.severity || '').toUpperCase())}</span></td>
                    <td style="word-break:break-word;overflow-wrap:anywhere;"><code style="word-break:break-all;overflow-wrap:anywhere;white-space:normal;">${escapeHtml(f.asset)}</code></td>
                    <td style="white-space:nowrap;"><code>${escapeHtml(f.cwe || 'N/A')}</code></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="card-subtitle">No active open security findings across monitored assets.</p>'}
      </div>

      <div>
        <h3 style="font-size:13px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;">Compliance Benchmarks (${frameworks.length})</h3>
        <div class="table-wrapper">
          <table class="data-table">
            <thead><tr><th>Framework</th><th>Pass</th><th>Fail</th><th>Pending</th><th>Score</th></tr></thead>
            <tbody>
              ${frameworks.slice(0, 6).map((c) => `
                <tr>
                  <td>${escapeHtml(c.name)}</td>
                  <td>${Number(c.passing) || 0}</td>
                  <td>${Number(c.failing) || 0}</td>
                  <td>${Number(c.pending) || 0}</td>
                  <td><strong>${Number(c.compliance_percentage) || 0}%</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div style="font-family:var(--font-mono);font-size:11px;color:var(--text-secondary);word-break:break-all;">
        HMAC-SHA256 Seal: ${escapeHtml(String(report.signature || '').slice(0, 48))}…
      </div>
    </div>
  `;
}

async function openExecutiveReportModal() {
  if (isSignedOutGate()) {
    openModal('modal-signin');
    return;
  }
  const container = document.getElementById('executive-report-content');
  if (container) {
    container.innerHTML = '<div class="modal-loading-state">Generating signed Executive Audit Dossier…</div>';
  }
  openModal('modal-executive-report');
  const report = await apiFetch('/api/reports/executive?format=json');
  state.latestExecutiveReport = report;
  renderExecutiveReportPreview(report);
}

async function printExecutiveReport() {
  const headers = await getAuthHeaders();
  const res = await fetch('/api/reports/executive?format=html', { headers });
  if (!res.ok) {
    const err = await res.json().catch(() => null);
    throw new Error(err?.detail || `Failed to load printable dossier (${res.status})`);
  }
  const html = await res.text();
  let frame = document.getElementById('exec-report-print-frame');
  if (!frame) {
    frame = document.createElement('iframe');
    frame.id = 'exec-report-print-frame';
    frame.setAttribute('aria-hidden', 'true');
    frame.style.position = 'fixed';
    frame.style.width = '0';
    frame.style.height = '0';
    frame.style.border = '0';
    frame.style.opacity = '0';
    frame.style.pointerEvents = 'none';
    document.body.appendChild(frame);
    frame.addEventListener('load', () => {
      try {
        frame.contentWindow?.focus();
        frame.contentWindow?.print();
      } catch {
        showToast('Print dialog blocked by browser; use Export JSON instead.', 'info');
      }
    });
  }
  frame.srcdoc = html;
}

async function downloadExecutiveReportJson() {
  const report = state.latestExecutiveReport || await apiFetch('/api/reports/executive?format=json');
  state.latestExecutiveReport = report;
  downloadJsonFile(`ishastra-executive-report-${Date.now()}.json`, report);
  showToast('Executive audit report exported (JSON)', 'success');
}

function applyScheduleDataToModal(data) {
  const enabledEl = document.getElementById('sched-enabled');
  const freqEl = document.getElementById('sched-frequency');
  const profEl = document.getElementById('sched-profile');
  if (enabledEl) enabledEl.checked = Boolean(data.enabled);
  if (freqEl && data.frequency) freqEl.value = data.frequency;
  if (profEl && data.profile) {
    const hasOption = Array.from(profEl.options).some((opt) => opt.value === data.profile);
    if (hasOption) profEl.value = data.profile;
  }
  const nextIso = data.next_run_iso || (data.next_run_at ? new Date(Number(data.next_run_at) * 1000).toISOString() : null);
  const lastIso = data.last_run_iso || (data.last_run_at ? new Date(Number(data.last_run_at) * 1000).toISOString() : null);
  setElementText('sched-next-run', nextIso ? new Date(nextIso).toLocaleString() : (data.enabled ? 'Pending next interval' : 'Disabled'));
  setElementText('sched-last-run', lastIso ? new Date(lastIso).toLocaleString() : 'Never executed');
  if (data.storage_engine) {
    setElementText('sched-storage-engine', `${data.storage_engine} (${data.residency_region || 'nepal-onprem'})`);
  }
}

async function openSchedulesModal() {
  if (isSignedOutGate()) {
    openModal('modal-signin');
    return;
  }
  openModal('modal-schedules');
  const data = await apiFetch('/api/schedules');
  applyScheduleDataToModal(data);
}

async function saveScheduleSettings(e) {
  e.preventDefault();
  const enabled = Boolean(document.getElementById('sched-enabled')?.checked);
  const frequency = document.getElementById('sched-frequency')?.value || 'daily';
  const profile = document.getElementById('sched-profile')?.value || 'quick-evidence';
  const res = await apiFetch('/api/schedules', {
    method: 'POST',
    body: JSON.stringify({ enabled, frequency, profile }),
  });
  if (res.schedule) applyScheduleDataToModal(res.schedule);
  showToast('Continuous audit schedule saved', 'success');
}

async function triggerScheduleNow() {
  const btn = document.getElementById('btn-trigger-schedule-now');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Running…';
  }
  try {
    const res = await apiFetch('/api/schedules/run', { method: 'POST' });
    const summary = res.summary || {};
    showToast(`Scheduled scan finished: ${summary.success_count ?? 0}/${summary.target_count ?? 0} target(s) evaluated`, 'success');
    const latest = await apiFetch('/api/schedules');
    applyScheduleDataToModal(latest);
    if (state.currentView === 'dashboard' || state.currentView === 'assessments') {
      await loadViewData(state.currentView);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Trigger Scan Now';
    }
  }
}


function initSettingsNav() {
  const navItems = document.querySelectorAll('.settings-nav-item');
  const panels = document.querySelectorAll('.settings-panel');
  navItems.forEach((item) => {
    item.addEventListener('click', () => {
      const target = item.dataset.setting;
      navItems.forEach((n) => n.classList.toggle('active', n === item));
      panels.forEach((p) => {
        const match = p.id === `setting-${target}`;
        p.classList.toggle('active', match);
        p.hidden = !match;
      });
    });
  });
}

async function loadSettings() {
  if (isSignedOutGate()) {
    renderApiKeys([]);
    return;
  }
  const [settings, keysData, intData, mfaData] = await Promise.all([
    apiFetch('/api/settings'),
    apiFetch('/api/auth/api-keys'),
    apiFetch('/api/integrations'),
    apiFetch('/api/auth/mfa/status'),
  ]);
  const orgInput = document.getElementById('setting-org-name');
  if (orgInput) orgInput.value = settings.org_name || '';
  if (document.getElementById('setting-timezone')) document.getElementById('setting-timezone').value = settings.timezone || 'Asia/Kathmandu';
  if (document.getElementById('setting-date-format')) document.getElementById('setting-date-format').value = settings.date_format || 'BS';
  if (document.getElementById('setting-residency')) document.getElementById('setting-residency').value = settings.residency_region || 'nepal-onprem';
  if (document.getElementById('setting-session-timeout')) document.getElementById('setting-session-timeout').value = settings.session_timeout_minutes || 60;
  if (document.getElementById('setting-require-mfa')) document.getElementById('setting-require-mfa').checked = Boolean(settings.mfa_required);
  if (document.getElementById('setting-retention-days')) document.getElementById('setting-retention-days').value = settings.retention_days || 365;
  if (document.getElementById('setting-audit-retention')) document.getElementById('setting-audit-retention').value = settings.audit_retention_days || 2555;

  renderApiKeys(keysData.keys || []);
  renderIntegrations(intData.items || []);
  renderMfaStatus(mfaData);
}

function renderApiKeys(keys) {
  const tbody = document.getElementById('api-keys-tbody');
  if (!tbody) return;
  if (!keys.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="7" class="table-empty"><h3>No API keys</h3><p>Click Create API Key to generate one.</p></td></tr>';
    return;
  }
  tbody.innerHTML = keys.map((k) => `
    <tr>
      <td>${escapeHtml(k.name)}</td>
      <td><code>${escapeHtml(k.prefix)}…</code></td>
      <td>${escapeHtml(k.tier)}</td>
      <td><span class="badge ${k.active ? 'severity-low' : 'tag-neutral'}">${k.active ? 'Active' : 'Revoked'}</span></td>
      <td>${k.last_used ? formatRelativeTime(k.last_used) : 'Never'}</td>
      <td>${formatDate(k.created_at)}</td>
      <td>${k.active ? `<button class="btn btn-ghost btn-sm" data-revoke-key="${escapeHtml(k.id)}">Revoke</button>` : ''}</td>
    </tr>
  `).join('');
  tbody.querySelectorAll('[data-revoke-key]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await apiFetch(`/api/auth/api-keys/${encodeURIComponent(btn.dataset.revokeKey)}`, { method: 'DELETE' });
      showToast('API key revoked', 'info');
      await loadSettings();
    });
  });
}

function renderIntegrations(items) {
  const container = document.getElementById('integrations-list');
  if (!container) return;
  container.innerHTML = items.map((it) => `
    <div class="card">
      <div class="card-body">
        <div class="rollcall-header">
          <div>
            <h3 class="card-title">${escapeHtml(it.name)}</h3>
            <span class="card-subtitle">${it.secret_configured ? 'Secret stored securely on server' : 'No secret configured'}</span>
          </div>
          <span class="badge ${it.enabled ? 'severity-low' : 'tag-neutral'}">${it.enabled ? 'Enabled' : 'Disabled'}</span>
        </div>
        <div class="form-grid-auto-end section-gap-sm">
          <div class="form-group">
            <label class="form-label">Endpoint URL (SSRF-checked)</label>
            <input type="url" class="input" data-int-url="${escapeHtml(it.id)}" value="${escapeHtml(it.url || '')}" placeholder="https://hooks.example.com/...">
          </div>
          <div class="form-group">
            <label class="form-label">Signing Secret / Token</label>
            <input type="password" class="input" data-int-secret="${escapeHtml(it.id)}" placeholder="${it.secret_configured ? '•••••••• (unchanged)' : 'Enter secret'}">
          </div>
          <div class="inline-actions">
            <button class="btn btn-primary btn-sm" type="button" data-int-save="${escapeHtml(it.id)}">Save</button>
            <button class="btn btn-secondary btn-sm" type="button" data-int-test="${escapeHtml(it.id)}">Test</button>
          </div>
        </div>
      </div>
    </div>
  `).join('');

  container.querySelectorAll('[data-int-save]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.intSave;
      const url = container.querySelector(`[data-int-url="${id}"]`)?.value.trim() || '';
      const secret = container.querySelector(`[data-int-secret="${id}"]`)?.value.trim() || '';
      await apiFetch(`/api/integrations/${encodeURIComponent(id)}`, {
        method: 'PUT',
        body: JSON.stringify({ url, enabled: Boolean(url), ...(secret ? { secret } : {}) }),
      });
      showToast(`${id} integration saved`, 'success');
      await loadSettings();
    });
  });
  container.querySelectorAll('[data-int-test]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.intTest;
      const res = await apiFetch(`/api/integrations/${encodeURIComponent(id)}/test`, { method: 'POST' });
      showToast(`${id}: ${res.detail}`, 'success');
    });
  });
}

function renderMfaStatus(data) {
  const badge = document.getElementById('mfa-status-badge');
  const disableBtn = document.getElementById('btn-mfa-disable');
  const disableCode = document.getElementById('mfa-disable-code');
  const setupBtn = document.getElementById('btn-mfa-setup');
  if (badge) {
    badge.textContent = data.enabled ? `ENABLED (${data.recovery_codes_remaining} recovery left)` : 'NOT ENABLED';
    badge.className = `badge ${data.enabled ? 'severity-low' : 'tag-neutral'}`;
  }
  if (disableBtn) disableBtn.hidden = !data.enabled;
  if (disableCode) disableCode.hidden = !data.enabled;
  if (setupBtn) setupBtn.hidden = Boolean(data.enabled);
}


async function updateApiStatus() {
  const indicator = document.querySelector('.status-indicator');
  const text = document.getElementById('api-status-text');
  try {
    const res = await fetch('/api/health');
    if (indicator) indicator.dataset.status = res.ok ? 'connected' : 'error';
    if (text) text.textContent = res.ok ? t().connected : t().offline;
  } catch {
    if (indicator) indicator.dataset.status = 'error';
    if (text) text.textContent = t().offline;
  }
}


document.addEventListener('DOMContentLoaded', async () => {
  state.theme = localStorage.getItem('ishastra_theme') || 'light';
  sessionStorage.removeItem('ishastra_api_key');
  applyTheme();
  applyLanguage();
  initSettingsNav();

  document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  document.getElementById('mobile-menu-btn')?.addEventListener('click', () => {
    setSidebarOpen(!document.getElementById('sidebar')?.classList.contains('open'));
  });
  document.getElementById('sidebar-overlay')?.addEventListener('click', () => setSidebarOpen(false));
  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    state.theme = state.theme === 'light' ? 'dark' : 'light';
    applyTheme();
  });
  document.getElementById('mobile-theme-toggle')?.addEventListener('click', () => {
    state.theme = state.theme === 'light' ? 'dark' : 'light';
    applyTheme();
  });
  document.getElementById('mobile-lang-toggle')?.addEventListener('click', toggleLanguage);
  document.getElementById('lang-toggle')?.addEventListener('click', toggleLanguage);

  document.querySelectorAll('[data-action="new-assessment"]').forEach((el) => el.addEventListener('click', openAssessmentModal));
  document.querySelectorAll('[data-action="new-policy"]').forEach((el) => el.addEventListener('click', openPolicyModal));
  document.querySelectorAll('[data-action="new-scope"]').forEach((el) => el.addEventListener('click', () => switchView('scopes')));
  document.querySelectorAll('[data-action="new-tenant"]').forEach((el) => el.addEventListener('click', () => openModal('modal-tenant')));
  document.getElementById('btn-view-all-activity')?.addEventListener('click', () => switchView('audit'));
  document.getElementById('trends-period')?.addEventListener('change', () => loadTrendsChart().catch(() => {}));

  document.getElementById('btn-run-assessment')?.addEventListener('click', openAssessmentModal);
  document.getElementById('btn-first-assessment')?.addEventListener('click', openAssessmentModal);
  document.getElementById('btn-confirm-assessment')?.addEventListener('click', (e) => { e.preventDefault(); submitAssessment().catch((err) => showToast(err.message, 'error')); });

  document.getElementById('btn-add-target')?.addEventListener('click', () => openModal('modal-target'));
  document.getElementById('btn-first-target')?.addEventListener('click', () => openModal('modal-target'));
  document.getElementById('btn-confirm-target')?.addEventListener('click', (e) => { e.preventDefault(); submitTarget().catch((err) => showToast(err.message, 'error')); });

  document.getElementById('btn-create-policy')?.addEventListener('click', openPolicyModal);
  document.getElementById('btn-first-policy')?.addEventListener('click', openPolicyModal);
  document.getElementById('btn-confirm-policy')?.addEventListener('click', (e) => { e.preventDefault(); submitPolicy().catch((err) => showToast(err.message, 'error')); });

  document.getElementById('btn-create-tenant')?.addEventListener('click', () => openModal('modal-tenant'));
  document.getElementById('btn-first-tenant')?.addEventListener('click', () => openModal('modal-tenant'));
  document.getElementById('btn-new-tenant')?.addEventListener('click', () => openModal('modal-tenant'));
  document.getElementById('btn-confirm-tenant')?.addEventListener('click', (e) => { e.preventDefault(); submitTenant().catch((err) => showToast(err.message, 'error')); });

  document.getElementById('assessment-status-filter')?.addEventListener('change', () => loadAssessments().catch(() => {}));
  document.getElementById('assessment-search')?.addEventListener('input', debounce(() => loadAssessments().catch(() => {}), 250));
  document.getElementById('target-search')?.addEventListener('input', debounce(() => loadTargets().catch(() => {}), 250));
  document.getElementById('target-type-filter')?.addEventListener('change', () => loadTargets().catch(() => {}));
  document.getElementById('finding-severity-filter')?.addEventListener('change', () => loadFindings().catch(() => {}));
  document.getElementById('finding-status-filter')?.addEventListener('change', () => loadFindings().catch(() => {}));
  document.getElementById('finding-search')?.addEventListener('input', debounce(() => loadFindings().catch(() => {}), 250));
  document.getElementById('bulk-mark-resolved')?.addEventListener('click', () => bulkUpdateFindings('resolved').catch((e) => showToast(e.message, 'error')));
  document.getElementById('bulk-mark-fp')?.addEventListener('click', () => bulkUpdateFindings('false_positive').catch((e) => showToast(e.message, 'error')));
  document.getElementById('bulk-clear')?.addEventListener('click', () => { state.bulkFindings.clear(); document.querySelectorAll('.finding-cb').forEach((c) => { c.checked = false; }); updateBulkFindingsBar(); });
  document.getElementById('btn-export-findings')?.addEventListener('click', async () => {
    const data = await apiFetch('/api/findings');
    downloadJsonFile(`ishastra-findings-${Date.now()}.json`, data);
    showToast('Findings exported', 'success');
  });

  document.getElementById('btn-upload-scope')?.addEventListener('click', () => {
    document.getElementById('scope-editor-card').hidden = false;
  });
  document.getElementById('btn-cancel-scope-edit')?.addEventListener('click', () => {
    document.getElementById('scope-editor-card').hidden = true;
  });
  document.getElementById('scope-editor-form')?.addEventListener('submit', (e) => saveScopeEditor(e).catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-test-scope')?.addEventListener('click', () => testScopeGate().catch((err) => showToast(err.message, 'error')));

  let editingOrgId = null;
  document.getElementById('btn-create-org')?.addEventListener('click', () => {
    editingOrgId = null;
    const titleEl = document.getElementById('modal-org-title');
    if (titleEl) titleEl.textContent = 'New Organization';
    document.getElementById('org-form')?.reset();
    openModal('modal-org');
  });
  document.getElementById('org-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      name: document.getElementById('org-name').value.trim(),
      slug: document.getElementById('org-slug').value.trim() || undefined,
    };
    if (editingOrgId) {
      const targetId = editingOrgId;
      await apiFetch(`/api/v2/orgs/${encodeURIComponent(targetId)}`, { method: 'PATCH', body: JSON.stringify(payload) });
      editingOrgId = null;
      closeModal('modal-org');
      showToast('Organization updated', 'success');
      await loadOrganizations();
      await openOrgDetail(targetId);
    } else {
      await apiFetch('/api/v2/orgs', { method: 'POST', body: JSON.stringify(payload) });
      closeModal('modal-org');
      showToast('Organization created', 'success');
      await loadOrganizations();
    }
  });
  document.getElementById('btn-create-team')?.addEventListener('click', () => openModal('modal-team'));
  document.getElementById('team-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const org = state.orgState.activeOrg;
    if (!org) return;
    await apiFetch(`/api/v2/orgs/${encodeURIComponent(org.org_id)}/teams`, { method: 'POST', body: JSON.stringify({ name: document.getElementById('team-name').value.trim() }) });
    closeModal('modal-team');
    await openOrgDetail(org.org_id);
  });
  document.getElementById('btn-add-member')?.addEventListener('click', () => openModal('modal-member'));
  document.getElementById('member-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const org = state.orgState.activeOrg;
    if (!org) return;
    await apiFetch(`/api/v2/orgs/${encodeURIComponent(org.org_id)}/members`, { method: 'POST', body: JSON.stringify({ user_id: document.getElementById('member-user').value.trim(), role: document.getElementById('member-role').value }) });
    closeModal('modal-member');
    await openOrgDetail(org.org_id);
  });

  document.getElementById('audit-search')?.addEventListener('input', debounce(() => loadAudit().catch(() => {}), 250));
  document.getElementById('audit-event-filter')?.addEventListener('change', () => loadAudit().catch(() => {}));
  document.getElementById('btn-verify-audit')?.addEventListener('click', async () => {
    const res = await apiFetch('/api/audit/verify');
    showToast(res.detail, res.valid ? 'success' : 'error', res.valid ? 'Audit Chain Intact' : 'Integrity Warning');
  });
  document.getElementById('btn-export-audit')?.addEventListener('click', async () => {
    const data = await apiFetch('/api/audit?limit=500');
    downloadJsonFile(`ishastra-audit-${Date.now()}.json`, data);
    showToast('Audit log exported', 'success');
  });
  document.getElementById('btn-export-siem')?.addEventListener('click', async () => {
    const headers = await getAuthHeaders();
    const res = await fetch('/api/audit/export?format=ndjson', { headers });
    if (!res.ok) return showToast('SIEM export failed', 'error');
    const text = await res.text();
    const blob = new Blob([text], { type: 'application/x-ndjson' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ishastra-audit-${Date.now()}.ndjson`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('SIEM NDJSON log exported', 'success');
  });

  document.getElementById('compliance-region-filter')?.addEventListener('change', () => loadCompliance().catch(() => {}));
  document.getElementById('btn-verify-compliance')?.addEventListener('click', async () => {
    const res = await apiFetch('/api/compliance/verify');
    showToast(`${res.passed_checks}/${res.total_checks} accuracy & brand checks passed`, res.valid ? 'success' : 'error', 'Compliance Mapping Verifier');
  });

  document.getElementById('btn-attest-controls')?.addEventListener('click', () => attestControls().catch((e) => showToast(e.message, 'error')));
  document.getElementById('btn-verify-control-bundle')?.addEventListener('click', () => verifyControlBundle().catch((e) => showToast(e.message, 'error')));
  document.getElementById('btn-generate-evidence')?.addEventListener('click', () => generateEvidenceBundle().catch((e) => showToast(e.message, 'error')));
  document.getElementById('btn-verify-bundle')?.addEventListener('click', () => verifyEvidenceBundle().catch((e) => showToast(e.message, 'error')));

  document.getElementById('ptaas-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    await apiFetch('/api/ptaas/reviews', {
      method: 'POST',
      body: JSON.stringify({
        target: document.getElementById('ptaas-target').value.trim(),
        reviewer: document.getElementById('ptaas-reviewer').value.trim(),
        reviewer_credentials: document.getElementById('ptaas-credentials').value.trim(),
      }),
    });
    e.target.reset();
    showToast('Human validation review assigned', 'success');
    await loadPtaas();
  });

  document.getElementById('general-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    await apiFetch('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({
        org_name: document.getElementById('setting-org-name').value.trim(),
        timezone: document.getElementById('setting-timezone').value,
        date_format: document.getElementById('setting-date-format').value,
        residency_region: document.getElementById('setting-residency').value,
      }),
    });
    showToast('General & residency settings saved', 'success');
  });
  document.getElementById('btn-save-security-settings')?.addEventListener('click', async () => {
    try {
      await apiFetch('/api/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          session_timeout_minutes: Number(document.getElementById('setting-session-timeout').value),
          mfa_required: document.getElementById('setting-require-mfa').checked,
          retention_days: Number(document.getElementById('setting-retention-days').value),
          audit_retention_days: Number(document.getElementById('setting-audit-retention').value),
        }),
      });
      showToast('Security policy saved', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('btn-mfa-setup')?.addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/auth/mfa/setup', { method: 'POST' });
      setElementText('mfa-secret-text', res.secret);
      setElementText('mfa-uri-text', res.otpauth_uri);
      document.getElementById('mfa-setup-box').hidden = false;
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('btn-mfa-enable')?.addEventListener('click', async () => {
    try {
      const code = document.getElementById('mfa-enable-code').value.trim();
      const res = await apiFetch('/api/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code }) });
      document.getElementById('mfa-setup-box').hidden = true;
      document.getElementById('mfa-recovery-box').hidden = false;
      setElementText('mfa-recovery-codes', (res.recovery_codes || []).join('\n'));
      showToast('TOTP MFA enabled — save your recovery codes!', 'success');
      await loadSettings();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('btn-mfa-disable')?.addEventListener('click', async () => {
    try {
      const code = document.getElementById('mfa-disable-code')?.value.trim() || '';
      if (!code) return showToast('Enter your 6-digit TOTP or recovery code first.', 'warning');
      await apiFetch('/api/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ code }) });
      document.getElementById('mfa-recovery-box').hidden = true;
      if (document.getElementById('mfa-disable-code')) document.getElementById('mfa-disable-code').value = '';
      showToast('MFA disabled', 'info');
      await loadSettings();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('btn-save-api-key')?.addEventListener('click', () => {
    const key = document.getElementById('api-key-input')?.value.trim();
    if (!key) return showToast('Enter an API key', 'warning');
    state.apiKey = key;
    const banner = document.getElementById('auth-banner');
    if (banner) banner.hidden = isSignedOutGate();
    showToast('API key active for this tab session', 'success');
    updateApiStatus();
    loadViewData(state.currentView);
  });
  document.getElementById('btn-clear-api-key')?.addEventListener('click', () => {
    state.apiKey = null;
    sessionStorage.removeItem('ishastra_api_key');
    if (document.getElementById('api-key-input')) document.getElementById('api-key-input').value = '';
    const banner = document.getElementById('auth-banner');
    if (banner) banner.hidden = !isSignedOutGate();
    showToast('API key cleared', 'info');
    updateApiStatus();
  });
  document.getElementById('btn-create-api-key')?.addEventListener('click', () => openModal('modal-api-key'));
  document.getElementById('btn-confirm-api-key')?.addEventListener('click', async (e) => {
    e.preventDefault();
    const name = document.getElementById('apikey-name')?.value.trim();
    const tier = document.getElementById('apikey-tier')?.value || 'standard';
    if (!name) return showToast('Key name is required', 'warning');
    const created = await apiFetch('/api/auth/api-keys', { method: 'POST', body: JSON.stringify({ name, tier }) });
    closeModal('modal-api-key');
    if (document.getElementById('apikey-value')) document.getElementById('apikey-value').value = created.key;
    openModal('modal-api-key-created');
    await loadSettings();
  });
  document.getElementById('btn-copy-apikey')?.addEventListener('click', async () => {
    const val = document.getElementById('apikey-value')?.value || '';
    try { await navigator.clipboard.writeText(val); showToast('API key copied', 'success'); } catch { showToast('Copy manually from input', 'info'); }
  });
  document.getElementById('btn-apikey-done')?.addEventListener('click', () => closeModal('modal-api-key-created'));

  document.getElementById('btn-dash-open-passports')?.addEventListener('click', () => switchView('passports'));
  document.getElementById('btn-dash-open-permits')?.addEventListener('click', () => switchView('permits'));

  document.getElementById('btn-refresh-passports')?.addEventListener('click', () => loadPassports().catch((e) => showToast(e.message, 'error')));
  document.getElementById('passport-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const created = await apiFetch('/api/passports', {
        method: 'POST',
        body: JSON.stringify({
          org_name: document.getElementById('pst-org').value.trim(),
          domain: document.getElementById('pst-domain').value.trim(),
          category: document.getElementById('pst-category').value,
          country: document.getElementById('pst-country').value,
          signals: {
            scope_authorized: document.getElementById('pst-sig-scope').checked,
            recent_assessment: document.getElementById('pst-sig-assessment').checked,
            backup_dr_tested: document.getElementById('pst-sig-dr').checked,
            patch_sla_ready: document.getElementById('pst-sig-patch').checked,
            mfa_enabled: document.getElementById('pst-sig-mfa').checked,
            independent_review: document.getElementById('pst-sig-review').checked,
          },
        }),
      });
      e.target.reset();
      ['pst-sig-scope', 'pst-sig-assessment', 'pst-sig-patch', 'pst-sig-mfa'].forEach((id) => {
        const cb = document.getElementById(id);
        if (cb) cb.checked = true;
      });
      document.getElementById('pst-verify-input').value = created.token;
      showToast(`Issued Trust Passport (${created.score}/100 · ${created.tier})`, 'success');
      await loadPassports();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('btn-verify-passport')?.addEventListener('click', async () => {
    const token = document.getElementById('pst-verify-input')?.value.trim() || '';
    const out = document.getElementById('pst-verify-result');
    if (!out) return;
    try {
      const res = await apiFetch('/api/passports/verify', { method: 'POST', body: JSON.stringify({ token }) });
      out.innerHTML = `<span class="badge severity-low">VALID</span> ${escapeHtml(res.payload.org_name)} (${escapeHtml(res.payload.domain)}) · ${safeNum(res.payload.score)}/100 ${escapeHtml(res.payload.tier)}`;
    } catch (err) {
      out.innerHTML = `<span class="badge severity-high">INVALID / TAMPERED</span> ${escapeHtml(err.message)}`;
    }
  });
  document.getElementById('btn-copy-passport-url')?.addEventListener('click', () => copyTextSafe(activePublicPassportUrl, 'Public passport URL copied'));
  document.getElementById('btn-print-passport')?.addEventListener('click', () => window.print());

  document.getElementById('permit-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const created = await apiFetch('/api/permits', {
        method: 'POST',
        body: JSON.stringify({
          program: document.getElementById('prm-program').value.trim(),
          tester_name: document.getElementById('prm-tester').value.trim(),
          tester_org: document.getElementById('prm-org').value.trim(),
          valid_hours: Number(document.getElementById('prm-hours').value) || 72,
          emergency_contact: document.getElementById('prm-contact').value.trim(),
          hosts: document.getElementById('prm-hosts').value,
          rules_of_engagement: document.getElementById('prm-rules').value.trim(),
        }),
      });
      document.getElementById('prm-verify-input').value = created.token;
      showToast(`Safe-Harbor Permit ${created.id} issued`, 'success');
      await loadPermits();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('btn-verify-permit')?.addEventListener('click', async () => {
    const token = document.getElementById('prm-verify-input')?.value.trim() || '';
    const out = document.getElementById('prm-verify-result');
    if (!out) return;
    try {
      const res = await apiFetch('/api/permits/verify', { method: 'POST', body: JSON.stringify({ token }) });
      out.innerHTML = `<span class="badge severity-low">ACTIVE &amp; VALID</span> Authorized for <code>${escapeHtml((res.payload.hosts || []).join(', '))}</code> · Tester: ${escapeHtml(res.payload.tester_name)}`;
    } catch (err) {
      out.innerHTML = `<span class="badge severity-high">REJECTED</span> ${escapeHtml(err.message)}`;
    }
  });

  setInterval(() => {
    if (state.currentView !== 'passports') return;
    const now = Math.floor(Date.now() / 1000);
    document.querySelectorAll('.rc-countdown[data-deadline]').forEach((el) => {
      el.textContent = formatCountdown(Number(el.dataset.deadline) - now);
    });
  }, 1000);

  document.getElementById('bulk-export')?.addEventListener('click', async () => {
    if (!state.bulkFindings.size) return;
    const data = await apiFetch('/api/findings');
    const selected = (data.items || []).filter((f) => state.bulkFindings.has(f.fingerprint));
    downloadJsonFile(`ishastra-findings-selected-${Date.now()}.json`, { items: selected, total: selected.length });
    showToast(`Exported ${selected.length} selected finding(s)`, 'success');
  });
  document.getElementById('btn-profile')?.addEventListener('click', () => {
    switchView('settings');
    document.querySelector('.settings-nav-item[data-setting="general"]')?.click();
  });
  document.getElementById('btn-api-keys')?.addEventListener('click', () => {
    switchView('settings');
    document.querySelector('.settings-nav-item[data-setting="api"]')?.click();
  });
  document.getElementById('btn-banner-apikey')?.addEventListener('click', () => {
    switchView('settings');
    document.querySelector('.settings-nav-item[data-setting="api"]')?.click();
  });
  const handleGoogleSignIn = async () => {
    try {
      await signInWithGoogle();
      closeModal('modal-signin');
      showToast('Signed in successfully', 'success');
      await updateApiStatus();
      await loadViewData(state.currentView);
    } catch (err) {
      showToast(err?.message || 'Sign-in cancelled or failed', 'error', 'Google Sign-In');
    }
  };
  document.getElementById('btn-google-signin')?.addEventListener('click', handleGoogleSignIn);
  document.getElementById('btn-banner-signin')?.addEventListener('click', handleGoogleSignIn);
  document.getElementById('btn-modal-google-signin')?.addEventListener('click', handleGoogleSignIn);
  document.getElementById('btn-logout')?.addEventListener('click', async () => {
    await signOutUser().catch(() => {});
    await fetch('/auth/logout', { method: 'POST' }).catch(() => {});
    state.apiKey = null;
    sessionStorage.removeItem('ishastra_api_key');
    showToast('Signed out', 'info');
    updateApiStatus();
  });
  const userMenuTrigger = document.getElementById('user-menu-trigger');
  const userDropdown = document.getElementById('user-dropdown');
  userMenuTrigger?.addEventListener('click', (e) => {
    e.stopPropagation();
    if (!userDropdown) return;
    const isHidden = userDropdown.hidden;
    userDropdown.hidden = !isHidden;
    userMenuTrigger.setAttribute('aria-expanded', String(isHidden));
  });
  document.addEventListener('click', () => {
    if (userDropdown && !userDropdown.hidden) {
      userDropdown.hidden = true;
      userMenuTrigger?.setAttribute('aria-expanded', 'false');
    }
  });
  document.getElementById('btn-edit-org')?.addEventListener('click', () => {
    const org = state.orgState.activeOrg;
    if (!org) return;
    editingOrgId = org.org_id;
    const titleEl = document.getElementById('modal-org-title');
    if (titleEl) titleEl.textContent = 'Edit Organization';
    document.getElementById('org-name').value = org.name || '';
    document.getElementById('org-slug').value = org.slug || '';
    openModal('modal-org');
  });
  document.getElementById('btn-delete-org')?.addEventListener('click', () => {
    const org = state.orgState.activeOrg;
    if (!org) return;
    showConfirmModal({
      title: 'Delete Organization',
      message: `Delete "${org.name}" and remove all associated teams and memberships?`,
      confirmLabel: 'Delete Organization',
      onConfirm: async () => {
        await apiFetch(`/api/v2/orgs/${encodeURIComponent(org.org_id)}`, { method: 'DELETE' });
        state.orgState.activeOrg = null;
        document.getElementById('org-detail').hidden = true;
        showToast('Organization deleted', 'info');
        await loadOrganizations();
      },
    });
  });
  document.getElementById('btn-reset-data')?.addEventListener('click', () => {
    showConfirmModal({
      title: 'Reset Workspace Data',
      message: 'Clear all assessments, findings, permits, and custom records and restore workspace to clean initial state?',
      confirmLabel: 'Reset Workspace',
      onConfirm: async () => {
        await apiFetch('/api/workspace/reset', { method: 'POST' });
        showToast('Workspace reset to clean state', 'success');
        await loadViewData(state.currentView);
      },
    });
  });

  document.querySelectorAll('[data-modal-close]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.modalClose));
  });

  document.getElementById('btn-header-executive-report')?.addEventListener('click', () => openExecutiveReportModal().catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-executive-report')?.addEventListener('click', () => openExecutiveReportModal().catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-print-executive-report')?.addEventListener('click', () => printExecutiveReport().catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-download-executive-json')?.addEventListener('click', () => downloadExecutiveReportJson().catch((err) => showToast(err.message, 'error')));

  document.getElementById('btn-header-schedules')?.addEventListener('click', () => openSchedulesModal().catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-open-schedules')?.addEventListener('click', () => openSchedulesModal().catch((err) => showToast(err.message, 'error')));
  document.getElementById('form-schedule-settings')?.addEventListener('submit', (e) => saveScheduleSettings(e).catch((err) => showToast(err.message, 'error')));
  document.getElementById('btn-trigger-schedule-now')?.addEventListener('click', () => triggerScheduleNow().catch((err) => showToast(err.message, 'error')));

  const updateAuthChrome = (user) => {
    const signInBtn = document.getElementById('btn-google-signin');
    const userMenu = document.getElementById('user-menu');
    const authBanner = document.getElementById('auth-banner');
    const nameEl = document.getElementById('dropdown-user-name');
    const emailEl = document.getElementById('dropdown-user-email');
    if (user) {
      if (signInBtn) signInBtn.hidden = true;
      if (userMenu) userMenu.hidden = false;
      if (authBanner) authBanner.hidden = true;
      if (nameEl) nameEl.textContent = user.displayName || user.email || 'Signed-in User';
      if (emailEl) emailEl.textContent = user.email || '';
    } else {
      if (userMenu) userMenu.hidden = true;
      if (signInBtn) signInBtn.hidden = !isAuthRequired();
      if (authBanner) authBanner.hidden = !isSignedOutGate();
    }
  };

  onAuthChange(async (user) => {
    updateAuthChrome(user);
    await updateApiStatus();
    if (user) {
      closeModal('modal-signin');
      await loadViewData(state.currentView);
    } else if (state.currentView === 'dashboard' && isSignedOutGate()) {
      renderSignedOutDashboardPreview();
    }
  });

  await Promise.all([initAuth(), updateApiStatus()]);
  updateAuthChrome(getCurrentUser());
  setInterval(updateApiStatus, 30000);
  switchView('dashboard');
});