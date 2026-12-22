import {
  getCurrentUser,
  getFreshIdToken,
  initAuth,
  isAuthRequired,
  onAuthChange,
  signInWithGoogle,
  signOutUser,
} from '/static/auth.js';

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


const I18N = {
  en: {
    brand: 'IshAstra',
    langSwitch: 'नेपाली',
    nav: {
      dashboard: 'Dashboard',
      assessments: 'Assessments',
      targets: 'Targets',
      findings: 'Findings',
      passports: 'Trust Passport',
      permits: 'Safe-Harbor Permits',
      policies: 'Policies',
      scopes: 'Scopes',
      organizations: 'Organizations',
      tenants: 'Tenants',
      audit: 'Audit Log',
      compliance: 'Compliance',
      evidence: 'Evidence',
      ptaas: 'PTaaS Reviews',
      partners: 'Partners & Plans',
      settings: 'Settings',
    },
    pages: {
      dashboard: ['Dashboard', 'Overview of your authorized security posture and audit readiness'],
      assessments: ['Assessments', 'Run fast scope-gated checks with explicit time budgets'],
      targets: ['Targets', 'Authorized targets and asset inventory'],
      findings: ['Findings', 'Discovered issues, SLAs, bulk triage, and remediation'],
      passports: ['Trust Passport & 6h Roll-Call', 'Supply-chain vendor readiness cards, live safe probe & emergency CVE roll-call'],
      permits: ['Safe-Harbor Testing Permits', 'Signed, time-boxed legal authorization for testers with instant kill-switch'],
      policies: ['Policies', 'Reusable authorization scopes and rules'],
      scopes: ['Scopes', 'Active written authorization and live Scope Gate tester'],
      organizations: ['Organizations', 'Share assessments and findings across teams'],
      tenants: ['Tenants', 'Multi-tenant workspaces and data-residency metadata'],
      audit: ['Audit Log', 'Tamper-evident hash-chained trail of platform actions'],
      compliance: ['Compliance', 'NTA Byelaw 2077, NRB CRG 2023, NCSP 2080 & Asian frameworks'],
      evidence: ['Evidence', 'Signed evidence bundles and offline tamper-detection verifier'],
      ptaas: ['PTaaS Reviews', 'Human validation queue, reviewer sign-off & retest credits'],
      partners: ['Partners & Plans', 'Nepal/Asia commercial tiers, offline licensing & white-label portal'],
      settings: ['Settings', 'Residency, TOTP MFA, native integrations & API keys'],
    },
    connected: 'API Connected',
    authNeeded: 'Sign in required',
    offline: 'API Unreachable',
    ui: {
      tagline: 'Authorized Assurance',
      navSecWorkspace: 'Workspace',
      navSecConfiguration: 'Configuration',
      navSecCompliance: 'Compliance',
      navSecSettings: 'Settings',
      authBannerTitle: 'Connect your workspace',
      authBannerDesc: 'Sign in with Google to inspect Cloud SQL audit chains, compliance packs, Trust Passports, and run scope-gated checks.',
      signInBtn: 'Sign in with Google',
      apiKeyShortcut: 'Use API Key',
      kpiAssessments: 'Assessments',
      kpiFindings: 'Open Findings',
      kpiTargets: 'Tracked Targets',
      kpiCompliance: 'Compliance Score',
      calloutTitle: 'Supply-Chain Trust Passport & 6-Hour Emergency Roll-Call',
      slaBadge: '6h SLA Readiness',
      calloutDesc: 'Built for shared data-center outages, zero-day CVEs, and CERT-In / NRB / NTA response SLAs.',
      openTrustBoard: 'Open Trust Board',
      issuePermit: 'Issue Testing Permit',
      quickActionsTitle: 'Quick Actions',
      actNewAssessment: 'New Assessment',
      actNewAssessmentDesc: 'Run a scope-gated security check with time budget',
      actCreatePolicy: 'Create Policy',
      actCreatePolicyDesc: 'Define assessment scope and port constraints',
      actDefineScope: 'Define Scope',
      actDefineScopeDesc: 'Register written authorization and verify Scope Gate',
      actAddTenant: 'Add Tenant',
      actAddTenantDesc: 'Onboard an isolated organization workspace',
      recentActivityTitle: 'Recent Activity',
      viewAll: 'View all',
      noActivityYet: 'No activity yet',
      noActivityDesc: 'Run an assessment or sign in to inspect recent audit activity.',
      runAssessmentBtn: 'Run Assessment',
      trendsTitle: 'Finding Trends',
      period7d: 'Last 7 days',
      period30d: 'Last 30 days',
      period90d: 'Last 90 days',
      trustMatrixTitle: 'Verification Guarantees & Scope Boundaries',
    },
  },
  ne: {
    brand: 'इशअस्त्र',
    langSwitch: 'English',
    nav: {
      dashboard: 'ड्यासबोर्ड',
      assessments: 'मूल्याङ्कन',
      targets: 'लक्ष्यहरू',
      findings: 'पत्ता लागेका जोखिम',
      passports: 'ट्रस्ट पासपोर्ट र रोल-कल',
      permits: 'डिजिटल अनुमति पत्र',
      policies: 'नीतिहरू',
      scopes: 'अनुमति दायरा',
      organizations: 'संस्थाहरू',
      tenants: 'टेनेन्टहरू',
      audit: 'अडिट लग',
      compliance: 'अनुपालन',
      evidence: 'प्रमाण बन्डल',
      ptaas: 'मानव प्रमाणीकरण',
      partners: 'साझेदार र योजना',
      settings: 'सेटिङहरू',
    },
    pages: {
      dashboard: ['ड्यासबोर्ड', 'इशअस्त्र — अधिकृत सुरक्षा मूल्याङ्कन र लेखापरीक्षण तयारीको सारांश'],
      assessments: ['मूल्याङ्कन', 'समय सीमासहित सुरक्षित र अधिकृत परीक्षण सञ्चालन गर्नुहोस्'],
      targets: ['लक्ष्यहरू', 'अनुमति प्राप्त प्रणाली र सम्पत्ति सूची'],
      findings: ['पत्ता लागेका जोखिम', 'जोखिम वर्गीकरण, SLA र समाधान ट्र्याकिङ'],
      passports: ['ट्रस्ट पासपोर्ट र ६-घण्टे रोल-कल', 'आपूर्ति शृङ्खला भेन्डर तयारी कार्ड र आपतकालीन CVE रोल-कल'],
      permits: ['डिजिटल अनुमति पत्र', 'परीक्षकका लागि हस्ताक्षरित कानुनी अनुमति र तत्काल किल-स्विच'],
      policies: ['नीतिहरू', 'मूल्याङ्कन नीति र दायरा नियमहरू'],
      scopes: ['अनुमति दायरा', 'लिखित अनुमति र प्रत्यक्ष Scope Gate परीक्षण'],
      organizations: ['संस्थाहरू', 'टोली र सदस्य व्यवस्थापन'],
      tenants: ['टेनेन्टहरू', 'मल्टि-टेनेन्ट कार्यक्षेत्र र डाटा रेजिडेन्सी'],
      audit: ['अडिट लग', 'टेम्पर-एभिडेन्ट ह्यास चेन अडिट अभिलेख'],
      compliance: ['अनुपालन', 'NTA विनियमावली २०७७, NRB CRG २०२३, NCSP २०८० र एशियाली मापदण्ड'],
      evidence: ['प्रमाण बन्डल', 'हस्ताक्षरित प्रमाण बन्डल र अफलाइन प्रमाणिकरण'],
      ptaas: ['मानव प्रमाणीकरण (PTaaS)', 'स्वतन्त्र परीक्षकको समीक्षा, हस्ताक्षर र रिटेस्ट क्रेडिट'],
      partners: ['साझेदार र योजना', 'नेपाल/एशिया मूल्य योजना, अफलाइन इजाजतपत्र र ह्वाइट-लेबल पोर्टल'],
      settings: ['सेटिङहरू', 'डाटा रेजिडेन्सी, TOTP MFA, एकीकरण र API कुञ्जी'],
    },
    connected: 'API जडित',
    authNeeded: 'लग-इन आवश्यक',
    offline: 'API उपलब्ध छैन',
    ui: {
      tagline: 'अधिकृत सुरक्षा प्लेटफर्म',
      navSecWorkspace: 'कार्यक्षेत्र',
      navSecConfiguration: 'संरचना',
      navSecCompliance: 'अनुपालन',
      navSecSettings: 'सेटिङहरू',
      authBannerTitle: 'तपाईंको कार्यक्षेत्र जडान गर्नुहोस्',
      authBannerDesc: 'Cloud SQL अडिट चेन, अनुपालन प्रमाण बन्डल, ट्रस्ट पासपोर्ट र सुरक्षित परीक्षण सञ्चालन गर्न Google बाट साइन इन गर्नुहोस्।',
      signInBtn: 'Google बाट साइन इन गर्नुहोस्',
      apiKeyShortcut: 'API कुञ्जी प्रयोग गर्नुहोस्',
      kpiAssessments: 'मूल्याङ्कनहरू',
      kpiFindings: 'खुला जोखिमहरू',
      kpiTargets: 'निगरानी लक्ष्यहरू',
      kpiCompliance: 'अनुपालन स्कोर',
      calloutTitle: 'आपूर्ति शृङ्खला ट्रस्ट पासपोर्ट र ६-घण्टे आपतकालीन रोल-कल',
      slaBadge: '६-घण्टे SLA तयारी',
      calloutDesc: 'साझा डाटा-सेन्टर समस्या, zero-day CVE र CERT-In / NRB / NTA समयसीमा अनुपालनका लागि निर्मित।',
      openTrustBoard: 'ट्रस्ट बोर्ड खोल्नुहोस्',
      issuePermit: 'परीक्षण अनुमति जारी गर्नुहोस्',
      quickActionsTitle: 'द्रुत कार्यहरू',
      actNewAssessment: 'नयाँ मूल्याङ्कन',
      actNewAssessmentDesc: 'समय सीमासहित अधिकृत लक्ष्यमा सुरक्षित जाँच चलाउनुहोस्',
      actCreatePolicy: 'नीति सिर्जना गर्नुहोस्',
      actCreatePolicyDesc: 'मूल्याङ्कन दायरा र पोर्ट नियम परिभाषित गर्नुहोस्',
      actDefineScope: 'दायरा परिभाषित गर्नुहोस्',
      actDefineScopeDesc: 'लिखित अनुमति दर्ता गरी Scope Gate परीक्षण गर्नुहोस्',
      actAddTenant: 'टेनेन्ट थप्नुहोस्',
      actAddTenantDesc: 'नयाँ संस्था कार्यक्षेत्र सुरु गर्नुहोस्',
      recentActivityTitle: 'हालका गतिविधिहरू',
      viewAll: 'सबै हेर्नुहोस्',
      noActivityYet: 'अहिलेसम्म गतिविधि छैन',
      noActivityDesc: 'अडिट गतिविधि हेर्न साइन इन गर्नुहोस् वा पहिलो मूल्याङ्कन चलाउनुहोस्।',
      runAssessmentBtn: 'मूल्याङ्कन सुरु गर्नुहोस्',
      trendsTitle: 'जोखिम प्रवृत्ति',
      period7d: 'पछिल्लो ७ दिन',
      period30d: 'पछिल्लो ३० दिन',
      period90d: 'पछिल्लो ९० दिन',
      trustMatrixTitle: 'प्रमाणीकरण ग्यारेन्टी र दायरा सीमाहरू',
    },
  },
};

function t() {
  return I18N[state.lang] || I18N.en;
}

function isSignedOutGate() {
  return isAuthRequired() && !getCurrentUser() && !state.apiKey;
}


function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function getAuthHeaders(extra = {}) {
  const headers = { ...extra };
  const idToken = await getFreshIdToken();
  if (idToken) {
    headers.Authorization = `Bearer ${idToken}`;
  } else if (state.apiKey) {
    headers.Authorization = `Bearer ${state.apiKey}`;
  }
  return headers;
}

async function apiFetch(url, options = {}) {
  const headers = await getAuthHeaders({
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(options.headers || {}),
  });
  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => null);
  if (res.status === 401 && !options.silentAuth) {
    if (isSignedOutGate()) {
      openModal('modal-signin');
    } else {
      showToast('Sign in with Google or enter a valid API key under Settings → API Keys.', 'warning', 'Authentication Required');
    }
  }
  if (!res.ok) {
    throw new Error((data && (data.detail || data.error)) || `Request failed (${res.status})`);
  }
  return data;
}

function formatDate(epoch) {
  if (!epoch) return '--';
  const d = new Date(Number(epoch) * 1000);
  return Number.isNaN(d.valueOf()) ? '--' : d.toLocaleString();
}

function formatRelativeTime(epoch) {
  if (!epoch) return '--';
  const diff = Math.floor((Date.now() - Number(epoch) * 1000) / 1000);
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function setElementText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

function debounce(fn, delay) {
  let id;
  return (...args) => {
    clearTimeout(id);
    id = setTimeout(() => fn(...args), delay);
  };
}

function downloadJsonFile(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}


function showToast(message, type = 'info', title = null) {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.setAttribute('role', 'alert');
  toast.innerHTML = `
    <span class="toast-dot" aria-hidden="true"></span>
    <div class="toast-content">
      ${title ? `<div class="toast-title">${escapeHtml(title)}</div>` : ''}
      <div class="toast-message">${escapeHtml(message)}</div>
    </div>
    <button class="toast-close" type="button" aria-label="Dismiss">×</button>
  `;
  toast.querySelector('.toast-close')?.addEventListener('click', () => toast.remove());
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4500);
}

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
    okBtn.onclick = async () => {
      closeModal('modal-confirm');
      try {
        await onConfirm?.();
      } catch (err) {
        showToast(err.message, 'error');
      }
    };
  }
  if (cancelBtn) cancelBtn.onclick = () => closeModal('modal-confirm');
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
      case 'passports': await Promise.all([loadPassports(), loadRollcalls()]); break;
      case 'permits': await loadPermits(); break;
      case 'policies': await loadPolicies(); break;
      case 'scopes': await loadScopes(); break;
      case 'organizations': await loadOrganizations(); break;
      case 'tenants': await loadTenants(); break;
      case 'audit': await loadAudit(); break;
      case 'compliance': await loadCompliance(); break;
      case 'evidence': await loadEvidence(); break;
      case 'ptaas': await loadPtaas(); break;
      case 'partners': await loadPartnersAndPlans(); break;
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
  renderTrendsSvg([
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

function renderTrendsSvg(buckets) {
  const container = document.getElementById('trends-chart');
  if (!container || !buckets.length) return;
  const total = buckets.reduce((sum, b) => sum + (b.observations || 0), 0);
  if (total === 0) {
    const isNe = state.lang === 'ne';
    container.innerHTML = `
      <div class="chart-empty">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M3 17l5-5 4 3 5-7 4 4"/>
          <path d="M3 21h18"/>
        </svg>
        <div class="chart-empty-title">${isNe ? 'यस अवधिमा कुनै जोखिम छैन' : 'No findings in this period'}</div>
        <div class="chart-empty-desc">${isNe ? 'प्रवृत्ति हेर्न पहिलो मूल्याङ्कन सञ्चालन गर्नुहोस्।' : 'Run an assessment to start tracking finding trends.'}</div>
      </div>
    `;
    return;
  }
  const max = Math.max(1, ...buckets.map((b) => b.observations || 0));
  const width = Math.max(container.clientWidth || 640, 320);
  const height = 210;
  const pad = { top: 18, right: 16, bottom: 30, left: 36 };
  const cw = width - pad.left - pad.right;
  const ch = height - pad.top - pad.bottom;
  const x = (i) => pad.left + (buckets.length === 1 ? cw / 2 : (i / (buckets.length - 1)) * cw);
  const y = (v) => pad.top + ch - (v / max) * ch;
  const pts = buckets.map((b, i) => `${x(i).toFixed(1)},${y(b.observations || 0).toFixed(1)}`).join(' ');
  const areaPts = `${x(0).toFixed(1)},${(pad.top + ch).toFixed(1)} ${pts} ${x(buckets.length - 1).toFixed(1)},${(pad.top + ch).toFixed(1)}`;
  const ticks = max <= 2 ? [max, 0] : [max, Math.round(max / 2), 0];
  container.innerHTML = `
    <svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Finding trend">
      <defs>
        <linearGradient id="trend-area-grad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--brand-gold)" stop-opacity="0.2"/>
          <stop offset="100%" stop-color="var(--brand-gold)" stop-opacity="0"/>
        </linearGradient>
      </defs>
      ${ticks.map((v) => `<line x1="${pad.left}" y1="${y(v).toFixed(1)}" x2="${width - pad.right}" y2="${y(v).toFixed(1)}" stroke="var(--border-subtle)"${v ? ' stroke-dasharray="3 5"' : ' stroke="var(--border-medium)"'} />`).join('')}
      <polygon points="${areaPts}" fill="url(#trend-area-grad)" />
      <polyline points="${pts}" fill="none" stroke="var(--brand-gold)" stroke-width="2.25" stroke-linejoin="round" stroke-linecap="round" />
      ${buckets.length <= 32 ? buckets.map((b, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(b.observations || 0).toFixed(1)}" r="2.2" fill="var(--bg-surface)" stroke="var(--brand-gold)" stroke-width="1.5" />`).join('') : ''}
      ${ticks.map((v) => `<text x="${pad.left - 8}" y="${(y(v) + 4).toFixed(1)}" text-anchor="end" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${v}</text>`).join('')}
      <text x="${pad.left}" y="${height - 8}" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${escapeHtml(buckets[0].bucket)}</text>
      <text x="${width - pad.right}" y="${height - 8}" text-anchor="end" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${escapeHtml(buckets[buckets.length - 1].bucket)}</text>
    </svg>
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
  const pendingRc = Number(data.vendors_pending_rollcall || 0);
  const rcNavBadge = document.getElementById('nav-badge-rollcall');
  if (rcNavBadge) {
    rcNavBadge.textContent = pendingRc;
    rcNavBadge.hidden = pendingRc === 0;
  }
  const dashRcBadge = document.getElementById('dash-rollcall-badge');
  if (dashRcBadge) {
    dashRcBadge.textContent = data.active_rollcalls > 0
      ? `${data.active_rollcalls} active roll-call · ${pendingRc} pending`
      : `${data.passports_verified || 0}/${data.passports_total || 0} passports verified`;
  }
  setElementText(
    'dash-rollcall-summary',
    `${data.passports_verified || 0}/${data.passports_total || 0} vendor passports verified · ${pendingRc} awaiting 6-hour roll-call attestation · ${data.active_permits || 0} active testing permit(s).`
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
  renderTrendsSvg(data.buckets || []);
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
      <td><span class="badge tag-neutral">${escapeHtml(f.status)}</span></td>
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
  await apiFetch('/api/findings/bulk', {
    method: 'POST',
    body: JSON.stringify({ fingerprints: Array.from(state.bulkFindings), status }),
  });
  showToast(`Updated ${state.bulkFindings.size} finding(s) to ${status}`, 'success');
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


async function loadEvidence() {
  const [bundlesData, partnersData] = await Promise.all([
    apiFetch('/api/evidence'),
    apiFetch('/api/partners').catch(() => ({ items: [] })),
  ]);
  const pSel = document.getElementById('evidence-partner');
  if (pSel) {
    pSel.innerHTML = '<option value="">IshAstra Default</option>' +
      (partnersData.items || []).map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.brand_name)} (${escapeHtml(p.country)})</option>`).join('');
  }
  const tbody = document.getElementById('evidence-tbody');
  if (!tbody) return;
  const items = bundlesData.items || [];
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty-row"><td colspan="8" class="table-empty"><h3>No evidence bundles yet</h3><p>Run an assessment, then click Generate Signed Bundle.</p></td></tr>';
    return;
  }
  tbody.innerHTML = items.map((b) => `
    <tr>
      <td><code>${escapeHtml(b.bundle_id)}</code></td>
      <td><code>${escapeHtml(b.target)}</code></td>
      <td>${escapeHtml(b.framework_id)}</td>
      <td>${escapeHtml(b.brand_header)}</td>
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
  const partner_id = document.getElementById('evidence-partner')?.value || '';
  const bundle = await apiFetch('/api/evidence/generate', {
    method: 'POST',
    body: JSON.stringify({ framework_id, locale, partner_id }),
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


async function loadPartnersAndPlans() {
  const [plansData, partnersData, ordersData] = await Promise.all([
    apiFetch('/api/licensing/plans'),
    apiFetch('/api/partners'),
    apiFetch('/api/licensing/orders'),
  ]);
  const grid = document.getElementById('plans-grid');
  if (grid) {
    grid.innerHTML = (plansData.plans || []).map((p) => `
      <article class="plan-card">
        <h3>${escapeHtml(state.lang === 'ne' ? p.name_ne : p.name)}</h3>
        <div class="plan-price">${escapeHtml(state.lang === 'ne' ? p.price_display_ne : p.price_display_en)}</div>
        <p class="plan-buyer">${escapeHtml(p.target_buyer)}</p>
        <ul class="plan-features">
          ${(p.features || []).map((ft) => `<li>${escapeHtml(ft)}</li>`).join('')}
        </ul>
      </article>
    `).join('');
  }
  const ordersEl = document.getElementById('orders-list');
  if (ordersEl) {
    const orders = ordersData.items || [];
    ordersEl.innerHTML = orders.length
      ? orders.map((o) => `<div class="order-row"><div><code>${escapeHtml(o.id)}</code> · <strong>${escapeHtml(o.org_name)}</strong> — ${escapeHtml(o.plan_name)} (${escapeHtml(o.amount_display)} via ${escapeHtml(o.payment_label)})</div><span class="badge tag-neutral">${escapeHtml(o.status)}</span></div>`).join('')
      : '<p class="card-subtitle">No invoice requests yet.</p>';
  }
  const tbody = document.getElementById('partners-tbody');
  if (tbody) {
    const partners = partnersData.items || [];
    tbody.innerHTML = partners.length
      ? partners.map((p) => `
        <tr>
          <td>${escapeHtml(p.name)}</td>
          <td><strong>${escapeHtml(p.brand_name)}</strong></td>
          <td>${escapeHtml(p.country)}</td>
          <td><code>${escapeHtml(p.license_ref || 'pending')}</code></td>
          <td>${p.seats}</td>
          <td><button class="btn btn-ghost btn-sm" data-del-partner="${escapeHtml(p.id)}">Remove</button></td>
        </tr>
      `).join('')
      : '<tr class="table-empty-row"><td colspan="6" class="table-empty"><p>No white-label partners registered yet.</p></td></tr>';
    tbody.querySelectorAll('[data-del-partner]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await apiFetch(`/api/partners/${encodeURIComponent(btn.dataset.delPartner)}`, { method: 'DELETE' });
        showToast('Partner removed', 'info');
        await loadPartnersAndPlans();
      });
    });
  }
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

function rollcallStatusClass(status) {
  if (status === 'patched' || status === 'unaffected') return 'severity-low';
  if (status === 'isolated_mitigated') return 'severity-medium';
  if (status === 'exposed_action_required') return 'severity-high';
  return 'tag-neutral';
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
        probeHtml = `<span class="badge severity-low">LIVE ${probe.headers_score}%</span>`;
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
          <span class="badge ${tierBadgeClass(p.tier)}">${p.score}/100 · ${escapeHtml(p.tier)}</span>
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
        <span class="badge ${tierBadgeClass(p.tier)} passport-score-badge">${p.score}/100 · ${escapeHtml(p.tier)}</span>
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
            <strong>${b.points}/${b.max}</strong>
          </li>
        `).join('')}
      </ul>
      ${p.last_probe_summary ? `
        <p class="section-gap-sm mono-xs">
          <strong>Last Safe Probe:</strong> ${escapeHtml(p.last_probe_summary.mode)}
          ${p.last_probe_summary.headers_score !== null ? ` · Header Score ${p.last_probe_summary.headers_score}%` : ''}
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

async function loadRollcalls() {
  const data = await apiFetch('/api/rollcalls');
  const items = data.items || [];
  const openCount = items.filter((rc) => rc.pending_count > 0).length;
  const pendingTotal = items.reduce((s, rc) => s + (rc.pending_count || 0), 0);
  const exposedTotal = items.reduce((s, rc) => s + (rc.exposed_count || 0), 0);
  setElementText('rc-kpi-open', openCount);
  setElementText('rc-kpi-pending', pendingTotal);
  setElementText('rc-kpi-exposed', `${exposedTotal} exposed`);
  const badge = document.getElementById('nav-badge-rollcall');
  if (badge) { badge.textContent = pendingTotal; badge.hidden = pendingTotal === 0; }

  const list = document.getElementById('rollcalls-list');
  if (!list) return;
  if (!items.length) {
    list.innerHTML = '<p class="card-subtitle">No emergency roll-calls broadcast yet.</p>';
    return;
  }
  list.innerHTML = items.map((rc) => `
    <div class="rollcall-card">
      <div class="rollcall-header">
        <div>
          <h3 class="rollcall-title">${escapeHtml(rc.title)}</h3>
          <p class="card-subtitle rollcall-meta">
            <code>${escapeHtml(rc.advisory_ref)}</code> · SLA: ${rc.sla_hours}h ·
            <strong class="rc-countdown" data-deadline="${rc.deadline_at}">${formatCountdown(rc.seconds_remaining)}</strong>
            ${rc.overdue ? ' <span class="badge severity-high">OVERDUE</span>' : ''}
          </p>
        </div>
        <div class="inline-actions">
          <span class="badge ${rc.completion_pct === 100 ? 'severity-low' : 'severity-medium'}">${rc.responded_count}/${rc.total_vendors} (${rc.completion_pct}%)</span>
          <button class="btn btn-secondary btn-sm" type="button" data-export-dossier="${escapeHtml(rc.id)}">Export Regulator Dossier</button>
        </div>
      </div>
      ${rc.description ? `<p class="section-gap-sm">${escapeHtml(rc.description)}</p>` : ''}
      <div class="progress-track">
        <div class="progress-fill" style="width: ${rc.completion_pct}%;"></div>
      </div>
      <div class="table-wrapper">
        <table class="data-table">
          <thead><tr><th>Vendor</th><th>Status</th><th>Proof Ref / Note</th><th>Attestation</th><th>Quick Attest</th></tr></thead>
          <tbody>
            ${(rc.responses_list || []).map((r) => `
              <tr>
                <td><strong>${escapeHtml(r.org_name)}</strong></td>
                <td><span class="badge ${rollcallStatusClass(r.status)}">${escapeHtml(r.status.replace(/_/g, ' '))}</span></td>
                <td>${escapeHtml(r.proof_ref || '—')}<div class="card-subtitle">${escapeHtml(r.note || '')}</div></td>
                <td><code>${r.attestation_token ? escapeHtml(r.attestation_token.slice(0, 18)) + '…' : 'awaiting'}</code></td>
                <td class="cell-actions">
                  <button class="btn btn-secondary btn-sm" type="button" data-rc-resp="patched" data-rc-id="${escapeHtml(rc.id)}" data-pid="${escapeHtml(r.passport_id)}">Patched</button>
                  <button class="btn btn-ghost btn-sm" type="button" data-rc-resp="unaffected" data-rc-id="${escapeHtml(rc.id)}" data-pid="${escapeHtml(r.passport_id)}">Unaffected</button>
                  <button class="btn btn-ghost btn-sm" type="button" data-rc-resp="isolated_mitigated" data-rc-id="${escapeHtml(rc.id)}" data-pid="${escapeHtml(r.passport_id)}">Isolated</button>
                  <button class="btn btn-ghost btn-sm" type="button" data-rc-resp="exposed_action_required" data-rc-id="${escapeHtml(rc.id)}" data-pid="${escapeHtml(r.passport_id)}">Exposed</button>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </div>
  `).join('');

  list.querySelectorAll('[data-export-dossier]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const dossier = await apiFetch(`/api/rollcalls/${encodeURIComponent(btn.dataset.exportDossier)}/dossier`);
      downloadJsonFile(`ishastra-rollcall-dossier-${btn.dataset.exportDossier}.json`, dossier);
      showToast('Signed regulator dossier exported (SHA-256 + HMAC)', 'success');
    });
  });
  list.querySelectorAll('[data-rc-resp]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const status = btn.dataset.rcResp;
      const proofRef = `ATTEST-${Date.now().toString().slice(-6)}`;
      await apiFetch(`/api/rollcalls/${encodeURIComponent(btn.dataset.rcId)}/respond`, {
        method: 'POST',
        body: JSON.stringify({
          passport_id: btn.dataset.pid,
          status,
          proof_ref: proofRef,
          note: `Signed vendor attestation submitted via Trust Board (${status}).`,
        }),
      });
      showToast(`Vendor attestation signed (${status})`, 'success');
      await loadRollcalls();
    });
  });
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
    container.innerHTML = '<div style="text-align:center;padding:24px;color:var(--text-secondary);">Generating signed Executive Audit Dossier…</div>';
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
  }
  frame.onload = () => {
    try {
      frame.contentWindow?.focus();
      frame.contentWindow?.print();
    } catch {
      showToast('Print dialog blocked by browser; use Export JSON instead.', 'info');
    }
  };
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

  document.getElementById('btn-issue-license')?.addEventListener('click', async () => {
    const org_name = document.getElementById('lic-org').value.trim();
    const plan_id = document.getElementById('lic-plan').value;
    if (!org_name) return showToast('Enter organization name', 'warning');
    const res = await apiFetch('/api/licensing/keys', { method: 'POST', body: JSON.stringify({ org_name, plan_id }) });
    document.getElementById('lic-verify-input').value = res.license_key;
    showToast(`Issued license for ${org_name}`, 'success');
  });
  document.getElementById('btn-verify-license')?.addEventListener('click', async () => {
    const license_key = document.getElementById('lic-verify-input').value.trim();
    const out = document.getElementById('lic-verify-result');
    try {
      const res = await apiFetch('/api/licensing/verify', { method: 'POST', body: JSON.stringify({ license_key }) });
      out.innerHTML = `<span class="badge severity-low">VALID</span> ${escapeHtml(res.payload.org_name)} · ${escapeHtml(res.payload.plan_name)} (${res.payload.seats} seats)`;
    } catch (err) {
      out.innerHTML = `<span class="badge severity-high">INVALID</span> ${escapeHtml(err.message)}`;
    }
  });
  document.getElementById('order-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const order = await apiFetch('/api/licensing/orders', {
      method: 'POST',
      body: JSON.stringify({
        org_name: document.getElementById('order-org').value.trim(),
        contact_email: document.getElementById('order-email').value.trim(),
        plan_id: document.getElementById('order-plan').value,
        payment_method: document.getElementById('order-method').value,
      }),
    });
    e.target.reset();
    showToast(`Invoice request ${order.id} recorded (${order.amount_display})`, 'success');
    await loadPartnersAndPlans();
  });
  document.getElementById('partner-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    await apiFetch('/api/partners', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('partner-name').value.trim(),
        brand_name: document.getElementById('partner-brand').value.trim(),
        country: document.getElementById('partner-country').value,
        license_ref: document.getElementById('partner-license').value.trim(),
      }),
    });
    e.target.reset();
    showToast('White-label partner added', 'success');
    await loadPartnersAndPlans();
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

  document.getElementById('btn-refresh-passports')?.addEventListener('click', () => Promise.all([loadPassports(), loadRollcalls()]).catch((e) => showToast(e.message, 'error')));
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
      out.innerHTML = `<span class="badge severity-low">VALID</span> ${escapeHtml(res.payload.org_name)} (${escapeHtml(res.payload.domain)}) · ${res.payload.score}/100 ${escapeHtml(res.payload.tier)}`;
    } catch (err) {
      out.innerHTML = `<span class="badge severity-high">INVALID / TAMPERED</span> ${escapeHtml(err.message)}`;
    }
  });
  document.getElementById('rollcall-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/rollcalls', {
        method: 'POST',
        body: JSON.stringify({
          title: document.getElementById('rc-title').value.trim(),
          advisory_ref: document.getElementById('rc-advisory').value.trim() || 'URGENT-ADVISORY',
          sla_hours: Number(document.getElementById('rc-sla').value) || 6,
          description: 'Please confirm exposure posture and attach a change/ticket reference within the SLA window.',
        }),
      });
      e.target.reset();
      document.getElementById('rc-sla').value = '6';
      showToast('Emergency roll-call broadcast to all registered vendors', 'success');
      await loadRollcalls();
    } catch (err) {
      showToast(err.message, 'error');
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