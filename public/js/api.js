export function createApiClient({ getFreshIdToken, getApiKey, requestMfaCode }) {
  async function apiRequest(url, options = {}) {
    let mfaCode = '';
    for (;;) {
      const credential = await getFreshIdToken() || getApiKey();
      const headers = {
        ...(options.body && { 'Content-Type': 'application/json' }),
        ...(credential && { Authorization: `Bearer ${credential}` }),
        ...(mfaCode && { 'X-MFA-Code': mfaCode }),
      };
      const res = await fetch(url, { ...options, headers }).catch(() => {
        throw new Error('The server cannot be reached. Check your connection and try again.');
      });
      if (res.ok) return res;
      const problem = await res.json().catch(() => null);
      if (problem?.code !== 'mfa_code_required') {
        throw new Error(problem?.detail || problem?.error || `Request failed (${res.status})`);
      }
      mfaCode = await requestMfaCode(mfaCode && problem.detail);
      if (!mfaCode) throw new Error('Cancelled. This action needs an MFA code.');
    }
  }

  const apiFetch = async (url, options) => (await apiRequest(url, options)).json();

  const send = (method, url, body) => apiFetch(url, { method, ...(body && { body: JSON.stringify(body) }) });

  async function fetchAll(url) {
    const items = [];
    for (let page = 1; ; page += 1) {
      const data = await apiFetch(`${url}?page_size=200&page=${page}`);
      items.push(...data.items);
      if (!data.has_next) return items;
    }
  }

  return { apiRequest, apiFetch, send, fetchAll };
}
