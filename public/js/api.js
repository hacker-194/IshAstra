// 400 means that the server checked it and it is not valid. After any other error nothing was checked.
export async function checkResult(answer) {
  try {
    const { valid, reason, detail } = await answer;
    return { valid, detail: reason ?? detail };
  } catch (err) {
    if (err.status !== 400) throw err;
    return { valid: false, detail: err.message };
  }
}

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
        const message = problem?.detail || problem?.error || problem?.reason || `Request failed (${res.status})`;
        throw Object.assign(new Error(message), { status: res.status });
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
