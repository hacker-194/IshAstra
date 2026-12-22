export function createApiClient({
  getFreshIdToken,
  getApiKey,
  isSignedOutGate,
  openSignInModal,
  showToast,
}) {
  async function getAuthHeaders(extra = {}) {
    const headers = { ...extra };
    const idToken = await getFreshIdToken();
    if (idToken) {
      headers.Authorization = `Bearer ${idToken}`;
    } else {
      const apiKey = getApiKey();
      if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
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
        openSignInModal();
      } else {
        showToast('Sign in with Google or enter a valid API key under Settings → API Keys.', 'warning', 'Authentication Required');
      }
    }
    if (!res.ok) {
      throw new Error((data && (data.detail || data.error)) || `Request failed (${res.status})`);
    }
    return data;
  }

  return { getAuthHeaders, apiFetch };
}
