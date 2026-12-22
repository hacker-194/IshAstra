const ALLOWED_TOAST_TYPES = new Set(['info', 'success', 'warning', 'error']);

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function safeNum(val, fallback = 0) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

export function formatDate(epoch) {
  if (!epoch) return '--';
  const d = new Date(Number(epoch) * 1000);
  return Number.isNaN(d.valueOf()) ? '--' : d.toLocaleString();
}

export function formatRelativeTime(epoch) {
  if (!epoch) return '--';
  const diff = Math.floor((Date.now() - Number(epoch) * 1000) / 1000);
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function setElementText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

export function debounce(fn, delay) {
  let id;
  return (...args) => {
    clearTimeout(id);
    id = setTimeout(() => fn(...args), delay);
  };
}

export function downloadJsonFile(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function showToast(message, type = 'info', title = null) {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const safeType = ALLOWED_TOAST_TYPES.has(type) ? type : 'info';
  const toast = document.createElement('div');
  toast.className = `toast toast-${safeType}`;
  toast.setAttribute('role', 'alert');

  const dot = document.createElement('span');
  dot.className = 'toast-dot';
  dot.setAttribute('aria-hidden', 'true');

  const content = document.createElement('div');
  content.className = 'toast-content';
  if (title) {
    const titleEl = document.createElement('div');
    titleEl.className = 'toast-title';
    titleEl.textContent = String(title);
    content.appendChild(titleEl);
  }
  const msgEl = document.createElement('div');
  msgEl.className = 'toast-message';
  msgEl.textContent = String(message ?? '');
  content.appendChild(msgEl);

  const closeBtn = document.createElement('button');
  closeBtn.className = 'toast-close';
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Dismiss');
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', () => toast.remove());

  toast.append(dot, content, closeBtn);
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4500);
}
