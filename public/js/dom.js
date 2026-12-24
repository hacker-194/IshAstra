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

class Markup {
  constructor(text) { this.text = text; }

  toString() { return this.text; }
}

/** Builds HTML from a template. Every value is escaped, except what html itself built. */
export function html(strings, ...values) {
  const toText = (value) => {
    if (Array.isArray(value)) return value.map(toText).join('');
    return value instanceof Markup ? value.text : escapeHtml(value);
  };
  return new Markup(strings.reduce((text, part, i) => text + toText(values[i - 1]) + part));
}

export function safeNum(val, fallback = 0) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

export function formatDate(epoch) {
  return epoch ? new Date(epoch * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}

export function debounce(fn, delay) {
  let id;
  return (...args) => {
    clearTimeout(id);
    id = setTimeout(() => fn(...args), delay);
  };
}

export function downloadFile(filename, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const downloadJsonFile = (filename, data) => downloadFile(filename, JSON.stringify(data, null, 2), 'application/json');

export function showToast(message, type = 'info') {
  const safeType = ALLOWED_TOAST_TYPES.has(type) ? type : 'info';
  const toast = document.createElement('div');
  toast.className = `toast toast-${safeType}`;
  toast.setAttribute('role', safeType === 'error' ? 'alert' : 'status');

  const dot = document.createElement('span');
  dot.className = 'toast-dot';
  dot.setAttribute('aria-hidden', 'true');

  const text = document.createElement('div');
  text.className = 'toast-message';
  text.textContent = message;

  const closeBtn = document.createElement('button');
  closeBtn.className = 'toast-close';
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Dismiss');
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', () => toast.remove());

  toast.append(dot, text, closeBtn);
  document.getElementById('toast-container').append(toast);
  setTimeout(() => toast.remove(), safeType === 'error' ? 10_000 : 4500);
}
