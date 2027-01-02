import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { pinnedTo, validateWebhookDestination } from './ssrf_guard.js';

const MAX_DEFAULT_EVENTS = 200;
const WEBHOOK_TIMEOUT_MS = 4000;
const REDACT_KEYS = /password|secret|token|authorization|api[-_]?key|cookie|credential/i;

export function redactValue(value, depth = 0) {
  if (depth > 4) return '[TRUNCATED]';
  if (value == null) return value;
  if (typeof value === 'string') {
    return value
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
      .replace(/ishastra_[a-f0-9]{16,}/gi, 'ishastra_[REDACTED]')
      .replace(/AUDITOR\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, 'AUDITOR.[REDACTED]')
      .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi, '$1[REDACTED]@')
      .slice(0, 1000);
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => redactValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 30)) {
      out[k] = REDACT_KEYS.test(k) ? '[REDACTED]' : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

// Connects only to the addresses that were checked: a second lookup of the name could give another one.
function post(url, ips, body) {
  const signal = AbortSignal.timeout(WEBHOOK_TIMEOUT_MS);
  return new Promise((resolve, reject) => {
    const req = (url.startsWith('https:') ? https : http).request(url, {
      ...pinnedTo(ips, WEBHOOK_TIMEOUT_MS),
      agent: false,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      signal,
    }, (res) => {
      resolve(res.statusCode);
      res.destroy();
    });
    req.on('error', (err) => reject(signal.aborted ? signal.reason : err));
    req.end(body);
  });
}

// Turns a scheduled scan's summary into a webhook alert, so a nightly scan that finds problems reaches a person.
// shortcut: alerts when the total finding count changes, not on the identity of each finding; track fingerprints in the summary if same-count churn must also alert.
export function buildScanAlert(summary, lastTotal) {
  const withFindings = (summary?.results || []).filter((r) => Number(r.findings) > 0);
  const total = withFindings.reduce((sum, r) => sum + Number(r.findings), 0);
  if (total === 0 || total === lastTotal) return { total, event: null };
  const targets = withFindings.length;
  const text = `IshAstra scheduled scan: ${total} problem${total === 1 ? '' : 's'} found on ${targets} target${targets === 1 ? '' : 's'}.`;
  return {
    total,
    event: {
      id: `scan_${crypto.randomBytes(6).toString('hex')}`,
      kind: 'scheduled_scan',
      message: text,
      text,
      targets: withFindings.slice(0, 20).map((r) => ({ target: redactValue(String(r.target || '')), findings: Number(r.findings) })),
    },
  };
}

export function createErrorMonitor({
  maxEvents = MAX_DEFAULT_EVENTS,
  webhookUrl = '',
  service = 'ishastra',
  version = '',
  destinationOptions = {},
} = {}) {
  const events = [];
  let totalCount = 0;

  async function notifyWebhook(event) {
    const targetUrl = String(webhookUrl || '').trim();
    if (!targetUrl) return { sent: false, reason: 'not_configured' };
    try {
      const { ok, reason, url, ips } = await validateWebhookDestination(targetUrl, destinationOptions);
      if (!ok) return { sent: false, reason };
      const status = await post(url, ips, JSON.stringify({
        text: event.text || `IshAstra error ${event.id}: ${event.message}`,
        service,
        version,
        event,
      }));
      return status >= 200 && status < 300 ? { sent: true } : { sent: false, reason: `HTTP ${status}` };
    } catch (err) {
      return { sent: false, reason: err?.message || 'webhook_failed' };
    }
  }

  function record(err, context = {}) {
    totalCount += 1;
    const message = redactValue(String(err?.message || err || 'Unknown error'));
    const entry = {
      id: `err_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      level: context.level || 'error',
      source: String(context.source || 'http').slice(0, 64),
      name: String(err?.name || 'Error').slice(0, 80),
      message,
      status: Number.isInteger(context.status) ? context.status : (Number.isInteger(err?.status) ? err.status : 500),
      route: context.route ? redactValue(String(context.route).split('?')[0]).slice(0, 200) : null,
      method: context.method ? String(context.method).slice(0, 12) : null,
      request_id: context.request_id ? String(context.request_id).slice(0, 64) : null,
      tenant_id: context.tenant_id ? String(context.tenant_id).slice(0, 80) : null,
      stack_preview: typeof err?.stack === 'string'
        ? redactValue(err.stack.split('\n').slice(0, 6).join('\n'))
        : null,
      meta: context.meta ? redactValue(context.meta) : undefined,
    };

    events.push(entry);
    if (events.length > maxEvents) events.shift();

    if (context.log !== false) {
      console.error(JSON.stringify({
        type: 'ishastra_error_event',
        service,
        version,
        id: entry.id,
        source: entry.source,
        status: entry.status,
        method: entry.method,
        route: entry.route,
        request_id: entry.request_id,
        message: entry.message,
      }));
    }

    if (webhookUrl && entry.level === 'error') {
      void notifyWebhook(entry).then(({ sent, reason }) => {
        if (!sent) console.warn(`[Alerts] ${entry.id} was not delivered to the webhook: ${JSON.stringify(reason)}`);
      });
    }

    return entry;
  }

  function list({ limit = 50, source = null } = {}) {
    const cap = Math.min(maxEvents, Math.max(1, Number(limit) || 50));
    const filtered = source ? events.filter((e) => e.source === source) : events;
    return {
      items: filtered.slice(-cap).reverse(),
      total_recorded: totalCount,
      buffered: events.length,
      max_buffer: maxEvents,
      webhook_configured: Boolean(String(webhookUrl || '').trim()),
    };
  }

  function clear() {
    const removed = events.length;
    events.length = 0;
    return { cleared: removed };
  }

  return { record, list, clear, notifyWebhook };
}
