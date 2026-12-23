import crypto from 'node:crypto';
import { validateWebhookDestination } from './ssrf_guard.js';

const MAX_DEFAULT_EVENTS = 200;
const REDACT_KEYS = /password|secret|token|authorization|api[-_]?key|cookie|credential/i;

function redactValue(value, depth = 0) {
  if (depth > 4) return '[TRUNCATED]';
  if (value == null) return value;
  if (typeof value === 'string') {
    return value
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
      .replace(/ishastra_[a-f0-9]{16,}/gi, 'ishastra_[REDACTED]')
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

/**
 * Lightweight, self-hosted structured error monitor with secret redaction
 * and optional SSRF-guarded webhook alerting (ISHASTRA_ERROR_WEBHOOK_URL).
 */
export function createErrorMonitor({
  maxEvents = MAX_DEFAULT_EVENTS,
  webhookUrl = '',
  service = 'ishastra',
  version = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const events = [];
  let totalCount = 0;

  async function notifyWebhook(event) {
    const targetUrl = String(webhookUrl || '').trim();
    if (!targetUrl || typeof fetchImpl !== 'function') return { sent: false, reason: 'not_configured' };
    try {
      const check = await validateWebhookDestination(targetUrl);
      if (!check.ok) return { sent: false, reason: check.reason || 'blocked' };
      const answer = await fetchImpl(targetUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: `IshAstra error ${event.id}: ${event.message}`, // the field that chat services display
          service,
          version,
          event,
        }),
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
      });
      return answer.ok ? { sent: true } : { sent: false, reason: `HTTP ${answer.status}` };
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
      route: context.route ? String(context.route).slice(0, 200) : null,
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
        if (!sent) console.warn(`[Alerts] ${entry.id} was not delivered to the webhook: ${reason}`);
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
