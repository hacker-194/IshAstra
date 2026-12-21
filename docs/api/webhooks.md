# Alert Webhooks & SIEM Streaming

IshAstra supports **SSRF-protected outbound webhook delivery** for alerts/integrations as well as **pull-based SIEM audit streaming** (`NDJSON` and `CEF`).

## Outbound Webhook & Integration URL Requirements

Any operator-supplied URL (Jira, GitHub, GitLab, Slack, or alert webhook) passes through `validateExternalUrl()` (`lib/ssrf_guard.js`):

- Must use `http:` or `https:` (prefer `https:` in production).
- Embeds no URL userinfo (`user:pass@host`) or control characters.
- Resolves DNS prior to outbound fetch and rejects loopback, RFC 1918 private networks, carrier-grade NAT (`100.64.0.0/10`), IPv6 ULA/link-local, numeric IP tricks, and cloud metadata IPs (`169.254.169.254`).
- Disables HTTP redirects (`redirect: 'manual'`).

## Verifying Signed Outbound Webhooks in Node.js

When signing outbound payloads with an HMAC secret (`ISHASTRA_WEBHOOK_SECRET`), receivers verify `X-Ishastra-Signature: sha256=<hex>` against raw request bytes using constant-time equality:

```js
import crypto from 'node:crypto';
import express from 'express';

function verifyWebhookSignature(rawBodyBuffer, headerValue, secret) {
  const expected = `sha256=${crypto.createHmac('sha256', secret).update(rawBodyBuffer).digest('hex')}`;
  const a = Buffer.from(expected);
  const b = Buffer.from(String(headerValue || ''));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const app = express();
app.post('/ishastra-alerts', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.header('X-Ishastra-Signature');
  if (!verifyWebhookSignature(req.body, sig, process.env.ISHASTRA_WEBHOOK_SECRET)) {
    return res.status(401).json({ detail: 'Invalid signature' });
  }
  const event = JSON.parse(req.body.toString('utf-8'));
  return res.json({ received: true, event: event.event || 'alert' });
});
```

## SIEM Telemetry Export (`GET /api/audit/export`)

In addition to push webhooks, security teams can ingest hash-chained audit events directly into **Splunk, Elastic, QRadar, or Wazuh**:

```bash
# Newline-delimited JSON (NDJSON)
curl -fsS "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=500" \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" > audit.ndjson

# ArcSight Common Event Format (CEF)
curl -fsS "http://127.0.0.1:3000/api/audit/export?format=cef&limit=500" \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" > audit.cef
```

Operators can also download the NDJSON stream directly from the **Audit Log** view inside the IshAstra web console.
