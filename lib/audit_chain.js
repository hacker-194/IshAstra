import crypto from 'node:crypto';

export function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeChainHash(prevHash, entry, hmacKey = '') {
  const payload = `${prevHash}:${canonicalJson(entry)}`;
  if (hmacKey) {
    return crypto.createHmac('sha256', hmacKey).update(payload).digest('hex');
  }
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export function verifyAuditChainEntries(entries, hmacKey = '') {
  let prev = '0'.repeat(64);
  for (const item of entries) {
    const { chain_hash, prev_hash: declaredPrev, ...raw } = item;
    if (declaredPrev && !safeEqual(declaredPrev, prev)) {
      return {
        valid: false,
        detail: `Previous hash link broken at timestamp ${item.timestamp}`,
        length: entries.length,
      };
    }
    const expected = computeChainHash(prev, raw, hmacKey);
    if (!safeEqual(expected, chain_hash)) {
      return {
        valid: false,
        detail: `Hash mismatch at timestamp ${item.timestamp}`,
        length: entries.length,
      };
    }
    prev = chain_hash;
  }
  return {
    valid: true,
    detail: `Verified ${entries.length} audit entries`,
    length: entries.length,
  };
}

function escapeCefValue(val) {
  return String(val ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/=/g, '\\=')
    .replace(/\r?\n/g, ' ');
}

export function formatAuditAsNdjson(entries) {
  return (entries || []).map((entry) => JSON.stringify(entry)).join('\n') + ((entries || []).length ? '\n' : '');
}

export function formatAuditAsCef(entries, appVersion = '4.0.2') {
  return (entries || [])
    .map((entry) => {
      const eventName = String(entry.event || 'audit_event').replace(/\|/g, '_');
      const severity = eventName.includes('denied') || eventName.includes('tamper') || eventName.includes('revoked') ? 7 : 3;
      const ext = [
        `rt=${Number(entry.timestamp || 0) * 1000}`,
        `suser=${escapeCefValue(entry.actor || entry.actor_uid || entry.tenant_id || 'system')}`,
        `dst=${escapeCefValue(entry.target || 'platform')}`,
        `cs1=${escapeCefValue(entry.chain_hash || '')}`,
        `cs1Label=AuditChainHash`,
        `msg=${escapeCefValue(entry.reason || entry.status || entry.profile || '')}`,
      ].join(' ');
      return `CEF:0|IshAstra|Platform|${appVersion}|${eventName}|${eventName}|${severity}|${ext}`;
    })
    .join('\n') + ((entries || []).length ? '\n' : '');
}

