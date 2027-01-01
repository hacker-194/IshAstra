import crypto from 'node:crypto';

export function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// The pieces are joined once at the end: joining at each level copies the text once per level of nesting.
export function canonicalJson(value) {
  const pieces = [];
  const write = (v) => {
    if (v === null || typeof v !== 'object') {
      pieces.push(`${JSON.stringify(v)}`);
    } else if (Array.isArray(v)) {
      pieces.push('[');
      v.forEach((item, i) => {
        if (i) pieces.push(',');
        write(item === undefined ? null : item);
      });
      pieces.push(']');
    } else {
      pieces.push('{');
      Object.keys(v).filter((k) => v[k] !== undefined).sort().forEach((k, i) => {
        pieces.push(`${i ? ',' : ''}${JSON.stringify(k)}:`);
        write(v[k]);
      });
      pieces.push('}');
    }
  };
  write(value);
  return pieces.join('');
}

export function computeChainHash(prevHash, entry, hmacKey = '') {
  const payload = `${prevHash}:${canonicalJson(entry)}`;
  if (hmacKey) {
    return crypto.createHmac('sha256', hmacKey).update(payload).digest('hex');
  }
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export function signAuditCheckpoint({ seq, chain_hash, evicted_count, updated_at }, hmacKey = '') {
  const payload = {
    seq: Number(seq || 0),
    chain_hash: String(chain_hash || '0'.repeat(64)),
    evicted_count: Number(evicted_count ?? seq ?? 0),
    updated_at: Number(updated_at || Math.floor(Date.now() / 1000)),
  };
  const signature = computeChainHash('AUDIT_CHECKPOINT_V1', payload, hmacKey);
  return { ...payload, signature };
}

function verifyAuditCheckpoint(checkpoint, hmacKey = '') {
  if (!checkpoint || typeof checkpoint !== 'object') {
    return { valid: false, detail: 'Missing audit checkpoint' };
  }
  const seq = Number(checkpoint.seq);
  const evictedCount = Number(checkpoint.evicted_count ?? checkpoint.seq);
  const updatedAt = Number(checkpoint.updated_at);
  const chainHash = String(checkpoint.chain_hash || '');
  const signature = String(checkpoint.signature || '');
  if (!Number.isInteger(seq) || seq < 0 || !Number.isInteger(evictedCount) || evictedCount < 0 || !Number.isFinite(updatedAt)) {
    return { valid: false, detail: 'Malformed audit checkpoint metadata' };
  }
  if (!/^[a-f0-9]{64}$/i.test(chainHash) || !signature) {
    return { valid: false, detail: 'Malformed audit checkpoint hash or signature' };
  }
  const expected = computeChainHash(
    'AUDIT_CHECKPOINT_V1',
    { seq, chain_hash: chainHash, evicted_count: evictedCount, updated_at: updatedAt },
    hmacKey,
  );
  if (!safeEqual(expected, signature)) {
    return { valid: false, detail: 'Audit checkpoint signature verification failed' };
  }
  return { valid: true, seq, evicted_count: evictedCount, chain_hash: chainHash };
}

export function verifyAuditChainEntries(entries, hmacKey = '', opts = {}) {
  let prev = '0'.repeat(64);
  let evictedCount = 0;
  let checkpointSeq = 0;

  if (opts?.checkpoint) {
    const cpCheck = verifyAuditCheckpoint(opts.checkpoint, hmacKey);
    if (!cpCheck.valid) {
      return {
        valid: false,
        detail: cpCheck.detail,
        length: entries.length,
        total_seq: entries.length,
        checkpoint_seq: 0,
      };
    }
    prev = cpCheck.chain_hash;
    evictedCount = cpCheck.evicted_count;
    checkpointSeq = cpCheck.seq;
  }

  for (const item of entries) {
    const { chain_hash, prev_hash: declaredPrev, ...raw } = item;
    if (declaredPrev && !safeEqual(declaredPrev, prev)) {
      return {
        valid: false,
        detail: `Previous hash link broken at timestamp ${item.timestamp}`,
        length: entries.length,
        total_seq: evictedCount + entries.length,
        checkpoint_seq: checkpointSeq,
      };
    }
    const expected = computeChainHash(prev, raw, hmacKey);
    if (!safeEqual(expected, chain_hash)) {
      return {
        valid: false,
        detail: `Hash mismatch at timestamp ${item.timestamp}`,
        length: entries.length,
        total_seq: evictedCount + entries.length,
        checkpoint_seq: checkpointSeq,
      };
    }
    prev = chain_hash;
  }
  const totalSeq = evictedCount + entries.length;
  return {
    valid: true,
    detail: checkpointSeq > 0
      ? `Verified ${entries.length} audit entries from signed checkpoint #${checkpointSeq} (total sequence ${totalSeq})`
      : `Verified ${entries.length} audit entries`,
    length: entries.length,
    total_seq: totalSeq,
    checkpoint_seq: checkpointSeq,
    tail_hash: prev,
  };
}

function escapeCefValue(val) {
  return String(val ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/=/g, '\\=')
    .replace(/[\r\n]+/g, ' ');
}

export function formatAuditAsNdjson(entries) {
  return (entries || []).map((entry) => JSON.stringify(entry)).join('\n') + ((entries || []).length ? '\n' : '');
}

export function formatAuditAsCef(entries, appVersion) {
  return (entries || [])
    .map((entry) => {
      const eventName = String(entry.event || 'audit_event').replace(/\|/g, '_');
      const severity = eventName.includes('denied') || eventName.includes('tamper') || eventName.includes('revoked') ? 7 : 3;
      const ext = [
        `rt=${Number(entry.timestamp || 0) * 1000}`,
        `suser=${escapeCefValue(entry.actor || entry.actor_uid || entry.tenant_id || 'system')}`,
        `suid=${escapeCefValue(entry.actor_uid || '')}`,
        `dst=${escapeCefValue(entry.target || 'platform')}`,
        `cs1=${escapeCefValue(entry.chain_hash || '')}`,
        `cs1Label=AuditChainHash`,
        `msg=${escapeCefValue(entry.reason || entry.status || entry.profile || '')}`,
      ].join(' ');
      return `CEF:0|IshAstra|Platform|${appVersion}|${eventName}|${eventName}|${severity}|${ext}`;
    })
    .join('\n') + ((entries || []).length ? '\n' : '');
}

