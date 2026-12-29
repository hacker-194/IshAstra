import net from 'node:net';

const MAX_BUCKETS = 10_000;

// One IPv6 client normally owns a whole /64, so counting each address on its own
// lets a client rotate addresses and never reach the limit. Count the /64 instead.
export function clientKey(ip) {
  const raw = String(ip || '').trim();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(raw);
  if (mapped) return mapped[1];
  if (net.isIPv6(raw)) {
    const [head, tail = ''] = raw.split('::');
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const groups = raw.includes('::')
      ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
      : left;
    return `${groups.slice(0, 4).map((g) => (Number.parseInt(g, 16) || 0).toString(16)).join(':')}::/64`;
  }
  return raw;
}

export function createRateLimiter(options = {}) {
  const windowMs = Math.max(1000, Number(options.windowMs) || 60_000);
  const max = Math.max(1, Number(options.max) || 300);
  const keyGenerator = typeof options.keyGenerator === 'function' ? options.keyGenerator : ((req) => clientKey(req.ip));
  const skip = typeof options.skip === 'function' ? options.skip : (() => false);
  const buckets = new Map();

  function pruneExpired(now) {
    if (buckets.size < MAX_BUCKETS) return;
    for (const [k, entry] of buckets.entries()) {
      if (entry.resetAt <= now) buckets.delete(k);
    }
    if (buckets.size >= MAX_BUCKETS) {
      const dropCount = Math.ceil(buckets.size * 0.25);
      let i = 0;
      for (const k of buckets.keys()) {
        buckets.delete(k);
        i += 1;
        if (i >= dropCount) break;
      }
    }
  }

  return function rateLimitMiddleware(req, res, next) {
    if (process.env.ISHASTRA_RATE_LIMIT_DISABLED === '1' || skip(req)) {
      return next();
    }
    const now = Date.now();
    const key = String(keyGenerator(req) || 'unknown');
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      pruneExpired(now);
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;
    const remaining = Math.max(0, max - bucket.count);
    const resetSeconds = Math.ceil((bucket.resetAt - now) / 1000);

    res.setHeader('X-RateLimit-Limit', String(max));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));

    if (bucket.count > max) {
      res.setHeader('Retry-After', String(Math.max(1, resetSeconds)));
      return res.status(429).json({
        detail: 'Rate limit exceeded. Retry shortly.',
        retry_after_seconds: Math.max(1, resetSeconds),
      });
    }
    return next();
  };
}
