/**
 * Measures how fast a test installation answers when many people work at once. It adds targets, so do not run it
 * against an installation in use. Start that server with ISHASTRA_RATE_LIMIT_DISABLED=1, or the limit is measured.
 *
 *   ISHASTRA_API_KEY=... node scripts/load-test.mjs http://127.0.0.1:3000 [http://127.0.0.1:3001 ...]
 */
const servers = process.argv.slice(2);
const key = process.env.ISHASTRA_API_KEY;
if (!servers.length || !key) {
  console.error('Usage: ISHASTRA_API_KEY=... node scripts/load-test.mjs <server URL> [more URLs of the same installation]');
  process.exit(2);
}

const SECONDS = 15;
// What a person with an open dashboard causes, and one change in ten requests
const READS = ['/api/overview', '/api/findings?page_size=200', '/api/assess?page_size=200', '/api/audit?limit=200', '/api/controls/status'];
const run = Date.now().toString(36);

async function request(n) {
  const isWrite = n % 10 === 9;
  const started = performance.now();
  const res = await fetch(servers[Math.floor(n / 10) % servers.length] + (isWrite ? '/api/assets' : READS[n % READS.length]), {
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    ...(isWrite && { method: 'POST', body: JSON.stringify({ asset: `https://load-${run}-${n}.example.test/` }) }),
  }).catch(() => null);
  await res?.arrayBuffer();
  return { isWrite, ok: Boolean(res?.ok), ms: performance.now() - started };
}

const percentile = (sorted, p) => Math.round(sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] ?? 0);

let n = 0;
let failed = 0;
for (const users of [10, 50, 100]) {
  const results = [];
  const end = Date.now() + SECONDS * 1000;
  await Promise.all(Array.from({ length: users }, async () => {
    while (Date.now() < end) results.push(await request(n++));
  }));
  const times = (isWrite) => results.filter((r) => r.isWrite === isWrite).map((r) => r.ms).sort((a, b) => a - b);
  const [reads, writes] = [times(false), times(true)];
  const errors = results.filter((r) => !r.ok).length;
  failed += errors;
  console.log(`${users} at once: ${Math.round(results.length / SECONDS)} requests/s, `
    + `reads half within ${percentile(reads, 0.5)} ms and 95% within ${percentile(reads, 0.95)} ms, `
    + `changes ${percentile(writes, 0.5)} and ${percentile(writes, 0.95)} ms, ${errors} errors of ${results.length}`);
}
process.exit(failed ? 1 : 0);
