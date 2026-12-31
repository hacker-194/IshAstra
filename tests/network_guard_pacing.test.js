import test from 'node:test';
import assert from 'node:assert/strict';
import { reserveRequestSlot, networkGuardStats, resetNetworkGuardStats } from '../lib/network_guard.js';

test('reserveRequestSlot counts outbound requests per host', () => {
  resetNetworkGuardStats();
  reserveRequestSlot('a.test', 0);
  reserveRequestSlot('a.test', 0);
  reserveRequestSlot('a.test', 0);
  reserveRequestSlot('b.test', 0);
  const stats = networkGuardStats();
  assert.equal(stats.total, 4);
  assert.equal(stats.byHost['a.test'], 3);
  assert.equal(stats.byHost['b.test'], 1);
});

test('no pacing when the interval is zero', () => {
  resetNetworkGuardStats();
  assert.equal(reserveRequestSlot('x.test', 0, 1000), 0);
  assert.equal(reserveRequestSlot('x.test', 0, 1000), 0);
});

test('requests to one host are spaced by the interval under concurrency', () => {
  resetNetworkGuardStats();
  // Same clock value: slots must stagger so concurrent callers do not burst.
  assert.equal(reserveRequestSlot('x.test', 100, 1000), 0);
  assert.equal(reserveRequestSlot('x.test', 100, 1000), 100);
  assert.equal(reserveRequestSlot('x.test', 100, 1000), 200);
  // A different host paces independently.
  assert.equal(reserveRequestSlot('y.test', 100, 1000), 0);
});

test('no wait once enough real time has passed', () => {
  resetNetworkGuardStats();
  assert.equal(reserveRequestSlot('z.test', 100, 0), 0);
  assert.equal(reserveRequestSlot('z.test', 100, 500), 0); // 500ms elapsed > 100ms slot
});
