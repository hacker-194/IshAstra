import { setGlobalScopedNetworkPolicy } from './network_guard.js';

// Preload hook for external Node plugins or worker processes spawned with
// `node --import ./lib/network_guard_preload.mjs` and ISHASTRA_NETWORK_POLICY_JSON.
const rawPolicy = process.env.ISHASTRA_NETWORK_POLICY_JSON;
if (rawPolicy) {
  let parsed;
  try {
    parsed = JSON.parse(rawPolicy);
  } catch (err) {
    console.error('[IshAstra] Invalid ISHASTRA_NETWORK_POLICY_JSON, refusing to unlock network:', err.message);
    process.exit(78);
  }
  setGlobalScopedNetworkPolicy(parsed);
}
