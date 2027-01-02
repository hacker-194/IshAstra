import { serveScans } from '../lib/scan_worker.js';

const socketPath = process.env.ISHASTRA_SCANNER_SOCKET;
if (!socketPath) {
  console.error('Set ISHASTRA_SCANNER_SOCKET to the path of a socket that the server can also open.');
  process.exit(1);
}
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => process.exit(0));
await serveScans(socketPath);
console.log('[Scanner] ready');
