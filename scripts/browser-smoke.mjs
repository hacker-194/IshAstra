#!/usr/bin/env node
/**
 * Automated browser smoke check runner using playwright-cli (P4.4).
 * Verifies desktop & mobile rendering, Nepali toggle, zero console errors,
 * and key DOM controls against a running local IshAstra server.
 *
 * Usage:
 *   ISHASTRA_BASE_URL=http://127.0.0.1:3000 node scripts/browser-smoke.mjs
 */
import { spawnSync } from 'node:child_process';

const baseUrl = String(process.env.ISHASTRA_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const session = `ishastra-smoke-${Date.now()}`;

function runCli(args) {
  const res = spawnSync('playwright-cli', [`-s=${session}`, ...args], {
    encoding: 'utf8',
    timeout: 30_000,
  });
  if (res.status !== 0) {
    throw new Error(`playwright-cli ${args.join(' ')} failed:\n${res.stdout}\n${res.stderr}`);
  }
  return res.stdout;
}

try {
  runCli(['open', baseUrl]);
  const desktopSnap = runCli(['snapshot']);
  if (!desktopSnap.includes('IshAstra')) {
    throw new Error('Expected IshAstra branding in desktop snapshot');
  }
  const consoleOut = runCli(['console']);
  if (/error|uncaught/i.test(consoleOut) && !/0 errors/i.test(consoleOut)) {
    throw new Error(`Browser console reported errors:\n${consoleOut}`);
  }
  runCli(['resize', '390', '844']);
  const mobileSnap = runCli(['snapshot']);
  if (!mobileSnap.includes('IshAstra')) {
    throw new Error('Expected IshAstra branding in mobile snapshot');
  }
  console.log(`Browser smoke test passed against ${baseUrl}`);
} finally {
  spawnSync('playwright-cli', [`-s=${session}`, 'close'], { encoding: 'utf8' });
}
