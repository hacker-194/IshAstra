#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));

function runNodeScript(args, extraEnv = {}) {
  const child = spawn(process.execPath, args, {
    cwd: ROOT_DIR,
    env: { ...process.env, ...extraEnv },
    stdio: 'inherit',
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill(sig);
      }
    });
  }
  child.on('exit', (code, signal) => {
    if (signal) process.exit(1);
    process.exit(code ?? 0);
  });
}

const cmd = (process.argv[2] || 'start').toLowerCase();

if (cmd === 'version' || cmd === '--version' || cmd === '-v') {
  console.log(`ishastra v${pkg.version}`);
  process.exit(0);
}

if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
  console.log([
    `IshAstra CLI v${pkg.version}`,
    '',
    'Usage:',
    '  ishastra start       Start the IshAstra server (PORT defaults to 3000)',
    '  ishastra demo        Run the self-contained localhost pilot verification workflow',
    '  ishastra preflight   Check secrets, scope config, Firebase config, and Postgres schema',
    '  ishastra verify-bundle <file-or-token>   Offline verify an evidence or control bundle (needs ISHASTRA_BUNDLE_SECRET)',
    '  ishastra version     Print version',
  ].join('\n'));
  process.exit(0);
}

if (cmd === 'start') {
  runNodeScript(['--import', 'tsx/esm', 'server.js']);
} else if (cmd === 'demo') {
  runNodeScript(['examples/scripts/pilot-flow-demo.mjs']);
} else if (cmd === 'verify-bundle') {
  const arg = process.argv[3];
  const tokenArg = process.argv[5];
  if (!arg) {
    console.error('Usage: ishastra verify-bundle <bundle.json|token> [--bundle-token <token>]');
    process.exit(2);
  }
  let token = null;
  let file = arg;
  if (tokenArg && tokenArg.startsWith('ISHASTRA-')) {
    token = tokenArg;
    file = null;
  } else if (arg.startsWith('ISHASTRA-')) {
    token = arg;
    file = null;
  }

  const { spawnSync } = await import('node:child_process');
  const args = ['/home/anjal/IshAstra/scripts/verify-evidence.mjs'];
  if (file) args.push(file);
  if (token) args.push('--bundle-token', token);
  const secret = process.argv.find((a) => a.startsWith('--secret='))?.split('=')[1] || process.env.ISHASTRA_BUNDLE_SECRET || '';
  if (secret) args.push('--secret', secret);
  console.error('DBG40 args=' + JSON.stringify(args.map(a => a.slice(0, 20))) + ' lens=' + args.map(a => a.length).join(','));
  console.error('DBG41 token=' + (token ? token.slice(0, 20) : null) + ' args3=' + (args[3] || '').slice(0, 20));
  const res = spawnSync(process.execPath, args, { encoding: 'utf8', env: process.env, cwd: ROOT_DIR });
  process.stdout.write(res.stdout || '');
  process.stderr.write(res.stderr || '');
  process.exit(res.status ?? 1);
} else if (cmd === 'preflight') {
} else if (cmd === 'preflight') {
  runNodeScript(['scripts/preflight.mjs', ...process.argv.slice(3)]);
} else {
  console.error(`Unknown command '${cmd}'. Run 'ishastra help' for usage.`);
  process.exit(2);
}
