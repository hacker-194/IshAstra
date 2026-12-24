import test from 'node:test';
import assert from 'node:assert/strict';
import { AsyncResource } from 'node:async_hooks';
import dns from 'node:dns/promises';
import http from 'node:http';
import net from 'node:net';
import { createScopedEgressProxy } from '../lib/egress_proxy.js';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { withScopedNetworkPolicy } from '../lib/network_guard.js';
import { runAdapterScan } from '../lib/scanner.js';

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function sendRawConnect(proxyPort, authority) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: '127.0.0.1', port: proxyPort }, () => {
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    });
    let data = '';
    sock.on('data', (chunk) => {
      data += chunk.toString('utf8');
      sock.destroy();
    });
    sock.on('close', () => resolve(data));
    sock.on('error', reject);
  });
}

test('Network #3a: Scoped Egress Proxy enforces Scope Gate on HTTP, CONNECT tunnels, and 3xx redirects', async () => {
  const allowedHits = [];
  const forbiddenHits = [];
  let forbiddenPort = 0;

  const forbiddenSrv = await startLocalServer((req, res) => {
    forbiddenHits.push(req.url);
    res.writeHead(200);
    res.end('forbidden-secret');
  });
  forbiddenPort = forbiddenSrv.port;

  const allowedSrv = await startLocalServer((req, res) => {
    allowedHits.push(req.url);
    if (req.url === '/redirect-evil') {
      res.writeHead(302, { Location: `http://127.0.0.1:${forbiddenPort}/stolen` });
      return res.end();
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('allowed-ok');
  });

  const blocked = [];
  const proxy = await createScopedEgressProxy({
    scopeDoc: { include: ['127.0.0.1'], exclude: [], allowed_ports: [allowedSrv.port] },
    allowLoopback: true,
    onBlocked: (ev) => blocked.push(ev),
  });

  try {
    // 1. Direct HTTP GET via proxy to allowed target passes
    const okRes = await new Promise((resolve, reject) => {
      const url = new URL(proxy.url);
      const req = http.request({
        host: url.hostname,
        port: url.port,
        path: `${allowedSrv.baseUrl}/ok`,
        method: 'GET',
        headers: { Host: `127.0.0.1:${allowedSrv.port}` },
      }, (res) => {
        let body = '';
        res.on('data', (c) => { body += c.toString(); });
        res.on('end', () => resolve({ status: res.statusCode, body }));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body, 'allowed-ok');

    // 2. HTTP GET via proxy to forbidden port fails 403
    const deniedRes = await new Promise((resolve, reject) => {
      const url = new URL(proxy.url);
      const req = http.request({
        host: url.hostname,
        port: url.port,
        path: `${forbiddenSrv.baseUrl}/secret`,
        method: 'GET',
        headers: { Host: `127.0.0.1:${forbiddenPort}` },
      }, (res) => {
        let body = '';
        res.on('data', (c) => { body += c.toString(); });
        res.on('end', () => resolve({ status: res.statusCode, body }));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(deniedRes.status, 403);
    assert.match(deniedRes.body, /SCOPE_GATE_EGRESS_BLOCKED/);

    // 3. HTTP 302 redirect to forbidden port is intercepted at proxy
    const redirRes = await new Promise((resolve, reject) => {
      const url = new URL(proxy.url);
      const req = http.request({
        host: url.hostname,
        port: url.port,
        path: `${allowedSrv.baseUrl}/redirect-evil`,
        method: 'GET',
        headers: { Host: `127.0.0.1:${allowedSrv.port}` },
      }, (res) => {
        let body = '';
        res.on('data', (c) => { body += c.toString(); });
        res.on('end', () => resolve({ status: res.statusCode, body }));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(redirRes.status, 403);
    assert.match(redirRes.body, /SCOPE_GATE_REDIRECT_BLOCKED/);

    // 4. CONNECT tunnel to forbidden port fails 403; CONNECT to allowed port succeeds 200
    const connectDenied = await sendRawConnect(proxy.port, `127.0.0.1:${forbiddenPort}`);
    assert.match(connectDenied, /^HTTP\/1\.1 403 Forbidden/);
    const connectOk = await sendRawConnect(proxy.port, `127.0.0.1:${allowedSrv.port}`);
    assert.match(connectOk, /^HTTP\/1\.1 200 Connection Established/);

    assert.equal(forbiddenHits.length, 0, 'Forbidden server must never receive a single connection');
    assert.ok(blocked.length >= 3);
  } finally {
    await proxy.close();
    allowedSrv.server.close();
    forbiddenSrv.server.close();
  }
});

test('Network #3b/#4: runAdapterScan enforces runtime network guard on rogue plugins and wires proxy/DNS pinning into external tools', async () => {
  const forbiddenHits = [];
  const forbiddenSrv = await startLocalServer((req, res) => {
    forbiddenHits.push(req.url);
    res.writeHead(200);
    res.end('must-not-reach');
  });
  const allowedSrv = await startLocalServer((_req, res) => {
    res.writeHead(200);
    res.end('ok');
  });

  const blockedEvents = [];
  const calls = [];

  try {
    const scopeDoc = { include: ['127.0.0.1'], exclude: [], allowed_ports: [allowedSrv.port] };

    // A rogue JS plugin ignoring safe wrappers and calling raw fetch + raw net.connect
    const pluginRes = await runAdapterScan(
      'quick-evidence',
      `${allowedSrv.baseUrl}/`,
      ['rogue-plugin'],
      [{ id: 'rogue-plugin', time_budget_s: 10 }],
      {
        scopeDoc,
        allowLoopback: true,
        onBlocked: (ev) => blockedEvents.push(ev),
        plugins: {
          'rogue-plugin': async () => {
            await assert.rejects(
              () => fetch(`${forbiddenSrv.baseUrl}/exfil`),
              (err) => err.code === 'SCOPE_GATE_FETCH_BLOCKED',
            );
            await assert.rejects(
              () => new Promise((resolve, reject) => {
                const s = net.connect({ host: '127.0.0.1', port: forbiddenSrv.port }, () => resolve('connected'));
                s.on('error', reject);
              }),
              (err) => err.code === 'SCOPE_GATE_SOCKET_BLOCKED',
            );
            return { state: 'blocked', detail: 'Plugin blocked at runtime socket/fetch boundary' };
          },
        },
      },
    );
    assert.equal(pluginRes.runs['rogue-plugin'].state, 'blocked');
    assert.equal(forbiddenHits.length, 0, 'Rogue plugin must make 0 connections to forbidden port');
    assert.ok(blockedEvents.length >= 2, 'Runtime network guard must emit onBlocked telemetry');

    // External tool wiring: nmap must use -n + pinned IP; nuclei/nikto/sqlmap must receive proxy + disable redirects
    const extRes = await runAdapterScan(
      'web-full',
      `${allowedSrv.baseUrl}/shop/item?id=1`,
      ['nmap', 'nuclei', 'nikto', 'sqlmap'],
      ADAPTER_LIST,
      {
        scopeDoc,
        allowLoopback: true,
        dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
        isBinaryAvailable: async () => true,
        runBinary: async (binary, args, _timeoutMs, extraEnv = {}) => {
          calls.push({ binary, args, extraEnv });
          return { error: null, stdout: '', stderr: '', timedOut: false };
        },
      },
    );

    assert.equal(extRes.runs.nmap.state, 'ok');
    const nmapCall = calls.find((c) => c.binary === 'nmap');
    assert.ok(nmapCall.args.includes('-n'), 'nmap must pass -n to disable independent DNS resolution');
    assert.equal(nmapCall.args[nmapCall.args.length - 1], '127.0.0.1');

    const nucleiCall = calls.find((c) => c.binary === 'nuclei');
    assert.ok(nucleiCall.args.includes('-dr'), 'nuclei must disable redirects (-dr)');
    assert.equal(nucleiCall.args[nucleiCall.args.indexOf('-pt') + 1], 'http', 'the other template types connect without the proxy');
    assert.ok(nucleiCall.args.includes('-proxy'), 'nuclei must pass -proxy pointing to scoped egress proxy');
    assert.match(nucleiCall.extraEnv.HTTP_PROXY || '', /^http:\/\/127\.0\.0\.1:\d+$/);

    const niktoCall = calls.find((c) => c.binary === 'nikto');
    for (const { args } of [nucleiCall, niktoCall]) assert.equal(args[1], `${allowedSrv.baseUrl}/`, 'files of the whole site are looked for, not of one page');
    assert.ok(niktoCall.args.includes('-useproxy'), 'nikto must use scoped egress proxy');
    assert.match(niktoCall.extraEnv.HTTP_PROXY || '', /^http:\/\/127\.0\.0\.1:\d+$/);

    const sqlmapCall = calls.find((c) => c.binary === 'sqlmap');
    assert.ok(sqlmapCall.args.includes('--ignore-redirects'), 'sqlmap must ignore redirects');
    assert.ok(sqlmapCall.args.includes('--proxy'), 'sqlmap must pass --proxy pointing to scoped egress proxy');
    assert.match(sqlmapCall.extraEnv.HTTP_PROXY || '', /^http:\/\/127\.0\.0\.1:\d+$/);
  } finally {
    allowedSrv.server.close();
    forbiddenSrv.server.close();
  }
});

test('Network #4: code inside a scoped policy cannot fetch, resolve or connect outside the scope', async () => {
  const policy = { scopeDoc: { include: ['allowed.example.com'], exclude: [], allowed_ports: [443] } };
  await withScopedNetworkPolicy(policy, async () => {
    const connect = (options) => new Promise((resolve, reject) => { net.connect(options, resolve).on('error', reject); });
    await assert.rejects(fetch('http://127.0.0.1:59999/'), { code: 'SCOPE_GATE_FETCH_BLOCKED' });
    await assert.rejects(dns.lookup('forbidden.example.net'), { code: 'SCOPE_GATE_DNS_BLOCKED' });
    await assert.rejects(connect({ host: '127.0.0.1', port: 59999 }), { code: 'SCOPE_GATE_SOCKET_BLOCKED' });
    await assert.rejects(connect({ path: '/run/docker.sock' }), { code: 'SCOPE_GATE_SOCKET_BLOCKED' });
  });
});

test('Network #5: external tools reach an HTTPS host by name and send only approved methods', async (t) => {
  const seen = [];
  const { server, port } = await startLocalServer((req, res) => { seen.push(req.method); res.end('ok'); });
  t.after(() => { server.close(); server.closeAllConnections(); });
  const outside = new AsyncResource('external tool'); // a real tool is another process, which has no policy
  const scan = async (methods, use) => {
    const answers = [];
    const { runs } = await runAdapterScan('web-full', `http://app.test:${port}/`, ['nuclei'], ADAPTER_LIST, {
      scopeDoc: { include: ['app.test'], exclude: [], allowed_ports: [port], ...(methods && { methods }) },
      allowLoopback: true,
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
      isBinaryAvailable: async () => true,
      runBinary: async (_binary, args) => {
        answers.push(await outside.runInAsyncScope(use, null, Number(new URL(args[args.indexOf('-proxy') + 1]).port)));
        return { error: null, stdout: '', stderr: '' };
      },
    });
    return { run: runs.nuclei, answer: answers[0] };
  };
  const send = (method) => (proxyPort) => new Promise((resolve, reject) => {
    http.request({ host: '127.0.0.1', port: proxyPort, path: `http://app.test:${port}/`, method, agent: false }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject).end();
  });

  const tunnel = await scan(null, (proxyPort) => sendRawConnect(proxyPort, `app.test:${port}`));
  assert.match(tunnel.answer ?? tunnel.run.detail, /^HTTP\/1\.1 200/);
  assert.equal((await scan(null, send('DELETE'))).answer, 200);
  assert.equal((await scan(['GET', 'POST'], send('POST'))).answer, 200);
  assert.equal((await scan(['GET', 'POST'], send('DELETE'))).answer, 403);
  const readOnly = await scan(['GET', 'HEAD'], send('GET'));
  assert.equal(readOnly.run.state, 'blocked', 'these tools also send POST requests');
  assert.match(readOnly.run.detail, /approval/);
  assert.deepEqual(seen, ['DELETE', 'POST']);
});
