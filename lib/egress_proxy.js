import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { checkScopeGate } from './scope_gate.js';
import { pinnedTo, resolvePublicTarget, validateExternalUrl } from './ssrf_guard.js';

const UPSTREAM_TIMEOUT_MS = 15_000;

function parseConnectAuthority(authority) {
  const raw = String(authority || '').trim();
  if (!raw) return null;
  if (raw.startsWith('[')) {
    const endIdx = raw.indexOf(']');
    if (endIdx < 0) return null;
    const host = raw.slice(1, endIdx);
    const rest = raw.slice(endIdx + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : 443;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port, formattedHost: `[${host}]` };
  }
  const lastColon = raw.lastIndexOf(':');
  if (lastColon <= 0) {
    return { host: raw, port: 443, formattedHost: raw };
  }
  const host = raw.slice(0, lastColon);
  const port = Number(raw.slice(lastColon + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port, formattedHost: host };
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    Connection: 'close',
    'X-IshAstra-Scope-Block': 'true',
  });
  res.end(body);
}

/**
 * Starts a local HTTP + HTTPS-CONNECT egress proxy on 127.0.0.1:0 that enforces
 * IshAstra's Scope Gate, SSRF DNS checks (with IP pinning), and redirect host/port validation
 * before opening any outbound socket on behalf of external tools or subprocesses.
 */
export async function createScopedEgressProxy({ scopeDoc = null, allowLoopback = false, dnsLookup, onBlocked } = {}) {
  const sockets = new Set();
  const recordBlock = (event) => onBlocked?.(event);

  const server = http.createServer(async (req, res) => {
    let targetUrl;
    try {
      if (String(req.url || '').startsWith('http://') || String(req.url || '').startsWith('https://')) {
        targetUrl = new URL(req.url).toString();
      } else if (req.headers.host) {
        targetUrl = new URL(req.url || '/', `http://${req.headers.host}`).toString();
      } else {
        recordBlock({ kind: 'http', target: String(req.url || ''), reason: 'Missing target authority in proxy request' });
        return sendJson(res, 400, { error: 'BAD_PROXY_REQUEST', reason: 'Missing target host' });
      }
    } catch {
      recordBlock({ kind: 'http', target: String(req.url || ''), reason: 'Invalid target URL' });
      return sendJson(res, 400, { error: 'BAD_PROXY_REQUEST', reason: 'Invalid target URL' });
    }

    const gate = checkScopeGate(targetUrl, scopeDoc);
    if (!gate.allowed) {
      recordBlock({ kind: 'http', target: targetUrl, reason: gate.reason });
      return sendJson(res, 403, { error: 'SCOPE_GATE_EGRESS_BLOCKED', target: targetUrl, reason: gate.reason });
    }
    if (scopeDoc?.methods && !scopeDoc.methods.includes(req.method)) {
      const reason = `The customer's approval does not cover ${req.method} requests`;
      recordBlock({ kind: 'http', target: targetUrl, reason });
      return sendJson(res, 403, { error: 'SCOPE_GATE_METHOD_BLOCKED', target: targetUrl, reason });
    }

    const resolved = await resolvePublicTarget(targetUrl, { allowLoopback, dnsLookup, scopeDoc });
    if (!resolved.ok) {
      recordBlock({ kind: 'http', target: targetUrl, reason: resolved.reason });
      return sendJson(res, resolved.blocked ? 403 : 502, {
        error: resolved.blocked ? 'SSRF_EGRESS_BLOCKED' : 'UPSTREAM_RESOLUTION_FAILED',
        target: targetUrl,
        reason: resolved.reason,
      });
    }

    const urlObj = new URL(resolved.url);
    const lib = urlObj.protocol === 'https:' ? https : http;
    const upstreamHeaders = { ...req.headers };
    delete upstreamHeaders['proxy-connection'];
    delete upstreamHeaders['proxy-authenticate'];
    delete upstreamHeaders['proxy-authorization'];
    upstreamHeaders.host = urlObj.host;

    const upstreamReq = lib.request(
      {
        protocol: urlObj.protocol,
        hostname: urlObj.hostname.replace(/^\[|\]$/g, ''),
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: `${urlObj.pathname}${urlObj.search}`,
        method: req.method || 'GET',
        headers: upstreamHeaders,
        agent: false,
        ...pinnedTo(resolved.ips, UPSTREAM_TIMEOUT_MS),
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode || 502;
        if (status >= 300 && status < 400 && upstreamRes.headers.location) {
          let redirectUrl;
          try {
            redirectUrl = new URL(String(upstreamRes.headers.location), urlObj).toString();
          } catch {
            upstreamRes.resume();
            recordBlock({ kind: 'redirect', source: targetUrl, target: String(upstreamRes.headers.location), reason: 'Invalid redirect URL' });
            return sendJson(res, 403, { error: 'SCOPE_GATE_REDIRECT_BLOCKED', reason: 'Invalid redirect Location header' });
          }
          const redirGate = checkScopeGate(redirectUrl, scopeDoc);
          const redirExt = validateExternalUrl(redirectUrl, { allowLoopback });
          if (!redirGate.allowed || !redirExt.valid) {
            const reason = !redirGate.allowed ? redirGate.reason : redirExt.reason;
            upstreamRes.resume();
            recordBlock({ kind: 'redirect', source: targetUrl, target: redirectUrl, reason });
            return sendJson(res, 403, {
              error: 'SCOPE_GATE_REDIRECT_BLOCKED',
              source: targetUrl,
              location: redirectUrl,
              reason,
            });
          }
        }
        res.writeHead(status, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );

    upstreamReq.setTimeout(UPSTREAM_TIMEOUT_MS, () => {
      upstreamReq.destroy(new Error('Upstream proxy timeout'));
    });

    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        sendJson(res, 502, { error: 'UPSTREAM_ERROR', reason: err.message });
      } else {
        res.destroy();
      }
    });

    req.pipe(upstreamReq);
  });

  server.on('connect', async (req, clientSocket, head) => {
    sockets.add(clientSocket);
    clientSocket.once('close', () => sockets.delete(clientSocket));

    const parsed = parseConnectAuthority(req.url);
    if (!parsed) {
      recordBlock({ kind: 'connect', target: String(req.url || ''), reason: 'Malformed CONNECT authority' });
      clientSocket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      return clientSocket.destroy();
    }

    const candidateProtocol = parsed.port === 80 ? 'http:' : 'https:';
    const syntheticUrl = `${candidateProtocol}//${parsed.formattedHost}:${parsed.port}/`;
    const gate = checkScopeGate(syntheticUrl, scopeDoc);
    if (!gate.allowed) {
      recordBlock({ kind: 'connect', target: `${parsed.host}:${parsed.port}`, reason: gate.reason });
      clientSocket.write('HTTP/1.1 403 Forbidden\r\nX-IshAstra-Scope-Block: true\r\nConnection: close\r\n\r\n');
      return clientSocket.destroy();
    }

    const resolved = await resolvePublicTarget(syntheticUrl, { allowLoopback, dnsLookup, scopeDoc });
    if (!resolved.ok) {
      recordBlock({ kind: 'connect', target: `${parsed.host}:${parsed.port}`, reason: resolved.reason });
      clientSocket.write('HTTP/1.1 403 Forbidden\r\nX-IshAstra-Scope-Block: true\r\nConnection: close\r\n\r\n');
      return clientSocket.destroy();
    }

    const upstreamSocket = net.connect({ host: resolved.hostname, port: parsed.port, ...pinnedTo(resolved.ips, UPSTREAM_TIMEOUT_MS) }, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: IshAstra-ScopeProxy\r\n\r\n');
      if (head && head.length > 0) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    sockets.add(upstreamSocket);
    upstreamSocket.once('close', () => sockets.delete(upstreamSocket));
    upstreamSocket.on('error', () => {
      if (!clientSocket.destroyed) {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
        clientSocket.destroy();
      }
    });
    clientSocket.on('error', () => {
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    });
  });

  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.once('close', () => sockets.delete(sock));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => { server.close(resolve); });
    },
  };
}
