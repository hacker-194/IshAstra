import http from 'node:http';
import https from 'node:https';
import { checkScopeGate } from './scope_gate.js';
import { pinnedTo, resolvePublicTarget, validateExternalUrl } from './ssrf_guard.js';

const UPSTREAM_TIMEOUT_MS = 15_000;
// The others can change data, so an approval has to name them
const DEFAULT_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];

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

function fail(res, err) {
  if (res.headersSent) res.destroy();
  else sendJson(res, 502, { error: 'UPSTREAM_ERROR', reason: err.message });
}

/**
 * Starts a local HTTP proxy on 127.0.0.1:0 that enforces IshAstra's Scope Gate, the approved methods,
 * SSRF DNS checks (with IP pinning), and redirect host/port validation before opening any outbound
 * socket on behalf of external tools or subprocesses. A tool asks for an HTTPS site with http:// and
 * the port of the site (tlsPort), and the proxy makes the HTTPS connection. "traffic" counts the requests
 * that were allowed, and how many of them the site did not really answer. "site" is the address the tool was given.
 */
export async function createScopedEgressProxy({ scopeDoc = null, allowLoopback = false, dnsLookup, onBlocked, tlsPort, site } = {}) {
  const scanned = site ? new URL(site) : null;
  const sockets = new Set();
  const traffic = { requests: 0, lost: 0 };
  const recordBlock = (event) => onBlocked?.(event);

  const forward = async (req, res) => {
    // The path goes to the target as the tool wrote it: a URL object would tidy "/.%2e/" away, which is what some checks are about
    // HTTP/1.0 allows a request without a host, which leads nowhere. nikto sometimes leaves out the port, and means the scanned site.
    const named = req.socket.tunnelTo ?? req.headers.host;
    const host = scanned && named === scanned.hostname ? scanned.host : named;
    const [, origin = host && `http://${host}`, rest] = /^(https?:\/\/[^/?#]*)?(.*)$/is.exec(req.url);
    const path = rest.startsWith('/') ? rest : `/${rest}`;
    let targetUrl;
    try {
      targetUrl = new URL(origin + path).toString();
      if (tlsPort && Number(new URL(targetUrl).port || 80) === tlsPort) targetUrl = targetUrl.replace(/^http:/, 'https:');
    } catch {
      recordBlock({ kind: 'http', target: String(req.url || ''), reason: 'Invalid target URL' });
      return sendJson(res, 400, { error: 'BAD_PROXY_REQUEST', reason: 'Invalid target URL' });
    }

    const gate = checkScopeGate(targetUrl, scopeDoc);
    if (!gate.allowed) {
      recordBlock({ kind: 'http', target: targetUrl, reason: gate.reason });
      return sendJson(res, 403, { error: 'SCOPE_GATE_EGRESS_BLOCKED', target: targetUrl, reason: gate.reason });
    }
    if (!(scopeDoc?.methods ?? DEFAULT_METHODS).includes(req.method)) {
      const reason = `No customer approval covers ${req.method} requests`;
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

    traffic.requests += 1;
    const upstreamReq = lib.request(
      {
        protocol: urlObj.protocol,
        hostname: urlObj.hostname.replace(/^\[|\]$/g, ''),
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path,
        method: req.method || 'GET',
        headers: upstreamHeaders,
        agent: false,
        rejectUnauthorized: false, // IshAstra reports an untrusted certificate itself, and the scan goes on
        ...pinnedTo(resolved.ips, UPSTREAM_TIMEOUT_MS),
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode || 502;
        if ([429, 502, 503, 504].includes(status)) traffic.lost += 1;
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
        try {
          res.writeHead(status, upstreamRes.headers);
          upstreamRes.pipe(res);
        } catch (err) { // for example status 099: an error here would stop the whole server
          upstreamRes.destroy();
          fail(res, err);
        }
      },
    );

    upstreamReq.setTimeout(UPSTREAM_TIMEOUT_MS, () => {
      upstreamReq.destroy(new Error('Upstream proxy timeout'));
    });

    upstreamReq.on('error', (err) => {
      traffic.lost += 1;
      fail(res, err);
    });

    req.pipe(upstreamReq);
  };
  const server = http.createServer((req, res) => {
    forward(req, res).catch((err) => fail(res, err)); // for example a path that http.request refuses
  });

  // A tunnel ends here, so that the requests inside are held to the same rules
  server.on('connect', (req, socket, head) => {
    socket.tunnelTo = req.url;
    socket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: IshAstra\r\n\r\n'); // nuclei waits for ever when there is no header
    if (head.length) socket.unshift(head);
    server.emit('connection', socket);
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
    traffic,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => { server.close(resolve); });
    },
  };
}
