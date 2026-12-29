import test from 'node:test';
import assert from 'node:assert/strict';
import { importScannerResults } from '../lib/importers.js';
import { boot, startTarget } from './helpers/server.js';

function read(format, content) {
  const result = importScannerResults({ format, content, tenantId: 't1' });
  assert.equal(result.ok, true, result.detail);
  return result.items;
}
const refusal = (format, content) => {
  const { ok, status, detail } = importScannerResults({ format, content, tenantId: 't1' });
  assert.deepEqual([ok, status], [false, 400]);
  return detail;
};
const lines = (rows) => rows.map((row) => JSON.stringify(row)).join('\n');

const NMAP = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.98 scan initiated as: nmap -sV -6 -oX - example.test -->
<nmaprun scanner="nmap" args="nmap -sV" start="1798046195" version="7.98" xmloutputversion="1.05">
<hosthint><status state="up" reason="arp-response"/><address addr="203.0.113.99" addrtype="ipv4"/><hostnames></hostnames></hosthint>
<host starttime="1798046195"><status state="up" reason="syn-ack"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/><address addr="203.0.113.7" addrtype="ipv4"/>
<hostnames><hostname name="shop.example.test" type="user"/><hostname name="ptr.example.test" type="PTR"/></hostnames>
<ports><extraports state="closed" count="997"><extrareasons reason="conn-refused" count="997"/></extraports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="Smith &amp; Co &#45; Web" version="1.2" method="probed"/><script id="http-title" output="&lt;port portid=&quot;1&quot;&gt;"/></port>
<port protocol="tcp" portid="6379"><state state="open" reason="syn-ack"/><service name="redis"/></port>
<port protocol="tcp" portid="22"><state state="filtered" reason="no-response"/><service name="ssh"/></port></ports></host>
<host><address addr="2001:db8::7" addrtype="ipv6"/><hostnames></hostnames><ports><port protocol="udp" portid="53"><state state="open"/></port></ports></host>
</nmaprun>`;

test('genuine Nmap XML is read, entity declarations are refused', () => {
  assert.deepEqual(read('nmap', NMAP).map((f) => [f.asset, f.severity, f.title]), [
    ['shop.example.test:443', 'info', 'Open TCP port 443 (https)'],
    ['shop.example.test:6379', 'medium', 'Open TCP port 6379 (redis)'],
    ['[2001:db8::7]:53', 'info', 'Open UDP port 53 (unknown)'],
  ]);
  assert.match(read('nmap', NMAP)[0].description, /Smith & Co - Web 1\.2/);
  assert.match(refusal('nmap', NMAP.replace('nmaprun>', 'nmaprun [<!ENTITY a "b">]>')), /DOCTYPE|ENTITY/);
  assert.match(refusal('nmap', NMAP.replace('nmaprun>', 'nmaprun SYSTEM "http://example.test/x.dtd">')), /DOCTYPE|ENTITY/);
  assert.match(refusal('nmap', '<html><body>Not found</body></html>'), /Nmap/);
});

test('every matcher of a Nuclei template is kept, in all output formats', () => {
  const row = (matcher, extra) => ({
    'template-id': 'http-missing-security-headers',
    info: { name: 'HTTP Missing Security Headers', severity: 'info', classification: { 'cwe-id': ['cwe-693'] } },
    'matcher-name': matcher, 'matcher-status': true, host: 'https://a.example.test', 'matched-at': 'https://a.example.test/', ...extra,
  });
  const rows = [row('csp'), row('hsts'), row('hsts'), row('referrer-policy'), row('unmatched', { 'matcher-status': false })];
  for (const content of [lines(rows), `${lines(rows)}\r\n`, JSON.stringify(rows), JSON.stringify(rows, null, 2)]) {
    assert.deepEqual(read('nuclei', content).map((f) => f.title), ['csp', 'hsts', 'referrer-policy'].map((name) => `HTTP Missing Security Headers (${name})`));
  }
  assert.equal(read('nuclei', JSON.stringify(row('csp'), null, 2))[0].cwe, 'CWE-693');
  assert.match(refusal('nuclei', `${lines(rows)}\n{"template-id": `), /line 6/);
  assert.match(refusal('nuclei', '{"site":[]}'), /Nuclei/);
});

test('ZAP reports and ZAP API answers give one finding per kind of alert and site', () => {
  const alert = (ref, name, ...uris) => ({
    pluginid: '10055', alertRef: ref, alert: name, name, riskcode: '2', confidence: '3', riskdesc: 'Medium (High)',
    desc: '<p>A policy is <b>missing</b>.</p>', solution: '<p>Set it.</p>', cweid: '693', count: String(uris.length),
    instances: uris.map((uri) => ({ uri, method: 'GET', param: '' })),
  });
  const report = (...alerts) => ({ '@version': '2.15.0', site: [{ '@name': 'https://shop.example.test', '@host': 'shop.example.test', alerts }] });
  const [a, b] = ['https://shop.example.test/a', 'https://shop.example.test/b'];
  const found = read('zap', report(alert('10055-4', 'CSP: Wildcard Directive', a, b), alert('10055-5', 'CSP: script-src unsafe-inline', a), { ...alert('1', 'Wrong', a), confidence: '0' }));
  assert.deepEqual(found.map((f) => [f.title, f.asset, f.severity, f.cwe]), [
    ['CSP: Wildcard Directive', 'https://shop.example.test', 'medium', 'CWE-693'],
    ['CSP: script-src unsafe-inline', 'https://shop.example.test', 'medium', 'CWE-693'],
  ]);
  assert.match(found[0].description, /^A policy is missing\./);
  assert.deepEqual(found[0].evidence.locations, [a, b]);
  assert.equal(read('zap', report(alert('10055-4', 'CSP: Wildcard Directive', b, a)))[0].fingerprint, found[0].fingerprint, 'the order of the pages does not matter');

  const apiAlert = (url, risk) => ({ pluginId: '40018', alertRef: '40018', alert: 'SQL Injection', name: 'SQL Injection', risk, confidence: 'Medium', cweid: '89', description: 'May be possible.', solution: 'Use prepared statements', url, param: 'id' });
  const [sql, ...others] = read('zap', { alerts: [apiAlert('https://shop.example.test/item?id=1', 'Medium'), apiAlert('https://shop.example.test/order?id=1', 'High'), apiAlert('https://b.example.test/', 'Informational')] });
  assert.deepEqual([sql.severity, sql.asset, sql.description, sql.evidence.locations.length], ['high', 'https://shop.example.test', 'May be possible.', 2]);
  assert.deepEqual(others.map((f) => [f.asset, f.severity]), [['https://b.example.test', 'info']]);
  assert.match(refusal('zap', '{"runs":[]}'), /ZAP/);
});

test('SARIF results keep their place, their real severity and their state', () => {
  const at = (uri, startLine) => [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }];
  const sarif = (results, rules = [], extensions = []) => ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'scanner', rules }, extensions }, results }] });
  const summary = (...args) => read('sarif', sarif(...args)).map((f) => [f.rule_id, f.severity]);

  const sameFile = read('sarif', sarif([12, 90, 203].map((line) => ({ ruleId: 'sqli', message: { text: 'SQL built from user input' }, locations: at('src/db.js', line) }))));
  assert.deepEqual(sameFile.map((f) => [f.asset, f.location]), [['src/db.js', 'src/db.js:12'], ['src/db.js', 'src/db.js:90'], ['src/db.js', 'src/db.js:203']]);
  const packages = ['lodash', 'minimist'].map((name) => ({ ruleId: 'CVE-1', message: { text: `Package: ${name}` }, locations: at('package-lock.json', 1) }));
  assert.equal(read('sarif', sarif(packages)).length, 2);

  const moved = (line) => sarif([{ ruleId: 'xss', message: { text: `line ${line}` }, partialFingerprints: { primaryLocationLineHash: 'abc:1' }, locations: at('a.js', line) }]);
  assert.equal(read('sarif', moved(1))[0].fingerprint, read('sarif', moved(9))[0].fingerprint, 'code that moved is the same finding');

  const cwe = { properties: { 'security-severity': '9.8', tags: ['security', 'external/cwe/cwe-089'] } };
  assert.deepEqual(summary([{ ruleId: 'js/sqli', level: 'error' }, { ruleIndex: 1 }, { ruleId: 'default' }, { ruleId: 'fyi', kind: 'informational' }],
    [{ id: 'js/sqli', ...cwe }, { id: 'style', defaultConfiguration: { level: 'note' } }]), [['js/sqli', 'critical'], ['style', 'low'], ['default', 'medium'], ['fyi', 'info']]);
  assert.equal(read('sarif', sarif([{ ruleId: 'pack/sqli' }], [], [{ name: 'pack', rules: [{ id: 'pack/sqli', ...cwe }] }]))[0].cwe, 'CWE-89');
  assert.deepEqual(summary([
    { ruleId: 'passed', kind: 'pass' }, { ruleId: 'gone', baselineState: 'absent' }, { ruleId: 'accepted', suppressions: [{ kind: 'inSource' }] },
    { ruleId: 'refused', suppressions: [{ kind: 'external', status: 'rejected' }] },
  ]), [['refused', 'medium']]);
  assert.match(refusal('sarif', '{"version":"2.1.0"}'), /SARIF/);
});

test('Ghidra binary review findings keep the binary, address, severity and evidence', () => {
  const content = [
    { title: 'Hardcoded API key in native library', severity: 'high', cwe: 798, binary: 'lib/arm64-v8a/libpay.so', address: '0x0012a4', evidence: { strings: ['sk_live_test'] }, remediation: 'Remove the key and rotate it.' },
    { title: 'Exported activity without permission', severity: 'medium', cwe_id: 'CWE-926', file: 'AndroidManifest.xml', function: 'com.example.PayActivity' },
  ];
  const items = read('ghidra', JSON.stringify({ findings: content }));
  assert.deepEqual(items.map((f) => [f.source_tool, f.title, f.asset, f.severity, f.cwe, f.verification]), [
    ['ghidra', 'Hardcoded API key in native library', 'lib/arm64-v8a/libpay.so', 'high', 'CWE-798', 'imported'],
    ['ghidra', 'Exported activity without permission', 'AndroidManifest.xml', 'medium', 'CWE-926', 'imported'],
  ]);
  assert.deepEqual(items[0].evidence, { strings: ['sk_live_test'] });
  assert.equal(items[1].location, 'com.example.PayActivity');
  assert.equal(read('ghidra', lines(content)).length, 2);
  assert.equal(read('ghidra', content[0])[0].asset, 'lib/arm64-v8a/libpay.so');
  assert.match(refusal('ghidra', '{"findings":[]}'), /Ghidra/);
  assert.match(refusal('ghidra', '{"title":"Only a title"}'), /Ghidra/);
  assert.match(refusal('ghidra', 'not json'), /line 1|JSON/);
});

test('large and malformed files get a quick, clear answer', () => {
  const size = 1_800_000;
  const fill = (text) => text.repeat(Math.floor(size / text.length));
  const started = Date.now();
  for (const text of ['<host ', '<host><port ', '<address addr=', '<port portid="1"><state ', 'a', ' ', '&#']) {
    importScannerResults({ format: 'nmap', content: `<nmaprun>${fill(text)}`, tenantId: 't1' });
  }
  for (const text of ['<', '<p', '< ']) {
    read('zap', { site: [{ '@name': 'https://a.test', alerts: [{ name: 'x', riskcode: '1', desc: fill(text) }] }] });
  }
  assert.ok(Date.now() - started < 5000, `took ${Date.now() - started} ms`);

  const many = (count) => lines(Array.from({ length: count }, (_, i) => ({ 'template-id': `t${i}`, info: { severity: 'low' }, host: 'a.test' })));
  assert.equal(read('nuclei', many(5000)).length, 5000);
  assert.match(refusal('nuclei', many(5001)), /5001 results.*5000/);
  for (const [format, content] of [['nmap', 'x'], ['nuclei', '[null]'], ['nuclei', '[1]'], ['zap', '[]'], ['zap', 'null'], ['zap', '{"site":[null]}'], ['sarif', '{"runs":[{"results":[null]}]}'], ['sarif', '{"runs":[null]}'], ['sarif', '{"runs":{}}'], ['csv', 'a,b']]) {
    const detail = refusal(format, content);
    assert.ok(!/undefined|null|\[object|iterable/.test(detail), detail);
  }
});

test('a finding that is seen again follows the report and keeps what people decided', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const target = await startTarget(t);
  assert.equal((await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] })).status, 200);
  const importWith = (severity) => async () => {
    const content = { 'template-id': 'panel', info: { name: 'Exposed panel', severity }, 'matched-at': 'https://p.example.test/' };
    return (await api('POST', '/api/imports/findings', { format: 'nuclei', content })).json.items[0];
  };
  const scan = (url) => async () => (await api('POST', '/api/assess', { target: url })).json.findings
    .find((f) => /HSTS|Unencrypted/.test(f.title));

  const sources = {
    import: [importWith('medium'), importWith('high')],
    scan: [scan(target.url), scan(target.url.replace(/\/$/, ''))],
  };
  for (const [name, [first, again]] of Object.entries(sources)) {
    const { fingerprint, first_seen, due_at } = await first();
    assert.ok(first_seen && due_at, name);
    const path = `/api/findings/${fingerprint}`;
    const stored = async () => (await api('GET', path)).json;
    await api('PATCH', path, { owner: 'Asha' });

    await api('POST', `${path}/retest`, { outcome: 'reported_fixed', note: 'patched' });
    assert.equal((await again()).fingerprint, fingerprint, name);
    const reopened = await stored();
    assert.deepEqual([reopened.status, reopened.owner, reopened.first_seen, reopened.occurrence_count], ['open', 'Asha', first_seen, 2], name);
    assert.equal(reopened.retest_history[0].note, 'patched', name);
    assert.notEqual(reopened.verification, 'reported_fixed');
    if (name === 'import') assert.equal(reopened.severity, 'high');

    for (const outcome of ['false_positive', 'risk_accepted']) {
      await api('POST', `${path}/retest`, { outcome });
      await again();
      assert.deepEqual([(await stored()).status, (await stored()).verification], [outcome, `retest_${outcome}`], name);
    }
  }
});

test('assets keep what people entered and count findings as they are now', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const target = await startTarget(t);
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  const { status, json: asset } = await api('POST', '/api/assets', { asset: target.url, asset_type: 'api', owner: 'Asha', criticality: 'high', tags: ['payments'] });
  assert.equal(status, 201);
  const { json: job } = await api('POST', '/api/assess', { target: target.url.slice(0, -1) });
  assert.equal((await api('POST', '/api/assets', { asset: target.url.slice(0, -1), criticality: 'critical' })).status, 200);

  const list = (await api('GET', '/api/assets')).json.items;
  assert.equal(list.length, 1);
  const { asset_key, asset_type, owner, criticality, tags, first_seen, finding_count, open_finding_count } = list[0];
  assert.deepEqual({ asset_key, asset_type, owner, criticality, tags, first_seen }, { asset_key: asset.asset_key, asset_type: 'api', owner: 'Asha', criticality: 'critical', tags: ['payments'], first_seen: asset.first_seen });
  assert.deepEqual([finding_count, open_finding_count], [job.findings.length, job.findings.length]);

  const { fingerprint } = job.findings[0];
  const bulk = await api('POST', '/api/findings/bulk', { fingerprints: [fingerprint, fingerprint], status: 'resolved' });
  assert.equal(bulk.json.updated, 1);
  const detail = (await api('GET', `/api/assets/${asset.asset_key}`)).json;
  assert.equal(detail.open_finding_count, job.findings.length - 1);
  assert.equal(detail.findings.find((f) => f.fingerprint === fingerprint).status, 'resolved');
});

test('assets and findings refuse fields of the wrong kind or size', async (t) => {
  const { api } = await boot(t);
  const asset = 'https://shop.example.test/';
  for (const body of [
    { asset, asset_type: 'web<svg>' },
    { asset, criticality: 'extreme' },
    { asset, owner: 'x'.repeat(121) },
    { asset, owner: { name: 'Asha' } },
    { asset, tags: 'payments' },
    { asset, tags: [{ a: 1 }] },
    { asset, tags: Array.from({ length: 21 }, (_, i) => `t${i}`) },
  ]) {
    assert.equal((await api('POST', '/api/assets', body)).status, 400, JSON.stringify(body).slice(0, 80));
  }
  const { status, json } = await api('POST', '/api/assets', { asset, asset_type: 'API', criticality: 'High', tags: [' pay ', 'pay'] });
  assert.equal(status, 201);
  assert.deepEqual([json.asset_type, json.criticality, json.tags], ['api', 'high', ['pay']]);
  assert.equal((await api('PATCH', `/api/assets/${json.asset_key}`, { criticality: 'nope' })).status, 400);
  assert.equal((await api('POST', '/api/findings/bulk', { fingerprints: Array.from({ length: 1001 }, (_, i) => `f${i}`), status: 'resolved' })).status, 400);
});
